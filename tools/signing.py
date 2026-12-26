"""Signs the manifest and checks signatures, with the openssl command.

v1/manifest.signed is one line with the signature, a newline, and then the
exact bytes of v1/manifest.json. The signature is ECDSA P-256 with SHA-256, in
DER, as base64. The apps read only this file, and accept it only if a key in
lists/list-keys.txt made the signature.

Works with OpenSSL and with the LibreSSL that comes with macOS.
"""
import base64
import binascii
import os
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# The public keys the apps trust: the same lines as lists/list-keys.txt in the
# app repo (tools/sync_from_app.py compares them).
TRUSTED = ROOT / "lists" / "list-keys.txt"
# Where tools/make_keys.sh puts the main key on the Mac.
KEY_FILE = Path("~/OneBrowser-keys/main-key.pem")
# How every P-256 public key starts (SubjectPublicKeyInfo, uncompressed point).
P256_START = bytes.fromhex("3059301306072a8648ce3d020106082a8648ce3d03010703420004")
P256_LENGTH = 91


class SigningProblem(Exception):
    pass


def openssl(files: dict[str, bytes], *command: str) -> tuple[bool, bytes]:
    """Runs openssl in a folder only this user can read, with these files in it.
    The folder is gone when this returns."""
    with tempfile.TemporaryDirectory(prefix="lists-") as folder:
        for name, data in files.items():
            (Path(folder) / name).write_bytes(data)
        done = subprocess.run(["openssl", *command], cwd=folder, capture_output=True, stdin=subprocess.DEVNULL)
        return done.returncode == 0, done.stdout


def is_p256(line: str) -> bool:
    try:
        der = base64.b64decode(line, validate=True)
    except (binascii.Error, ValueError):
        return False
    return len(der) == P256_LENGTH and der.startswith(P256_START)


def trusted_keys(path: Path = TRUSTED) -> list[str]:
    """The public keys in a list-keys.txt."""
    if not path.is_file():
        raise SigningProblem(f"{path} is missing")
    lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines()]
    keys = [line for line in lines if line and not line.startswith("#")]
    for key in keys:
        if not is_p256(key):
            raise SigningProblem(f"{path}: not a P-256 public key: {key[:20]}...")
    return keys


def private_key() -> bytes:
    """The private key, from LISTS_SIGNING_KEY or from a file outside the repo."""
    # Taken out of the environment, so no other program started here gets it.
    text = os.environ.pop("LISTS_SIGNING_KEY", "")
    if text.strip():
        return ("\n".join(line.strip() for line in text.strip().splitlines()) + "\n").encode()
    path = Path(os.environ.get("LISTS_SIGNING_KEY_FILE") or KEY_FILE).expanduser().resolve()
    if ROOT in path.parents:
        raise SigningProblem(f"{path} is inside the repo. Move the key out of it.")
    if not path.is_file():
        raise SigningProblem(f"No signing key at {path}. Make one with tools/make_keys.sh, or set "
                             "LISTS_SIGNING_KEY_FILE to where it is.")
    return path.read_bytes()


def public_line(private: bytes) -> str:
    """The public half of a private key, as a line for list-keys.txt."""
    # An empty password: a protected key then fails instead of waiting for one.
    ok, der = openssl({"key.pem": private}, "ec", "-in", "key.pem", "-passin", "pass:", "-pubout", "-outform", "DER")
    line = base64.b64encode(der).decode()
    if not ok or not is_p256(line):
        raise SigningProblem("The signing key isn't a P-256 private key in PEM without a password.")
    return line


def sign(private: bytes, manifest: bytes) -> bytes:
    """The bytes of manifest.signed."""
    ok, signature = openssl({"key.pem": private, "data": manifest}, "dgst", "-sha256", "-sign", "key.pem", "data")
    if not ok or not signature:
        raise SigningProblem("openssl couldn't sign the manifest.")
    return base64.b64encode(signature) + b"\n" + manifest


def made_by(key: str, signature: bytes, manifest: bytes) -> bool:
    lines = [key[i:i + 64] for i in range(0, len(key), 64)]
    pem = "\n".join(["-----BEGIN PUBLIC KEY-----", *lines, "-----END PUBLIC KEY-----", ""]).encode()
    return openssl({"key.pem": pem, "signature": signature, "data": manifest},
                   "dgst", "-sha256", "-verify", "key.pem", "-signature", "signature", "data")[0]


def open_signed(signed: bytes, keys: list[str]) -> bytes:
    """The manifest inside a manifest.signed, if one of these keys signed it."""
    line, newline, manifest = signed.partition(b"\n")
    try:
        signature = base64.b64decode(line, validate=True)
    except (binascii.Error, ValueError):
        signature = b""
    if not newline or not signature:
        raise SigningProblem("manifest.signed doesn't start with a signature")
    if not keys:
        raise SigningProblem("lists/list-keys.txt has no public keys to check the signature with")
    if not any(made_by(key, signature, manifest) for key in keys):
        raise SigningProblem("manifest.signed isn't signed by a key the apps trust")
    return manifest
