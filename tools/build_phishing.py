#!/usr/bin/env python3
"""Build the phishing and malware site list the apps check before opening a page.

Source: Phishing.Database (MIT licence), active phishing domains.
Output: phishing.bin, the first 8 bytes of SHA-256 of each lowercased host,
as big-endian 64-bit numbers, sorted, without repeats. The apps check a
page's host and each parent domain with a binary search; the hosts
themselves aren't shipped, which keeps the file small.

Hosts that many people share (link shorteners, hosting companies) are left
out: listing one would warn about every page on it. See shared-hosts.txt.

Usage: python3 tools/build_phishing.py OUT_DIR
       python3 tools/build_phishing.py --clean FILE   take the shared hosts out
                                                      of a phishing.bin made earlier
"""
import hashlib
import struct
import sys
import urllib.request
from pathlib import Path

from shared_hosts import never_phishing, shared_hosts

# Since December 2026 the project serves its lists from its own site and keeps
# only their checksums on GitHub (see its README). One download per build:
# the site limits how often an address may ask.
SOURCE = "https://phish.co.za/latest/phishing-domains-ACTIVE.txt"
CHECKSUM = "https://raw.githubusercontent.com/Phishing-Database/checksums/refs/heads/master/phishing-domains-ACTIVE.txt.sha256"


def host_hash(host: str) -> int:
    return struct.unpack(">Q", hashlib.sha256(host.encode()).digest()[:8])[0]


def fetch(url: str) -> bytes:
    print(f"downloading {url}", flush=True)
    request = urllib.request.Request(url, headers={"User-Agent": "list-builder"})
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            return response.read()
    except OSError as e:
        sys.exit(f"{url}: {e}")


def write(path: Path, hashes: set[int]) -> None:
    path.write_bytes(b"".join(struct.pack(">Q", h) for h in sorted(hashes)))


def clean(path: Path) -> None:
    """Takes the shared hosts out by their hashes, so it needs no new download of the list."""
    data = path.read_bytes()
    hashes = set(struct.unpack(f">{len(data) // 8}Q", data))
    try:
        never = never_phishing()
    except SystemExit as e:
        # The list was cleaned with the public suffixes when it was made.
        print(f"{e}\nUsing only shared-hosts.txt.")
        never = shared_hosts()
    found = sorted(h for h in never if host_hash(h) in hashes)
    write(path, hashes - {host_hash(h) for h in found})
    print(f"{path.name}: took out {len(found)} shared hosts" + (": " + ", ".join(found) if found else ""))


def main() -> None:
    if len(sys.argv) == 3 and sys.argv[1] == "--clean":
        clean(Path(sys.argv[2]))
        return
    out = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    out.mkdir(parents=True, exist_ok=True)
    expected = fetch(CHECKSUM).decode().split()[0].lower()
    data = fetch(SOURCE)
    if hashlib.sha256(data).hexdigest() != expected:
        sys.exit("The phishing list doesn't match its published checksum. It may just have been "
                 "updated: try again in an hour.")
    never = never_phishing()
    hosts = set()
    for raw in data.decode("utf-8", "replace").splitlines():
        host = raw.strip().lower().rstrip(".")
        if not host or host.startswith("#") or " " in host or "." not in host:
            continue
        if host.startswith("www."):
            host = host[4:]
        if host in never:
            continue
        hosts.add(host)
    if len(hosts) < 10_000:
        sys.exit(f"Only {len(hosts)} hosts: the source looks broken.")
    hashes = {host_hash(h) for h in hosts}
    write(out / "phishing.bin", hashes)
    print(f"phishing.bin: {len(hashes)} hosts")


if __name__ == "__main__":
    main()
