#!/usr/bin/env python3
"""Rebuilds every list and writes them, with a manifest, into v1/.

The apps read v1/manifest.json, then download only files whose SHA-256
changed. Run by the weekly workflow; also fine to run by hand:
  python3 tools/publish.py
"""
import datetime
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "v1"
IOS = ROOT / "ios" / "PrivacyBrowser" / "Resources"
ANDROID = ROOT / "android" / "app" / "src" / "main" / "assets"


def run(*cmd: str) -> None:
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, cwd=ROOT)


def read_switches() -> dict:
    """switches.json: features the apps should turn off for everyone (false)."""
    switches = json.loads((ROOT / "switches.json").read_text())
    if not all(isinstance(k, str) and isinstance(v, bool) for k, v in switches.items()):
        sys.exit("switches.json must map names to true or false.")
    return switches


def main() -> None:
    IOS.mkdir(parents=True, exist_ok=True)
    ANDROID.mkdir(parents=True, exist_ok=True)
    run(sys.executable, "tools/build_blocklists.py", "--fetch")
    staging = ROOT / "build"
    shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir()
    run(sys.executable, "tools/build_phishing.py", str(staging))

    files = {}
    for src in sorted(IOS.glob("rules-*.json")) + [IOS / "blocklist-domains.txt", IOS / "popup-domains.txt"]:
        files[f"ios/{src.name}"] = src
    for src in [ANDROID / "filters.txt", ANDROID / "cosmetic.txt"]:
        files[f"android/{src.name}"] = src
    files["common/phishing.bin"] = staging / "phishing.bin"

    # Sanity checks, so a broken source never replaces good lists.
    manifest_in = json.loads((IOS / "rules-manifest.json").read_text())
    if len(manifest_in) < 2 or (ANDROID / "filters.txt").stat().st_size < 200_000:
        sys.exit("The built lists look too small; keeping the old ones.")

    shutil.rmtree(OUT, ignore_errors=True)
    entries = {}
    for name, src in files.items():
        dest = OUT / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest)
        data = dest.read_bytes()
        entries[name] = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    manifest = {
        "format": 1,
        "switches": read_switches(),
        "built": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": entries,
    }
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
    print(f"Wrote {len(entries)} files to v1/")


if __name__ == "__main__":
    main()
