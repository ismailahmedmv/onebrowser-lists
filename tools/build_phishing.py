#!/usr/bin/env python3
"""Build the phishing and malware site list the apps check before opening a page.

Source: Phishing.Database (MIT licence), active phishing domains.
Output: phishing.bin, the first 8 bytes of SHA-256 of each lowercased host,
as big-endian 64-bit numbers, sorted, without repeats. The apps check a
page's host and each parent domain with a binary search; the hosts
themselves aren't shipped, which keeps the file small.

Usage: python3 tools/build_phishing.py OUT_DIR
"""
import hashlib
import struct
import sys
import urllib.request
from pathlib import Path

# Since December 2026 the project serves its lists from its own site and keeps
# only their checksums on GitHub (see its README). One download per build:
# the site limits how often an address may ask.
SOURCE = "https://phish.co.za/latest/phishing-domains-ACTIVE.txt"
CHECKSUM = "https://raw.githubusercontent.com/Phishing-Database/checksums/refs/heads/master/phishing-domains-ACTIVE.txt.sha256"
# Never warn about these, even if a list says so by mistake.
NEVER = {
    "google.com", "youtube.com", "facebook.com", "apple.com", "microsoft.com", "github.com",
    "githubusercontent.com", "amazon.com", "wikipedia.org", "cloudflare.com", "duckduckgo.com",
    "docs.google.com", "drive.google.com", "sites.google.com", "forms.gle", "web.app",
    "firebaseapp.com", "pages.dev", "workers.dev", "netlify.app", "vercel.app", "blogspot.com",
}


def host_hash(host: str) -> int:
    return struct.unpack(">Q", hashlib.sha256(host.encode()).digest()[:8])[0]


def fetch(url: str) -> bytes:
    print(f"downloading {url}", flush=True)
    request = urllib.request.Request(url, headers={"User-Agent": "list-builder"})
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            return response.read()
    except OSError as e:
        sys.exit(f"{url}: {e}\nTo publish without a new phishing list: python3 tools/publish.py --keep-phishing")


def main() -> None:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    out.mkdir(parents=True, exist_ok=True)
    expected = fetch(CHECKSUM).decode().split()[0].lower()
    data = fetch(SOURCE)
    if hashlib.sha256(data).hexdigest() != expected:
        sys.exit("The phishing list doesn't match its published checksum. It may just have been "
                 "updated: try again in an hour, or keep the old one (--keep-phishing).")
    hosts = set()
    for raw in data.decode("utf-8", "replace").splitlines():
        host = raw.strip().lower().rstrip(".")
        if not host or host.startswith("#") or " " in host or "." not in host:
            continue
        if host.startswith("www."):
            host = host[4:]
        if host in NEVER:
            continue
        hosts.add(host)
    if len(hosts) < 10_000:
        sys.exit(f"Only {len(hosts)} hosts: the source looks broken, keeping the old list.")
    hashes = sorted({host_hash(h) for h in hosts})
    (out / "phishing.bin").write_bytes(b"".join(struct.pack(">Q", h) for h in hashes))
    print(f"phishing.bin: {len(hashes)} hosts")


if __name__ == "__main__":
    main()
