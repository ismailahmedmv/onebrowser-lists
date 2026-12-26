#!/usr/bin/env python3
"""Checks that a set of lists is complete and in the formats the apps read.

  python3 tools/check_lists.py              the files in v1/
  python3 tools/check_lists.py --git REV    v1/ as committed in REV (what a push would
                                            publish, so an ignored file shows up as missing)
  python3 tools/check_lists.py --live       what phones get: downloads everything from the
                                            address the apps use

It checks the manifest (format, switches, every file listed with the right
size and SHA-256, nothing missing, nothing extra) and then reads each file
the way the apps do. Exit code 0 only if everything is right.
"""
import hashlib
import json
import re
import struct
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

from shared_hosts import shared_hosts

ROOT = Path(__file__).resolve().parent.parent
LIVE = "https://raw.githubusercontent.com/ismailahmedmv/onebrowser-lists/main/v1/"

NOTICES = "THIRD-PARTY-NOTICES.md"

FIXED = {
    "android/filters.txt", "android/cosmetic.txt",
    "ios/rules-manifest.json", "ios/blocklist-domains.txt", "ios/popup-domains.txt",
    "common/phishing.bin",
}
# The apps refuse any other shape of name.
SAFE = re.compile(r"^[a-z]+/[A-Za-z0-9._-]+$")
DOMAIN = re.compile(r"^[a-z0-9_-]+(\.[a-z0-9_-]+)+$")
WEBKIT_MAX_RULES = 150_000
WEBKIT_ACTIONS = {"block", "ignore-previous-rules", "css-display-none"}
# Smaller than this means a source broke. The real lists are several times larger.
MINIMUM = {"domains": 30_000, "patterns": 10_000, "generic": 3_000, "specific": 3_000,
           "popups": 200, "phishing": 10_000}
# Sites every person uses: a blocklist holding one of these is broken. The
# phishing list is held to the longer list in shared-hosts.txt.
NEVER_BLOCKED = {"google.com", "youtube.com", "apple.com", "microsoft.com", "github.com",
                 "wikipedia.org", "duckduckgo.com", "raw.githubusercontent.com"}


class Problem(Exception):
    pass


def need(condition, message: str) -> None:
    if not condition:
        raise Problem(message)


def safe_selector(selector: str) -> bool:
    """The apps put selectors into a style sheet; a brace could end the rule and start another."""
    return "{" not in selector and "}" not in selector


def lines_of(data: bytes, name: str) -> list[str]:
    need(data.endswith(b"\n"), f"{name}: cut off (no line end)")
    return data.decode("utf-8").split("\n")[:-1]


def domain_file(data: bytes, name: str) -> set[str]:
    lines = lines_of(data, name)
    bad = [d for d in lines if not DOMAIN.match(d)]
    need(not bad, f"{name}: not a domain: {bad[:3]}")
    need(len(set(lines)) == len(lines), f"{name}: repeated domains")
    return set(lines)


def check_filters(data: bytes) -> set[str]:
    """android/filters.txt, as FilterEngine.kt and FilterEngine.cs read it. Returns the domains."""
    name = "android/filters.txt"
    domains, patterns = set(), 0
    for number, line in enumerate(lines_of(data, name), 1):
        if not line or line[0] == "#":
            continue
        parts = line.split("\t")
        if parts[0] in ("D", "T"):
            need(len(parts) == 2 and DOMAIN.match(parts[1]), f"{name}:{number}: bad domain line")
            domains.add(parts[1])
        elif parts[0] in ("A", "B", "I"):
            need(len(parts) == 6 and parts[1].isdigit() and parts[2] in ("0", "1", "2"),
                 f"{name}:{number}: bad rule line")
            patterns += 1
        else:
            raise Problem(f"{name}:{number}: unknown line type {parts[0]!r}")
    need(len(domains) >= MINIMUM["domains"], f"{name}: only {len(domains)} domains")
    need(patterns >= MINIMUM["patterns"], f"{name}: only {patterns} pattern rules")
    return domains


def check_cosmetic(data: bytes) -> None:
    """android/cosmetic.txt, as CosmeticFilter.kt and CosmeticFilter.cs read it."""
    name = "android/cosmetic.txt"
    counts = {"G": 0, "S": 0, "X": 0}
    for number, line in enumerate(lines_of(data, name), 1):
        if not line or line[0] == "#":
            continue
        parts = line.split("\t", 2)
        need(parts[0] in counts, f"{name}:{number}: unknown line type {parts[0]!r}")
        need(len(parts) == (2 if parts[0] == "G" else 3) and all(parts), f"{name}:{number}: bad line")
        need(safe_selector(parts[-1]), f"{name}:{number}: a selector with a brace")
        counts[parts[0]] += 1
    need(counts["G"] >= MINIMUM["generic"], f"{name}: only {counts['G']} generic selectors")
    need(counts["S"] >= MINIMUM["specific"], f"{name}: only {counts['S']} site selectors")


def check_webkit_list(data: bytes, name: str, info: dict) -> None:
    need(hashlib.sha256(data).hexdigest()[:16] == info["sha"], f"{name}: isn't the file rules-manifest.json describes")
    rules = json.loads(data)
    need(isinstance(rules, list) and len(rules) == info["rules"] > 0, f"{name}: rule count differs from rules-manifest.json")
    need(len(rules) <= WEBKIT_MAX_RULES, f"{name}: {len(rules)} rules, more than WebKit takes")
    for i, rule in enumerate(rules):
        trigger, action = rule["trigger"], rule["action"]
        where = f"{name} rule {i}"
        need(trigger["url-filter"] and trigger["url-filter"].isascii(), f"{where}: bad url-filter")
        need(action["type"] in WEBKIT_ACTIONS, f"{where}: unknown action {action['type']!r}")
        if action["type"] == "css-display-none":
            need(action.get("selector"), f"{where}: no selector")
            need(safe_selector(action["selector"]), f"{where}: a selector with a brace")
        need(not ("if-domain" in trigger and "unless-domain" in trigger), f"{where}: if-domain with unless-domain")
        for domain in trigger.get("if-domain", []) + trigger.get("unless-domain", []):
            need(domain.isascii() and domain == domain.lower(), f"{where}: bad domain {domain!r}")


def host_hash(host: str) -> int:
    return struct.unpack(">Q", hashlib.sha256(host.encode()).digest()[:8])[0]


def check_phishing(data: bytes) -> None:
    """common/phishing.bin: sorted 8-byte prefixes, searched by halves in both apps."""
    name = "common/phishing.bin"
    need(len(data) % 8 == 0, f"{name}: not a whole number of 8-byte entries")
    hashes = struct.unpack(f">{len(data) // 8}Q", data)
    need(len(hashes) >= MINIMUM["phishing"], f"{name}: only {len(hashes)} entries")
    need(all(a < b for a, b in zip(hashes, hashes[1:])), f"{name}: not sorted, or has repeats")
    listed = set(hashes)
    found = sorted(h for h in shared_hosts() if host_hash(h) in listed)
    need(not found, f"{name}: lists hosts that many people share: {', '.join(found)} (python3 tools/build_phishing.py --clean FILE)")


def check(read, present: set[str] | None) -> str:
    """read(name) gives a file's bytes; present is every file there, or None if that can't be listed."""
    from switch import KNOWN
    manifest = json.loads(read("manifest.json"))
    need(manifest.get("format") == 1, "manifest.json: format isn't 1, the only one the apps read")
    switches = manifest.get("switches")
    need(isinstance(switches, dict) and set(switches) == KNOWN, f"manifest.json: switches should be {sorted(KNOWN)}")
    need(all(isinstance(v, bool) for v in switches.values()), "manifest.json: a switch isn't true or false")
    listed = set(manifest["files"])
    need(all(SAFE.match(n) and ".." not in n for n in listed), "manifest.json: a name the apps would refuse")
    need(not FIXED - listed, f"manifest.json: missing {sorted(FIXED - listed)}")
    if present is not None:
        need(not listed - present, f"in the manifest but not there: {sorted(listed - present)}")
        need(not present - listed - {"manifest.json"}, f"not in the manifest: {sorted(present - listed - {'manifest.json'})}")

    files = {}
    for name, entry in sorted(manifest["files"].items()):
        files[name] = read(name)
        need(len(files[name]) == entry["size"], f"{name}: size differs from the manifest")
        need(hashlib.sha256(files[name]).hexdigest() == entry["sha256"], f"{name}: SHA-256 differs from the manifest")

    rules = json.loads(files["ios/rules-manifest.json"])
    named = {f"ios/{info['name']}.json" for info in rules}
    extra = {n for n in listed - FIXED}
    need(named == extra, f"rules-manifest.json and the rule files differ: {sorted(named ^ extra)}")
    for kind in ("network", "cosmetic"):
        count = sum(info["name"].startswith(f"rules-{kind}-") for info in rules)
        need(count and all(f"ios/rules-{kind}-{i}.json" in named for i in range(1, count + 1)),
             f"rules-manifest.json: rules-{kind}-N should run from 1 without gaps")
    for info in rules:
        check_webkit_list(files[f"ios/{info['name']}.json"], f"ios/{info['name']}.json", info)

    android = check_filters(files["android/filters.txt"])
    check_cosmetic(files["android/cosmetic.txt"])
    ios = domain_file(files["ios/blocklist-domains.txt"], "ios/blocklist-domains.txt")
    need(ios == android, f"iOS and Android come from different builds ({len(ios ^ android)} domains differ)")
    popups = domain_file(files["ios/popup-domains.txt"], "ios/popup-domains.txt")
    need(len(popups) >= MINIMUM["popups"], f"ios/popup-domains.txt: only {len(popups)} domains")
    need(not NEVER_BLOCKED & (ios | popups), f"the blocklist holds {sorted(NEVER_BLOCKED & (ios | popups))}")
    check_phishing(files["common/phishing.bin"])
    off = [name for name, on in sorted(switches.items()) if not on]
    return (f"{len(files)} files, {len(ios)} domains, {sum(i['rules'] for i in rules)} WebKit rules, "
            f"{len(files['common/phishing.bin']) // 8} phishing hosts, built {manifest['built']}"
            + (f"; switched OFF: {', '.join(off)}" if off else ""))


def check_notices(data: bytes) -> None:
    """The licences of the sources ask for credit and their terms next to the lists."""
    text = data.decode("utf-8")
    for wanted in ("https://easylist.to/", "https://creativecommons.org/licenses/by-sa/3.0/",
                   "Mitchell Krog", "Permission is hereby granted, free of charge"):
        need(wanted in text, f"{NOTICES} doesn't have {wanted!r}")


def check_folder(folder: Path) -> str:
    present = {p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file()}
    return check(lambda name: (folder / name).read_bytes(), present)


def check_git(rev: str) -> str:
    def git(*args: str) -> bytes:
        return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True).stdout
    check_notices(git("show", f"{rev}:{NOTICES}"))
    names = git("ls-tree", "-r", "--name-only", rev, "--", "v1/").decode().splitlines()
    return check(lambda name: git("show", f"{rev}:v1/{name}"), {n.removeprefix("v1/") for n in names})


def check_live() -> str:
    def read(name: str) -> bytes:
        try:
            with urllib.request.urlopen(LIVE + name, timeout=60) as response:
                return response.read()
        except urllib.error.HTTPError as e:
            raise Problem(f"{LIVE}{name}: HTTP {e.code}. Phones get the same answer.") from e
    return check(read, None)


def main() -> None:
    args = sys.argv[1:]
    try:
        if not args:
            need((ROOT / NOTICES).is_file(), f"{NOTICES} is missing")
            check_notices((ROOT / NOTICES).read_bytes())
            print("Lists OK:", check_folder(ROOT / "v1"))
        elif args == ["--live"]:
            print("Published lists OK:", check_live())
        elif len(args) == 2 and args[0] == "--git":
            print(f"Lists in {args[1][:12]} OK:", check_git(args[1]))
        else:
            sys.exit(__doc__)
    except Problem as e:
        sys.exit(f"LISTS NOT OK: {e}")
    except (KeyError, TypeError, ValueError, OSError, subprocess.CalledProcessError) as e:
        sys.exit(f"LISTS NOT OK: {type(e).__name__}: {e}")


if __name__ == "__main__":
    main()
