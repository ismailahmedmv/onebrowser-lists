#!/usr/bin/env python3
"""Copies the list builder from the app repo, the one place where it is edited.

  python3 tools/sync_from_app.py           copy the files and record their SHA-256
  python3 tools/sync_from_app.py --check   change nothing; fail if a copy was
                                           edited here or the app repo has moved on

The app repo is $ONEBROWSER_APP, or a checkout named onebrowser, one-browser or
privacy-browser next to this one. tools/publish.py runs the check before every
build. lists/list-keys.txt, the public keys the apps trust, is copied too; what
counts there is that both files have the same keys.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path

import signing

ROOT = Path(__file__).resolve().parent.parent
LOCK = ROOT / "tools" / "from-app.json"
FILES = [
    "tools/build_blocklists.py",
    "tools/blocklists/check_selectors.mjs",
    "tools/blocklists/starter-domains.txt",
]
# Only there when we have rules of our own.
OPTIONAL = ["tools/blocklists/extra-rules.txt"]
KEYS = "lists/list-keys.txt"
# Where the apps name the remote switches.
SWITCH_SOURCES = [
    "ios/PrivacyBrowser/Blocking/RemoteSwitches.swift",
    "android/app/src/main/java/app/privacybrowser/blocking/RemoteSwitches.kt",
]


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def find_app() -> Path | None:
    named = os.environ.get("ONEBROWSER_APP")
    if named:
        app = Path(named).expanduser().resolve()
        if not (app / FILES[0]).is_file():
            sys.exit(f"ONEBROWSER_APP={named} isn't a checkout of the app repo.")
        return app
    for name in ("onebrowser", "one-browser", "privacy-browser"):
        app = ROOT.parent / name
        if (app / FILES[0]).is_file():
            return app
    return None


def wanted(base: Path) -> list[str]:
    return FILES + [f for f in OPTIONAL if (base / f).is_file()]


def app_switches(app: Path, source: str) -> set[str]:
    text = (app / source).read_text(encoding="utf-8")
    return set(re.findall(r'(?:static let|const val)\s+\w+\s*=\s*"([A-Za-z]+)"', text))


def problems(app: Path | None) -> list[str]:
    """What's out of step. With no app checkout, only edits made here can be seen."""
    if not LOCK.is_file():
        return ["tools/from-app.json is missing"]
    lock = json.loads(LOCK.read_text())
    out = []
    for name in sorted(set(lock) | set(wanted(ROOT))):
        here = ROOT / name
        if not here.is_file():
            out.append(f"{name} is missing here")
        elif digest(here) != lock.get(name):
            out.append(f"{name} was changed here; change it in the app repo instead")
    if app is None:
        return out
    for name in sorted(set(lock) | set(wanted(app))):
        there = app / name
        if not there.is_file():
            out.append(f"{name} is gone from the app repo")
        elif digest(there) != lock.get(name):
            out.append(f"{name} differs from the app repo ({app})")
    try:
        if signing.trusted_keys(ROOT / KEYS) != signing.trusted_keys(app / KEYS):
            out.append(f"{KEYS} has other keys than the app repo")
    except signing.SigningProblem as e:
        out.append(str(e))
    from switch import KNOWN
    for source in SWITCH_SOURCES:
        # The Android file also names its preferences; extra names there are fine.
        missing = KNOWN - app_switches(app, source)
        if missing:
            out.append(f"{source} doesn't know the switches {', '.join(sorted(missing))}")
    return out


def main() -> None:
    app = find_app()
    if app is None:
        sys.exit("No checkout of the app repo found. Set ONEBROWSER_APP to its folder.")
    if sys.argv[1:] == ["--check"]:
        found = problems(app)
        if found:
            sys.exit("Out of step with the app repo:\n  " + "\n  ".join(found)
                     + "\nRun: python3 tools/sync_from_app.py")
        print(f"The list builder matches {app}")
        return
    if sys.argv[1:]:
        sys.exit(__doc__)
    names = wanted(app)
    for name in OPTIONAL:
        if name not in names:
            (ROOT / name).unlink(missing_ok=True)
    for name in [*names, KEYS]:
        (ROOT / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(app / name, ROOT / name)
    LOCK.write_text(json.dumps({name: digest(ROOT / name) for name in names}, indent=1, sort_keys=True) + "\n")
    print(f"Copied {len(names) + 1} files from {app}")


if __name__ == "__main__":
    main()
