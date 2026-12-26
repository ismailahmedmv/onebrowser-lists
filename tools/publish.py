#!/usr/bin/env python3
"""Rebuilds every list and writes them, with a manifest, into v1/. Pushes nothing.

  python3 tools/publish.py                  the normal build
  python3 tools/publish.py --keep-phishing  keep the phishing list that's published
                                            now, without asking its source
  python3 tools/publish.py --allow-smaller  accept lists much smaller than the
                                            published ones, if that's right
  python3 tools/publish.py --no-app-check   without a checkout of the app repo

If the phishing source is down, the published list is kept anyway. If another
source is down, the build stops and the published lists stay as they are.
tools/push.py signs and publishes the result.

Needs Node with Playwright's Chromium, to leave out selectors a browser
rejects: one bad selector stops WebKit loading a whole list.
  npm install -g playwright && npx playwright install chromium

The new set is built in build/ and checked (tools/check_lists.py) before it
replaces v1/, so a broken source never replaces good lists.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import check_lists
import published
import signing
import sync_from_app
from published import warn

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "v1"
IOS = ROOT / "ios" / "PrivacyBrowser" / "Resources"
ANDROID = ROOT / "android" / "app" / "src" / "main" / "assets"
PHISHING = "common/phishing.bin"
RETRY_WAIT = 60


def works(*cmd: str, env: dict | None = None) -> bool:
    print("+", " ".join(cmd), flush=True)
    return subprocess.run(cmd, cwd=ROOT, env=env).returncode == 0


def run(*cmd: str, env: dict | None = None, tries: int = 1) -> None:
    for left in reversed(range(tries)):
        if works(*cmd, env=env):
            return
        if left:
            print(f"That didn't work. Trying again in {RETRY_WAIT} seconds.", flush=True)
            time.sleep(RETRY_WAIT)
    sys.exit("The build stopped. The published lists stay as they are.")


def selector_checker_env() -> dict:
    """The environment in which node finds Playwright, which is usually installed globally."""
    if not shutil.which("node"):
        sys.exit("Node isn't installed (brew install node); it checks the selectors.")
    env = dict(os.environ)
    if shutil.which("npm"):
        root = subprocess.run(["npm", "root", "-g"], capture_output=True, text=True).stdout.strip()
        env["NODE_PATH"] = os.pathsep.join(p for p in (env.get("NODE_PATH"), root) if p)
    if subprocess.run(["node", "-e", "require('playwright')"], env=env, cwd=ROOT, capture_output=True).returncode:
        sys.exit("Playwright isn't installed: npm install -g playwright && npx playwright install chromium")
    return env


def read_switches() -> dict:
    """switches.json: features the apps should turn off for everyone (false)."""
    return json.loads((ROOT / "switches.json").read_text())


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def last_published() -> published.Published | None:
    """The set to compare with, and to take the phishing list from if its source is down."""
    last = published.fetch()
    if last is None:
        print("Nothing is published yet, so there's nothing to compare with.")
        return None
    try:
        last.check().file(PHISHING)
        return last
    except signing.SigningProblem as e:
        # Not used for anything: whatever is taken from it would be signed again.
        warn(f"The published set can't be used: {e}.")
        return None


def build_phishing(out: Path, last: published.Published | None, keep: bool, allow_smaller: bool) -> str:
    """Puts a phishing list in out, a new one if there is a good one. Returns when it last changed."""
    target = out / "phishing.bin"
    if keep:
        reason = "asked to"
    elif not works(sys.executable, "tools/build_phishing.py", str(out)):
        reason = "its source didn't give a good one"
    elif last and not allow_smaller and check_lists.much_smaller(
            target.stat().st_size, last.manifest["files"][PHISHING]["size"]):
        reason = "the new one is much smaller (if that's right, use --allow-smaller)"
    elif last and target.read_bytes() == last.file(PHISHING):
        # A source that always gives the same list has stopped, so its age keeps counting.
        return last.phishing_built()
    else:
        return utc_now()
    if last is None:
        sys.exit(f"No new phishing list ({reason}), and no published one to keep.")
    warn(f"Keeping the phishing list of {last.phishing_built()}: {reason}.")
    target.write_bytes(last.file(PHISHING))
    # The list of shared hosts may have grown since that list was made.
    run(sys.executable, "tools/build_phishing.py", "--clean", str(target))
    return last.phishing_built()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--keep-phishing", action="store_true", help="keep the published phishing list")
    ap.add_argument("--allow-smaller", action="store_true", help="accept lists much smaller than the published ones")
    ap.add_argument("--no-app-check", action="store_true", help="don't compare the builder with the app repo")
    args = ap.parse_args()

    app = None if args.no_app_check else sync_from_app.find_app()
    if app is None and not args.no_app_check:
        sys.exit("No checkout of the app repo found, so its list builder can't be compared with the copy here.\n"
                 "Set ONEBROWSER_APP to its folder, or pass --no-app-check.")
    drift = sync_from_app.problems(app)
    if drift:
        sys.exit("The list builder is out of step with the app repo:\n  " + "\n  ".join(drift)
                 + "\nRun: python3 tools/sync_from_app.py, look at the change and commit it.")

    env = selector_checker_env()
    last = last_published()
    # Start clean, so nothing from an earlier build can slip in.
    for folder in (IOS, ANDROID):
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir(parents=True)
    staging = ROOT / "build" / "v1"
    shutil.rmtree(staging, ignore_errors=True)
    (staging / "common").mkdir(parents=True)

    run(sys.executable, "tools/build_blocklists.py", "--fetch", "--stats",
        "--check-selectors", "node", "tools/blocklists/check_selectors.mjs", env=env, tries=3)
    phishing_built = build_phishing(staging / "common", last, args.keep_phishing, args.allow_smaller)

    for source, target in ((IOS, "ios"), (ANDROID, "android")):
        shutil.copytree(source, staging / target)
    entries = {}
    for path in sorted(p for p in staging.rglob("*") if p.is_file()):
        data = path.read_bytes()
        entries[path.relative_to(staging).as_posix()] = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    manifest = {
        "format": 1,
        # tools/push.py sets these two again when it publishes.
        "switches": read_switches(),
        "built": utc_now(),
        # When the phishing list last changed. The apps don't read this.
        "phishingBuilt": phishing_built,
        "files": entries,
    }
    (staging / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")

    try:
        summary = check_lists.check_folder(staging)
        check_lists.check_notices((ROOT / check_lists.NOTICES).read_bytes())
        if last and not args.allow_smaller:
            check_lists.check_not_smaller(manifest, last.manifest)
    except check_lists.Problem as e:
        sys.exit(f"The new lists aren't right, so nothing changes: {e}")
    shutil.rmtree(OUT, ignore_errors=True)
    staging.rename(OUT)
    print("Wrote v1/:", summary)


if __name__ == "__main__":
    main()
