#!/usr/bin/env python3
"""Rebuilds every list and writes them, with a manifest, into v1/. Pushes nothing.

  python3 tools/publish.py                  the normal build
  python3 tools/publish.py --keep-phishing  keep the phishing list that's in v1/
                                            (when its source is down)
  python3 tools/publish.py --no-app-check   without a checkout of the app repo

Needs Node with Playwright's Chromium, to leave out selectors a browser
rejects: one bad selector stops WebKit loading a whole list.
  npm install -g playwright && npx playwright install chromium

The new set is built in build/ and checked (tools/check_lists.py) before it
replaces v1/, so a broken source never replaces good lists.
"""
import argparse
import datetime
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import check_lists
import sync_from_app

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "v1"
IOS = ROOT / "ios" / "PrivacyBrowser" / "Resources"
ANDROID = ROOT / "android" / "app" / "src" / "main" / "assets"


def run(*cmd: str, env: dict | None = None) -> None:
    print("+", " ".join(cmd), flush=True)
    if subprocess.run(cmd, cwd=ROOT, env=env).returncode:
        sys.exit("The build stopped; v1/ still has the old lists.")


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


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--keep-phishing", action="store_true", help="reuse v1/common/phishing.bin")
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
    # Start clean, so nothing from an earlier build can slip in.
    for folder in (IOS, ANDROID):
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir(parents=True)
    staging = ROOT / "build" / "v1"
    shutil.rmtree(staging, ignore_errors=True)
    (staging / "common").mkdir(parents=True)

    run(sys.executable, "tools/build_blocklists.py", "--fetch", "--stats",
        "--check-selectors", "node", "tools/blocklists/check_selectors.mjs", env=env)
    if args.keep_phishing:
        print("Keeping the phishing list that's in v1/")
        shutil.copyfile(OUT / "common" / "phishing.bin", staging / "common" / "phishing.bin")
        # The list of shared hosts may have grown since that list was made.
        run(sys.executable, "tools/build_phishing.py", "--clean", str(staging / "common" / "phishing.bin"))
    else:
        run(sys.executable, "tools/build_phishing.py", str(staging / "common"))

    for source, target in ((IOS, "ios"), (ANDROID, "android")):
        shutil.copytree(source, staging / target)
    entries = {}
    for path in sorted(p for p in staging.rglob("*") if p.is_file()):
        data = path.read_bytes()
        entries[path.relative_to(staging).as_posix()] = {"sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}
    manifest = {
        "format": 1,
        "switches": read_switches(),
        "built": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": entries,
    }
    (staging / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")

    try:
        summary = check_lists.check_folder(staging)
        check_lists.check_notices((ROOT / check_lists.NOTICES).read_bytes())
    except check_lists.Problem as e:
        sys.exit(f"The new lists aren't right, so v1/ keeps the old ones: {e}")
    shutil.rmtree(OUT, ignore_errors=True)
    staging.rename(OUT)
    print("Wrote v1/:", summary)


if __name__ == "__main__":
    main()
