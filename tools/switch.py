#!/usr/bin/env python3
"""Turns a One Browser feature off (or back on) for everyone, without a release.

  python3 tools/switch.py                 show the switches
  python3 tools/switch.py youtube off     turn the YouTube ad script off
  python3 tools/switch.py youtube on      and back on

This only edits switches.json. Commit and push it to main, then publish with
tools/publish_lists.sh --switches-only (no list rebuild). Without the push, the
next weekly run would put the old switches back.
Apps read the switches with the manifest once a day. Known switches:
cookieBanners, fingerprint, phishingWarnings, videoAds (the general video ad
script) and youtube (the rules made for YouTube).
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KNOWN = {"cookieBanners", "fingerprint", "phishingWarnings", "videoAds", "youtube"}


def main() -> None:
    path = ROOT / "switches.json"
    switches = json.loads(path.read_text())
    if len(sys.argv) == 1:
        for name, on in sorted(switches.items()):
            print(f"{name}: {'on' if on else 'OFF'}")
        return
    if len(sys.argv) != 3 or sys.argv[2] not in ("on", "off"):
        sys.exit(__doc__)
    name, state = sys.argv[1], sys.argv[2] == "on"
    if name not in KNOWN:
        sys.exit(f"Unknown switch {name!r}. Known: {', '.join(sorted(KNOWN))}")
    switches[name] = state
    path.write_text(json.dumps(switches, indent=1, sort_keys=True) + "\n")
    word = "on" if state else "off"
    print(f"{name} is now {word} in switches.json. To publish that, on main:\n"
          f'  git commit -m "Switch {name} {word}" switches.json && git push\n'
          "  tools/publish_lists.sh --switches-only")


if __name__ == "__main__":
    main()
