#!/bin/bash
# Rebuilds the lists and publishes them as one fresh commit on main, the same
# way the (now manual) GitHub Action does. Run it on the Mac about once a
# week or month: tools/publish_lists.sh
# Needs python3 and git with push access to this repo. Leaves your checkout
# on main afterwards.
#
#   tools/publish_lists.sh --switches-only   publish switch changes made with
#                                            tools/switch.py, without a rebuild
set -euo pipefail
cd "$(dirname "$0")/.."
# Keep local switch edits (tools/switch.py) across the reset below.
SAVED=$(mktemp)
if [[ -f switches.json ]]; then cp switches.json "$SAVED"; fi
git fetch -q origin main
git checkout -q main
git reset -q --hard origin/main
if [[ -s $SAVED ]]; then cp "$SAVED" switches.json; fi
rm -f "$SAVED"
if [[ ${1:-} == --switches-only ]]; then
  python3 - <<'PY'
import json
m = json.load(open("v1/manifest.json"))
m["switches"] = json.load(open("switches.json"))
open("v1/manifest.json", "w").write(json.dumps(m, indent=1, sort_keys=True) + "\n")
PY
else
  python3 tools/publish.py
fi
git checkout -q --orphan publish
git add -A
git commit -q -m "Lists built $(date -u +%Y-%m-%d)"
git push -f origin publish:main
git checkout -q -B main publish
git branch -q -D publish
git branch -q -u origin/main main
echo "Published. Apps pick it up within a day."
