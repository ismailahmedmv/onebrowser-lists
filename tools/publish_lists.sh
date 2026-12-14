#!/bin/bash
# Rebuilds the lists and publishes them as one fresh commit on main, the same
# way the (now manual) GitHub Action does. Run it on the Mac about once a
# week or month: tools/publish_lists.sh
# Needs python3 and git with push access to this repo. Leaves your checkout
# on main afterwards.
set -euo pipefail
cd "$(dirname "$0")/.."
git fetch -q origin main
git checkout -q main
git reset -q --hard origin/main
python3 tools/publish.py
git checkout -q --orphan publish
git add -A
git commit -q -m "Lists built $(date -u +%Y-%m-%d)"
git push -f origin publish:main
git checkout -q -B main publish
git branch -q -D publish
git branch -q -u origin/main main
echo "Published. Apps pick the new lists up within a week."
