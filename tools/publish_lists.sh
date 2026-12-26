#!/bin/bash
# Rebuilds the lists, checks them and publishes them as one fresh commit on
# main. Run it on the Mac about once a week or month:
#
#   tools/publish_lists.sh                   rebuild, check and publish
#   tools/publish_lists.sh --build-only      rebuild and check, publish nothing
#   tools/publish_lists.sh --switches-only   publish switch changes made with
#                                            tools/switch.py, without a rebuild
#   Add --keep-phishing to a rebuild when the phishing source is down.
#
# Needs python3, Node with Playwright (see tools/publish.py), a checkout of the
# app repo next to this one, and git with push access to this repo.
#
# It publishes the branch you are on, so main always has the tools that made
# the lists. main gets a new single commit each time, which keeps the repo
# small; it is replaced only if nobody else has published since the fetch.
set -euo pipefail
cd "$(dirname "$0")/.."

MODE=all
BUILD_ARGS=()
for arg in "$@"; do
  case $arg in
    --build-only) MODE=build ;;
    --switches-only) MODE=switches ;;
    --keep-phishing) BUILD_ARGS+=("$arg") ;;
    *) sed -n '2,17p' "$0"; exit 1 ;;
  esac
done

if [[ $MODE == build ]]; then
  python3 tools/publish.py ${BUILD_ARGS[@]+"${BUILD_ARGS[@]}"}
  echo "Built and checked. Nothing was published."
  exit 0
fi

# Only the switches and the built lists may be uncommitted: anything else
# would be published without anyone having looked at it.
if ! git diff --quiet HEAD -- . ':!switches.json' ':!v1'; then
  echo "Commit or undo these changes first:"
  git diff --stat HEAD -- . ':!switches.json' ':!v1'
  exit 1
fi

BEFORE=$(git rev-parse -q --verify origin/main || true)
git fetch -q origin main
REMOTE=$(git rev-parse origin/main)
if ! git merge-base --is-ancestor "$REMOTE" HEAD; then
  if [[ $(git rev-parse HEAD) != "$BEFORE" ]]; then
    echo "origin/main has something this branch doesn't. Merge or rebase first; nothing was published."
    exit 1
  fi
  # This checkout is the previous publish: move to the newest, keeping switch edits.
  SAVED=$(mktemp)
  cp switches.json "$SAVED"
  git reset -q --hard "$REMOTE"
  cp "$SAVED" switches.json
  rm -f "$SAVED"
fi

if [[ $MODE == switches ]]; then
  # The lists stay exactly as published; only the manifest's switches change.
  git checkout -q "$REMOTE" -- v1
  python3 - <<'PY'
import json
m = json.load(open("v1/manifest.json"))
m["switches"] = json.load(open("switches.json"))
open("v1/manifest.json", "w").write(json.dumps(m, indent=1, sort_keys=True) + "\n")
PY
else
  python3 tools/publish.py ${BUILD_ARGS[@]+"${BUILD_ARGS[@]}"}
fi

git add -A -- v1 switches.json
COMMIT=$(git commit-tree "$(git write-tree)" -m "Lists built $(date -u +%Y-%m-%d)")
# Checks the commit itself, not the folder: a file git ignores would be
# missing for phones although it is here.
if ! python3 tools/check_lists.py --git "$COMMIT"; then
  if [[ $MODE == switches ]]; then
    # A switch turned off in a hurry must get out even when the lists need a rebuild.
    echo "WARNING: the lists that are already published have the problem above. Publishing the switches anyway;"
    echo "run tools/publish_lists.sh soon to rebuild the lists."
  else
    echo "Nothing was published."
    exit 1
  fi
fi

git push -q --force-with-lease="main:$REMOTE" origin "$COMMIT:refs/heads/main"
git checkout -q -B main "$COMMIT"
git fetch -q origin main
git branch -q -u origin/main main
echo "Published. Apps pick it up within a day (Windows within a week)."
echo "Check what phones get, in about five minutes: python3 tools/check_lists.py --live"
