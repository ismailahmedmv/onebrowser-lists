#!/bin/bash
# Rebuilds the lists on the Mac and publishes them on the branch `published`.
# GitHub does the same by itself every week (.github/workflows/lists.yml), so
# this is only for when something can't wait or GitHub can't do it:
#
#   tools/publish_lists.sh                   rebuild, check, sign and publish
#   tools/publish_lists.sh --build-only      rebuild and check, publish nothing
#   tools/publish_lists.sh --switches-only   publish the switches on main,
#                                            without a rebuild
#   Add to a rebuild:
#   --keep-phishing   keep the phishing list that's published now
#   --allow-smaller   accept lists much smaller than the published ones
#
# Needs python3, Node with Playwright (see tools/publish.py) and a checkout of
# the app repo next to this one. Publishing also needs git with push access to
# this repo and the signing key (see tools/make_keys.sh). --switches-only
# needs neither Node nor the app repo.
#
# main is never changed. What's published always comes from the main that's on
# GitHub, or the next weekly run would undo it.
set -euo pipefail
cd "$(dirname "$0")/.."

MODE=all
BUILD_ARGS=()
PUSH_ARGS=()
for arg in "$@"; do
  case $arg in
    --build-only) MODE=build ;;
    --switches-only) MODE=switches ;;
    --keep-phishing) BUILD_ARGS+=("$arg") ;;
    --allow-smaller) BUILD_ARGS+=("$arg"); PUSH_ARGS+=("$arg") ;;
    *) sed -n '2,20p' tools/publish_lists.sh; exit 1 ;;
  esac
done

if [[ $MODE == build ]]; then
  python3 tools/publish.py ${BUILD_ARGS[@]+"${BUILD_ARGS[@]}"}
  echo "Built and checked. Nothing was published."
  exit 0
fi

if ! git diff --quiet HEAD --; then
  echo "Commit and push these changes to main first, or undo them. Nothing was published."
  git diff --stat HEAD --
  exit 1
fi
git fetch -q origin refs/heads/main
if [[ $(git rev-parse HEAD) != $(git rev-parse FETCH_HEAD) ]]; then
  echo "This checkout isn't the same as main on GitHub. Run git pull on main, or push"
  echo "your commits to main, then try again. Nothing was published."
  exit 1
fi

# Before the build, which takes minutes.
python3 tools/push.py --check-key
if [[ $MODE == switches ]]; then
  python3 tools/push.py --switches-only
else
  python3 tools/publish.py ${BUILD_ARGS[@]+"${BUILD_ARGS[@]}"}
  python3 tools/push.py ${PUSH_ARGS[@]+"${PUSH_ARGS[@]}"}
fi
echo "Check what phones get, in about five minutes: python3 tools/check_lists.py --live"
