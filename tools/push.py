#!/usr/bin/env python3
"""Signs the lists in v1/ and publishes them on the branch `published`.

  python3 tools/push.py                   the set that tools/publish.py put in v1/
  python3 tools/push.py --allow-smaller   the same, even if a list is much smaller than the published one
  python3 tools/push.py --switches-only   the set that's published now, with new switches
  python3 tools/push.py --check-key       only check that the signing key is there and right

The branch gets one fresh commit each time, so the repo stays small. No other
branch is touched. The switches always come from switches.json on main on
GitHub, so a build that started earlier can't undo a newer switch.

The private key comes from LISTS_SIGNING_KEY (the key itself, on GitHub) or
from the file named in LISTS_SIGNING_KEY_FILE (on the Mac; normally
~/OneBrowser-keys/main-key.pem). It is never printed or stored.

Run it through tools/publish_lists.sh; only the workflow runs it directly.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import check_lists
import published
import signing
from published import git, warn

ROOT = Path(__file__).resolve().parent.parent
STAGE = ROOT / "build" / "published"
TIME = "%Y-%m-%dT%H:%M:%SZ"
# Older than this, the phishing list protects little and its source needs a look.
PHISHING_DAYS = 30
# The same for every publish, so nobody's own name or address gets into it.
WHO = {"NAME": "One Browser lists", "EMAIL": "41898282+github-actions[bot]@users.noreply.github.com"}


def signing_key() -> tuple[bytes, str]:
    """The private key and its public half, which the apps must know."""
    private = signing.private_key()
    public = signing.public_line(private)
    if public not in signing.trusted_keys():
        raise signing.SigningProblem(
            f"The apps don't trust this signing key. Its public half isn't in lists/list-keys.txt:\n  {public}")
    return private, public


def new_built(last: dict) -> str:
    """Now, but always later than the last one: the apps refuse a manifest that isn't."""
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0, tzinfo=None)
    if last:
        before = datetime.datetime.strptime(last["built"], TIME)
        if now <= before:
            warn(f"The published set says it was built {last['built']}, later than this computer's clock. "
                 "Using one second after that.")
            now = before + datetime.timedelta(seconds=1)
    return now.strftime(TIME)


def switches_on_main() -> dict:
    git("fetch", "-q", "origin", "refs/heads/main")
    return json.loads(git("show", "FETCH_HEAD:switches.json"))


def commit_stage() -> str:
    """A commit without parents that holds exactly what's in STAGE. Leaves the checkout alone."""
    with tempfile.TemporaryDirectory(prefix="lists-") as folder:
        env = dict(os.environ, GIT_INDEX_FILE=str(Path(folder) / "index"))
        env |= {f"GIT_{role}_{what}": value for role in ("AUTHOR", "COMMITTER") for what, value in WHO.items()}
        here = ["--git-dir", git("rev-parse", "--absolute-git-dir").decode().strip(), "--work-tree", str(STAGE)]
        # -f and autocrlf: this computer's own git settings mustn't leave out or change a file.
        subprocess.run(["git", *here, "-c", "core.autocrlf=false", "add", "-A", "-f", "."],
                       cwd=STAGE, env=env, check=True)
        tree = git("write-tree", env=env).decode().strip()
        day = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        return git("commit-tree", tree, "-m", f"Lists published {day}", env=env).decode().strip()


def check_against_last(manifest: dict, last: published.Published | None, allow_smaller: bool) -> None:
    """The build says these are fine, but it runs code from npm. What gets signed is checked here again."""
    phishing = manifest.get("phishingBuilt", "")
    check_lists.need(check_lists.days_since(phishing) > -1, f"phishingBuilt is in the future: {phishing}")
    if last and last.manifest:  # Empty if its signature was wrong.
        before = last.phishing_built()
        # Written so that comparing the text compares the times.
        check_lists.need(phishing >= before, f"the phishing list is of {phishing}, older than the published one of {before}")
        if not allow_smaller:
            check_lists.check_not_smaller(manifest, last.manifest)


def push(switches_only: bool, allow_smaller: bool) -> None:
    private, public = signing_key()
    last = published.fetch()
    if last:
        try:
            last.check()
        except (signing.SigningProblem, ValueError) as e:
            if switches_only:
                sys.exit(f"The published set can't be used: {e}.\nPublish a full rebuild: tools/publish_lists.sh")
            warn(f"The published set can't be used: {e}. It will be replaced.")
    elif switches_only:
        sys.exit("Nothing is published yet, so there are no lists to go with the switches.\n"
                 "Publish a full build first: tools/publish_lists.sh")

    shutil.rmtree(STAGE, ignore_errors=True)
    v1 = STAGE / "v1"
    if switches_only:
        manifest = dict(last.manifest)
        for name in manifest["files"]:
            (v1 / name).parent.mkdir(parents=True, exist_ok=True)
            (v1 / name).write_bytes(last.file(name))
    else:
        if not (ROOT / "v1" / "manifest.json").is_file():
            sys.exit("There's nothing in v1/ to publish. Build the lists first: python3 tools/publish.py")
        shutil.copytree(ROOT / "v1", v1)
        manifest = json.loads((v1 / "manifest.json").read_bytes())
        check_against_last(manifest, last, allow_smaller)
    shutil.copyfile(ROOT / "tools" / "published-readme.md", STAGE / "README.md")
    shutil.copyfile(ROOT / check_lists.NOTICES, STAGE / check_lists.NOTICES)

    manifest["switches"] = switches_on_main()
    manifest["built"] = new_built(last.manifest if last else {})
    data = (json.dumps(manifest, indent=1, sort_keys=True) + "\n").encode()
    (v1 / "manifest.json").write_bytes(data)
    (v1 / "manifest.signed").write_bytes(signing.sign(private, data))

    # Everything is checked in the commit itself, not in the folder: that's what phones get.
    commit = commit_stage()
    checked = check_lists.check_git_files(commit, [public])
    try:
        print("Signed and checked:", check_lists.check_contents(*checked), flush=True)
    except check_lists.Problem as e:
        if not switches_only:
            raise
        # A switch turned off in a hurry must get out even when the lists need a rebuild.
        warn(f"The lists that are already published have a problem: {e}. Publishing the switches anyway; "
             "run tools/publish_lists.sh soon to rebuild the lists.")

    # Only if the branch is still what was read above: someone else may have published since.
    lease = f"--force-with-lease={published.BRANCH}:{last.commit if last else ''}"
    if subprocess.run(["git", "push", "-q", lease, "origin", f"{commit}:{published.BRANCH}"], cwd=ROOT).returncode:
        sys.exit("GitHub didn't take it, so nothing was published. If someone else just published, run this again.")
    print("Published. Apps pick it up within a day.")

    phishing = manifest.get("phishingBuilt", manifest["built"])
    if check_lists.days_since(phishing) > PHISHING_DAYS:
        text = (f"The lists are published, but the phishing list in them is from {phishing}. Its source has given "
                "nothing new since. See SOURCE in tools/build_phishing.py")
        if not switches_only:
            sys.exit(f"{'::error::' if os.environ.get('GITHUB_ACTIONS') else ''}{text}")
        warn(text)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--switches-only", action="store_true", help="keep the published lists, change the switches")
    mode.add_argument("--check-key", action="store_true", help="only check the signing key")
    ap.add_argument("--allow-smaller", action="store_true", help="accept lists much smaller than the published ones")
    args = ap.parse_args()
    try:
        if args.check_key:
            print("The signing key is right. Its public half:", signing_key()[1])
        else:
            push(args.switches_only, args.allow_smaller)
    except (signing.SigningProblem, check_lists.Problem) as e:
        sys.exit(f"Nothing was published. {e}")
    except (KeyError, TypeError, ValueError, OSError, subprocess.CalledProcessError) as e:
        sys.exit(f"Nothing was published. {type(e).__name__}: {e}")


if __name__ == "__main__":
    main()
