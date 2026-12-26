"""The lists that are published now: the branch `published` on GitHub.

It holds v1/ with the licence notices and a short README, always as one single
commit. main only has the tools and the switches.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import signing

ROOT = Path(__file__).resolve().parent.parent
BRANCH = "refs/heads/published"
COPY = "refs/remotes/origin/published"


def warn(text: str) -> None:
    """On GitHub, warnings also show at the top of the run's page."""
    print(("::warning::" if os.environ.get("GITHUB_ACTIONS") else "WARNING: ") + text, flush=True)


def git(*args: str, **options) -> bytes:
    return subprocess.run(["git", *args], cwd=ROOT, check=True, stdout=subprocess.PIPE, **options).stdout


class Published:
    def __init__(self, commit: str) -> None:
        self.commit = commit
        self.manifest: dict = {}

    def read(self, name: str) -> bytes:
        try:
            return git("show", f"{self.commit}:v1/{name}", stderr=subprocess.DEVNULL)
        except subprocess.CalledProcessError as e:
            raise signing.SigningProblem(f"the published set has no {name}") from e

    def check(self) -> "Published":
        """Reads the manifest. Raises SigningProblem unless a trusted key signed it."""
        self.manifest = json.loads(signing.open_signed(self.read("manifest.signed"), signing.trusted_keys()))
        return self

    def file(self, name: str) -> bytes:
        """A list, exactly as it was signed. Needs check() first."""
        data = self.read(name)
        if hashlib.sha256(data).hexdigest() != self.manifest["files"][name]["sha256"]:
            raise signing.SigningProblem(f"the published {name} isn't the one that was signed")
        return data

    def phishing_built(self) -> str:
        return self.manifest.get("phishingBuilt", self.manifest["built"])


def fetch() -> Published | None:
    """Gets the published set from GitHub; None if nothing was ever published."""
    asked = subprocess.run(["git", "ls-remote", "--exit-code", "origin", BRANCH], cwd=ROOT, stdout=subprocess.DEVNULL)
    if asked.returncode == 2:
        return None
    if asked.returncode:
        # Not the same as "nothing there": going on could lose the last good lists.
        sys.exit("GitHub couldn't be asked for the published lists. Nothing was changed.")
    git("fetch", "-q", "origin", f"+{BRANCH}:{COPY}")
    return Published(git("rev-parse", COPY).decode().strip())
