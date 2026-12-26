#!/usr/bin/env python3
"""Tests signing and publishing from end to end: python3 tools/test_publish.py

Everything happens in a temporary folder: a copy of this repo, a bare repo that
stands in for GitHub, throwaway keys and small made-up lists. It needs git,
bash and openssl, but no internet, browser or real key. It takes a minute or two.
"""
import base64
import datetime
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.dont_write_bytecode = True
TIME = "%Y-%m-%dT%H:%M:%SZ"

# Loaded by every python that runs in the test: downloads come from a folder.
NO_INTERNET = '''
import io, os, time, urllib.error, urllib.request
def urlopen(request, timeout=None):
    url = getattr(request, "full_url", request)
    path = os.path.join(os.environ["TEST_SOURCES"], url.rsplit("/", 1)[1])
    if not os.path.exists(path):
        raise urllib.error.URLError("this source is down")
    return open(path, "rb")
urllib.request.urlopen = urlopen
time.sleep = lambda seconds: None
'''


def sha256(data: bytes) -> str:
    import hashlib
    return hashlib.sha256(data).hexdigest()


class Publishing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = Path(tempfile.mkdtemp(prefix="lists-test-"))
        cls.addClassCleanup(shutil.rmtree, cls.home, ignore_errors=True)
        cls.keys, cls.sources, stubs = cls.home / "keys", cls.home / "sources", cls.home / "stubs"
        for folder in (cls.sources, stubs):
            folder.mkdir()
        (stubs / "sitecustomize.py").write_text(NO_INTERNET)
        # Stands in for Node with a browser that likes every selector.
        (stubs / "node").write_text('#!/bin/sh\ncase "$*" in *check_selectors*) echo "[]" ;; esac\n')
        (stubs / "npm").write_text("#!/bin/sh\n")
        for name in ("node", "npm"):
            (stubs / name).chmod(0o755)
        cls.env = {k: v for k, v in os.environ.items() if not k.startswith(("LISTS_", "GITHUB_", "GIT_"))}
        cls.env |= {"PATH": f"{stubs}{os.pathsep}{os.environ['PATH']}", "PYTHONPATH": str(stubs),
                    "PYTHONDONTWRITEBYTECODE": "1", "TEST_SOURCES": str(cls.sources), "HOME": str(cls.home),
                    "ONEBROWSER_APP": str(cls.home / "app"),
                    "GIT_AUTHOR_NAME": "Test", "GIT_AUTHOR_EMAIL": "test@example.com",
                    "GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.com",
                    "LISTS_SIGNING_KEY_FILE": str(cls.keys / "main-key.pem")}
        cls.make_sources()

        made = subprocess.run(["bash", str(ROOT / "tools/make_keys.sh"), str(cls.keys)],
                              env=cls.env, capture_output=True, text=True)
        assert made.returncode == 0, made.stdout + made.stderr
        cls.printed = made.stdout
        public = (cls.keys / "public-keys.txt").read_text()

        cls.work, cls.github = cls.home / "lists", cls.home / "github.git"
        names = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=ROOT,
                               capture_output=True, text=True, check=True).stdout.split("\0")
        for name in filter(None, names):
            if (ROOT / name).is_file():
                (cls.work / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(ROOT / name, cls.work / name)
        with open(cls.work / "lists/list-keys.txt", "a") as f:
            f.write(public)
        subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(cls.github)], check=True, env=cls.env)
        cls.git("init", "-q", "-b", "main")
        cls.git("remote", "add", "origin", str(cls.github))
        cls.git("add", "-A")
        cls.git("commit", "-q", "-m", "Tools")
        cls.git("push", "-q", "origin", "main")
        cls.make_app()
        cls.main = cls.branches()["main"]
        first = subprocess.run(["bash", "tools/publish_lists.sh"], cwd=cls.work, env=cls.env,
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        assert first.returncode == 0 and "Nothing is published yet" in first.stdout, first.stdout
        cls.good = cls.branches()["published"]
        assert cls.branches() == {"main": cls.main, "published": cls.good}

    @classmethod
    def make_app(cls):
        """As much of the app repo as the tools compare with."""
        copied = [*json.loads((ROOT / "tools/from-app.json").read_text()), "lists/list-keys.txt"]
        for name in copied:
            (cls.home / "app" / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(cls.work / name, cls.home / "app" / name)
        switches = json.loads((ROOT / "switches.json").read_text())
        for name in ("ios/PrivacyBrowser/Blocking/RemoteSwitches.swift",
                     "android/app/src/main/java/app/privacybrowser/blocking/RemoteSwitches.kt"):
            (cls.home / "app" / name).parent.mkdir(parents=True, exist_ok=True)
            (cls.home / "app" / name).write_text("".join(f'static let {s} = "{s}"\n' for s in switches))

    @classmethod
    def make_sources(cls, blocked=31_000, phishing=12_000):
        """Lists just large enough to pass the checks."""
        lines = ["[Adblock Plus 2.0]"]
        lines += [f"||ads{i}.example{i % 97}.com^" for i in range(blocked)]
        lines += [f"/banner{i}/*$image" for i in range(11_000)]
        lines += [f"||pop{i}.example.net^$popup" for i in range(300)]
        lines += [f"##.ad-box-{i}" for i in range(3_500)]
        lines += [f"site{i}.com##.ad-of-site-{i}" for i in range(3_500)]
        (cls.sources / "easylist.txt").write_text("\n".join(lines) + "\n")
        (cls.sources / "easyprivacy.txt").write_text(
            "\n".join(["[Adblock Plus 2.0]", *(f"||track{i}.example.org^" for i in range(25_000))]) + "\n")
        (cls.sources / "public_suffix_list.dat").write_text(
            "\n".join(["github.io", *(f"suffix{i}" for i in range(6_000))]) + "\n")
        cls.make_phishing(phishing)

    @classmethod
    def make_phishing(cls, count, first=0):
        data = "".join(f"login{i}.phish.test\n" for i in range(first, first + count)).encode()
        (cls.sources / "phishing-domains-ACTIVE.txt").write_bytes(data)
        (cls.sources / "phishing-domains-ACTIVE.txt.sha256").write_text(sha256(data) + "  list\n")

    @classmethod
    def git(cls, *args, at=None):
        return subprocess.run(["git", *args], cwd=at or cls.work, env=cls.env, check=True,
                              capture_output=True).stdout

    def run_tool(self, *command, ok=True, **env):
        done = subprocess.run(command, cwd=self.work, env=self.env | env, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True)
        self.assertEqual(done.returncode == 0, ok, done.stdout)
        return done.stdout

    def publish(self, *args, ok=True, **env):
        return self.run_tool("bash", "tools/publish_lists.sh", *args, ok=ok, **env)

    def published(self, name="manifest.signed"):
        return self.git("show", f"published:v1/{name}", at=self.github)

    def manifest(self):
        return json.loads(self.published().split(b"\n", 1)[1])

    @classmethod
    def branches(cls):
        return dict(line.split()[::-1] for line in
                    cls.git("for-each-ref", "--format=%(objectname) %(refname:short)", at=cls.github).decode().splitlines())

    def republish(self, change, sign=False):
        """Replaces the published set by hand: change(folder) edits a copy of it."""
        folder = self.home / "by-hand"
        shutil.rmtree(folder, ignore_errors=True)
        self.git("clone", "-q", "-b", "published", str(self.github), str(folder))
        change(folder / "v1")
        if sign:
            data = (folder / "v1/manifest.json").read_bytes()
            (folder / "v1/data").write_bytes(data)
            signature = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(self.keys / "main-key.pem"),
                                        str(folder / "v1/data")], check=True, capture_output=True).stdout
            (folder / "v1/data").unlink()
            (folder / "v1/manifest.signed").write_bytes(base64.b64encode(signature) + b"\n" + data)
        self.git("commit", "-q", "-a", "--amend", "-m", "By hand", at=folder)
        self.git("push", "-q", "-f", "origin", "published", at=folder)

    def set_manifest(self, **values):
        def change(v1):
            manifest = json.loads((v1 / "manifest.json").read_text()) | values
            (v1 / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True) + "\n")
        self.republish(change, sign=True)

    def setUp(self):
        """Every test starts with a good published set, the usual sources and main as it was."""
        self.make_phishing(12_000)
        self.git("push", "-q", "-f", "origin", f"{self.main}:refs/heads/main")
        self.git("reset", "-q", "--hard", self.main)
        self.git("update-ref", "refs/heads/published", self.good, at=self.github)

    def test_published_set(self):
        """One fresh commit with only v1/, the README and the notices; signed; main as it was."""
        self.assertEqual(self.git("rev-list", "--count", "published", at=self.github).strip(), b"1")
        names = self.git("ls-tree", "--name-only", "published", at=self.github).decode().split()
        self.assertEqual(names, ["README.md", "THIRD-PARTY-NOTICES.md", "v1"])
        signature, manifest = self.published().split(b"\n", 1)
        self.assertEqual(manifest, self.published("manifest.json"))
        self.assertEqual(base64.b64decode(signature, validate=True)[0], 0x30)
        self.git("fetch", "-q", "origin", "+published:refs/remotes/origin/published")
        self.assertIn("OK", self.run_tool("python3", "tools/check_lists.py", "--git", "origin/published"))
        who = self.git("log", "-1", "--format=%an %ae %cn %ce", "published", at=self.github).decode()
        self.assertNotIn("test@example.com", who)
        self.assertEqual(self.git("status", "--porcelain"), b"")

        # Again, with a new phishing list: a new commit without the old one, and a later time.
        before = self.manifest()
        self.make_phishing(12_000, first=50)
        self.publish()
        after = self.manifest()
        self.assertGreater(after["built"], before["built"])
        self.assertGreater(after["phishingBuilt"], before["phishingBuilt"])
        self.assertEqual(self.git("rev-list", "--count", "published", at=self.github).strip(), b"1")
        self.assertEqual(self.branches()["main"], self.main)

    def test_app_sample_format(self):
        """The signed sample in the app repo, which its own tests read, opens here too."""
        sys.path.insert(0, str(ROOT / "tools"))
        import signing
        sample = Path(os.environ.get("ONEBROWSER_APP", ROOT.parent / "onebrowser")) / "tools/testdata"
        if not (sample / "manifest.signed").is_file():
            self.skipTest("no checkout of the app repo")
        keys = signing.trusted_keys(sample / "list-test-key.txt")
        signed = (sample / "manifest.signed").read_bytes()
        self.assertEqual(json.loads(signing.open_signed(signed, keys))["format"], 1)
        with self.assertRaises(signing.SigningProblem):
            signing.open_signed(signed.replace(b"2027", b"2028"), keys)

    def test_build_only(self):
        self.publish("--build-only")
        self.assertEqual(self.branches(), {"main": self.main, "published": self.good})

    def test_switches_only(self):
        before = self.manifest()
        self.run_tool("python3", "tools/switch.py", "youtube", "off")
        self.assertIn("Commit and push", self.publish("--switches-only", ok=False))
        self.git("commit", "-q", "-a", "-m", "Switch youtube off")
        self.assertIn("isn't the same as main", self.publish("--switches-only", ok=False))
        self.assertEqual(self.branches()["published"], self.good)
        self.git("push", "-q", "origin", "main")
        main = self.branches()["main"]
        # Without the app repo, Node or the sources.
        self.publish("--switches-only", ONEBROWSER_APP="/nowhere", TEST_SOURCES="/nowhere")
        after = self.manifest()
        self.assertFalse(after["switches"]["youtube"])
        self.assertGreater(after["built"], before["built"])
        self.assertEqual(after["files"], before["files"])
        self.assertEqual(after["phishingBuilt"], before["phishingBuilt"])
        self.assertEqual(self.branches()["main"], main)

    def test_switches_go_out_when_lists_need_a_rebuild(self):
        with open(self.work / "tools/shared-hosts.txt", "a") as f:
            f.write("login7.phish.test\n")
        self.git("commit", "-q", "-a", "-m", "Another shared host")
        self.git("push", "-q", "origin", "main")
        self.assertIn("Publishing the switches anyway", self.publish("--switches-only"))
        self.assertNotEqual(self.branches()["published"], self.good)

    def test_phishing_source_down(self):
        (self.sources / "phishing-domains-ACTIVE.txt").unlink()
        old = self.published("common/phishing.bin")
        self.assertIn("Keeping the phishing list", self.publish())
        self.assertEqual(self.published("common/phishing.bin"), old)
        self.assertNotEqual(self.branches()["published"], self.good)
        # Too long ago: published all the same, but the run counts as failed.
        then = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=31)).strftime(TIME)
        self.set_manifest(phishingBuilt=then)
        before = self.manifest()["built"]
        self.assertIn(f"phishing list in them is from {then}", self.publish(ok=False))
        self.assertGreater(self.manifest()["built"], before)
        self.assertEqual(self.manifest()["phishingBuilt"], then)
        # Switches still go out without an error.
        self.assertIn("WARNING", self.publish("--switches-only"))
        # A source that gives the same list week after week has stopped too.
        self.make_phishing(12_000)
        self.publish(ok=False)
        self.make_phishing(12_001)
        self.publish()

    def test_phishing_source_much_smaller(self):
        self.make_phishing(20_000)
        self.publish()
        self.make_phishing(11_000)
        self.assertIn("much smaller", self.publish())
        self.assertEqual(len(self.published("common/phishing.bin")), 20_000 * 8)
        self.publish("--allow-smaller")
        self.assertEqual(len(self.published("common/phishing.bin")), 11_000 * 8)

    def test_broken_ad_list(self):
        self.addCleanup(self.make_sources)
        good = (self.sources / "easyprivacy.txt").read_bytes()
        (self.sources / "easyprivacy.txt").unlink()
        self.assertIn("Trying again", self.publish(ok=False))
        (self.sources / "easyprivacy.txt").write_bytes(b"<html>Not found</html>")
        self.publish(ok=False)
        # Looks like a list, but most of it is gone.
        (self.sources / "easyprivacy.txt").write_bytes(b"[Adblock Plus 2.0]\n" + b"! nothing here\n" * 40_000)
        self.assertIn("much smaller than what's published", self.publish(ok=False))
        self.assertEqual(self.branches(), {"main": self.main, "published": self.good})
        (self.sources / "easyprivacy.txt").write_bytes(good)

    def test_keys(self):
        missing = str(self.home / "none.pem")
        self.assertIn("No signing key", self.publish(ok=False, LISTS_SIGNING_KEY_FILE=missing))
        stranger = self.home / "stranger.pem"
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(stranger)], check=True)
        self.assertIn("don't trust", self.publish(ok=False, LISTS_SIGNING_KEY_FILE=str(stranger)))
        self.assertIn("P-256", self.publish(ok=False, LISTS_SIGNING_KEY="nonsense"))
        inside = self.work / "main-key.pem"
        shutil.copy(self.keys / "main-key.pem", inside)
        self.addCleanup(inside.unlink)
        self.assertIn("inside the repo", self.publish(ok=False, LISTS_SIGNING_KEY_FILE=str(inside)))
        self.assertEqual(self.branches()["published"], self.good)
        # As GitHub hands it over, with whatever pasting did to the line ends. Then the spare.
        for name in ("main-key.pem", "spare-key.pem"):
            text = (self.keys / name).read_text()
            out = self.publish("--switches-only", LISTS_SIGNING_KEY="\r\n" + text.replace("\n", " \r\n"),
                               LISTS_SIGNING_KEY_FILE=missing)
            self.assertNotIn(text.splitlines()[1], out)

    def test_tampered_published_set(self):
        """Nothing from a set that was changed by hand gets signed again."""
        def other_list(v1):
            (v1 / "common/phishing.bin").write_bytes(bytes(8) + (v1 / "common/phishing.bin").read_bytes())

        def other_list_and_manifest(v1):
            other_list(v1)
            manifest = json.loads((v1 / "manifest.json").read_text())
            data = (v1 / "common/phishing.bin").read_bytes()
            manifest["files"]["common/phishing.bin"] = {"sha256": sha256(data), "size": len(data)}
            manifest["built"] = "9999-12-31T23:59:59Z"
            text = json.dumps(manifest, indent=1, sort_keys=True) + "\n"
            (v1 / "manifest.json").write_text(text)
            signature = (v1 / "manifest.signed").read_bytes().split(b"\n", 1)[0]
            (v1 / "manifest.signed").write_bytes(signature + b"\n" + text.encode())

        for change in (other_list, other_list_and_manifest):
            self.republish(change)
            bad = self.branches()["published"]
            self.git("fetch", "-q", "origin", "+published:refs/remotes/origin/published")
            self.assertIn("NOT OK", self.run_tool("python3", "tools/check_lists.py", "--git", "origin/published", ok=False))
            self.publish("--switches-only", ok=False)
            (self.sources / "phishing-domains-ACTIVE.txt").unlink()
            self.assertIn("no published one to keep", self.publish(ok=False))
            self.assertEqual(self.branches()["published"], bad)
            self.make_phishing(12_000)
            self.publish()  # A full rebuild takes nothing from it, and puts things right.
            self.assertLess(self.manifest()["built"], "9999")
            self.git("fetch", "-q", "origin", "+published:refs/remotes/origin/published")
            self.run_tool("python3", "tools/check_lists.py", "--git", "origin/published")

    def test_tampered_build(self):
        """A list changed between the build and the signing stops the publish."""
        self.publish("--build-only")
        with open(self.work / "v1/android/filters.txt", "a") as f:
            f.write("D\tgood-site.com\n")
        self.assertIn("size differs", self.run_tool("python3", "tools/push.py", ok=False))
        self.assertEqual(self.branches()["published"], self.good)

    def test_build_is_checked_again_before_signing(self):
        """The build runs code from npm, so its own word that all is well isn't enough."""
        def build(change):
            self.publish("--build-only")
            path = self.work / "v1/manifest.json"
            manifest = json.loads(path.read_text())
            change(manifest)
            path.write_text(json.dumps(manifest))

        def much_less_phishing(manifest):
            path = self.work / "v1/common/phishing.bin"
            data = path.read_bytes()[: len(path.read_bytes()) // 2 // 8 * 8]
            path.write_bytes(data)
            manifest["files"]["common/phishing.bin"] = {"sha256": sha256(data), "size": len(data)}

        build(lambda manifest: manifest.update(phishingBuilt="2020-01-01T00:00:00Z"))
        self.assertIn("older than the published one", self.run_tool("python3", "tools/push.py", ok=False))
        build(lambda manifest: manifest.update(phishingBuilt="2099-01-01T00:00:00Z"))
        self.assertIn("in the future", self.run_tool("python3", "tools/push.py", ok=False))
        self.make_phishing(24_000)
        self.publish()
        now = self.branches()["published"]
        build(much_less_phishing)
        self.assertIn("much smaller", self.run_tool("python3", "tools/push.py", ok=False))
        self.assertEqual(self.branches()["published"], now)
        self.run_tool("python3", "tools/push.py", "--allow-smaller")
        self.assertNotEqual(self.branches()["published"], now)

    def test_everyday_sites_are_never_blocked(self):
        sys.path.insert(0, str(ROOT / "tools"))
        self.addCleanup(sys.path.remove, str(ROOT / "tools"))
        from check_lists import never_blocked
        self.assertEqual(never_blocked({"ads.example.com", "githubusercontent.com", "google.com", "com"}),
                         {"githubusercontent.com", "google.com", "com"})
        self.assertEqual(never_blocked({"ads.google.com", "notgoogle.com"}), set())

    def test_time_always_goes_forward(self):
        self.set_manifest(built="2099-01-01T00:00:00Z")
        self.publish("--switches-only")
        self.assertEqual(self.manifest()["built"], "2099-01-01T00:00:01Z")

    def test_github_out_of_reach(self):
        """No answer isn't the same as nothing published."""
        self.git("remote", "set-url", "origin", str(self.home / "gone.git"))
        self.addCleanup(self.git, "remote", "set-url", "origin", str(self.github))
        self.assertIn("couldn't be asked", self.run_tool("python3", "tools/publish.py", ok=False))

    def test_somebody_else_published(self):
        """The branch is replaced only if it's still the one that was read."""
        hook = self.work / ".git/hooks/pre-push"
        other = self.git("commit-tree", f"{self.good}^{{tree}}", "-m", "Somebody else", at=self.github).decode().strip()
        hook.write_text(f"#!/bin/sh\nunset GIT_DIR\ngit -C '{self.github}' update-ref refs/heads/published {other}\n")
        hook.chmod(0o755)
        self.addCleanup(hook.unlink)
        self.assertIn("didn't take it", self.publish("--switches-only", ok=False))
        self.assertEqual(self.branches()["published"], other)

    def test_make_keys(self):
        for name in ("main-key.pem", "spare-key.pem"):
            self.assertEqual((self.keys / name).stat().st_mode & 0o777, 0o600)
            self.assertNotIn((self.keys / name).read_text().splitlines()[1], self.printed)
        self.assertEqual(self.keys.stat().st_mode & 0o777, 0o700)
        for line in (self.keys / "public-keys.txt").read_text().splitlines():
            self.assertIn(line, self.printed)
        before = {p.name: p.read_bytes() for p in self.keys.iterdir()}
        self.assertEqual(sorted(before), ["main-key.pem", "public-keys.txt", "spare-key.pem"])
        self.assertIn("already there", self.run_tool("bash", "tools/make_keys.sh", str(self.keys), ok=False))
        self.assertEqual({p.name: p.read_bytes() for p in self.keys.iterdir()}, before)
        self.assertIn("inside a git repo", self.run_tool("bash", "tools/make_keys.sh", str(self.work / "k"), ok=False))
        self.assertFalse(list(self.work.glob("k/*")))
        (self.work / "k").rmdir()


if __name__ == "__main__":
    unittest.main(verbosity=2)
