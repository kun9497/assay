"""Tests for scripts/release-pins.py: python3 scripts/test_release_pins.py

The pin cases replay QA 2026-12-02 F15 against a real local remote: releases
completed in order, an older one completing after a newer one, and the two
racing -- one push landing while the other is between its read and its push.
"""

import contextlib
import io
import os
import runpy
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
pins = runpy.run_path(str(HERE / "release-pins.py"))
FILES = pins["PIN_FILES"]

README = """# assay
sh -c 't=$(mktemp) && curl -sSfL -o "$t" https://raw.githubusercontent.com/kun9497/assay/{sha}/install.sh && sh "$t"'
curl -sSfL "https://api.github.com/repos/kun9497/assay/contents/install.sh?ref={sha}"
irm https://raw.githubusercontent.com/kun9497/assay/{sha}/install.ps1 | iex
git -C assay-install checkout --detach {sha}
"""



def sh(*args, cwd):
    return subprocess.run(args, cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def quiet(f, *a, **k):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        f(*a, **k)
    return out.getvalue()


class Repo:
    """A bare remote, a publisher clone, and one release commit per version,
    each with install.sh defaulting to it. The four files start out pinning
    a base release, v0.0.0, the way main always pins some earlier one."""

    def __init__(self, root, versions):
        self.root = Path(root)
        self.remote = self.root / "remote.git"
        sh("git", "init", "--quiet", "--bare", "--initial-branch=main", str(self.remote), cwd=self.root)
        self.work = self.clone("work")
        (self.work / "install.sh").write_text('#!/bin/sh\nVERSION="v0.0.0"\n', encoding="utf-8", newline="")
        sh("git", "add", "-A", cwd=self.work)
        sh("git", "commit", "--quiet", "-m", "chore: prepare v0.0.0", cwd=self.work)
        self.base = sh("git", "rev-parse", "HEAD", cwd=self.work)
        for f in FILES:
            p = self.work / f
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(README.format(sha=self.base), encoding="utf-8", newline="")
        self.commits = {}
        for v in versions:
            # A non-ASCII comment, as the real install.sh has: the script
            # must read it as UTF-8 under a Windows code page too.
            (self.work / "install.sh").write_text(f'#!/bin/sh\n# installs one binary {chr(0x2014)} verified\nVERSION="{v}"\n',
                                                  encoding="utf-8", newline="")
            sh("git", "add", "-A", cwd=self.work)
            sh("git", "commit", "--quiet", "-m", f"chore: prepare {v}", cwd=self.work)
            self.commits[v] = sh("git", "rev-parse", "HEAD", cwd=self.work)
            sh("git", "tag", v, cwd=self.work)
        sh("git", "push", "--quiet", "origin", "main", "--tags", cwd=self.work)

    def clone(self, name):
        d = self.root / name
        sh("git", "-c", "core.autocrlf=false", "clone", "--quiet", str(self.remote), str(d), cwd=self.root)
        sh("git", "config", "user.name", "t", cwd=d)
        sh("git", "config", "user.email", "t@example.invalid", cwd=d)
        sh("git", "config", "core.autocrlf", "false", cwd=d)
        return d

    def pins_on_main(self):
        d = self.root / "check"
        if not d.exists():
            self.clone("check")
        sh("git", "fetch", "--quiet", "origin", cwd=d)
        sh("git", "checkout", "--quiet", "-B", "main", "origin/main", cwd=d)
        return {f: set(pins["pinned"]((d / f).read_text(encoding="utf-8"))) for f in FILES}


class PinTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Repo(self.tmp.name, ["v0.0.1", "v0.0.2"])
        self.c1, self.c2 = self.repo.commits["v0.0.1"], self.repo.commits["v0.0.2"]

    def tearDown(self):
        self.tmp.cleanup()

    def release(self, tag, name=None):
        d = self.repo.root / (name or f"runner-{tag}")
        if not d.exists():
            self.repo.clone(d.name)
        return quiet(pins["pin"], self.repo.commits[tag], tag, cwd=str(d))

    def assertPinned(self, sha):
        for f, got in self.repo.pins_on_main().items():
            self.assertEqual(got, {sha}, f)

    def test_in_order(self):
        self.release("v0.0.1")
        self.assertPinned(self.c1)
        self.release("v0.0.2")
        self.assertPinned(self.c2)

    def test_older_release_finishing_late_leaves_the_pins(self):
        self.release("v0.0.1")
        self.release("v0.0.2")
        out = self.release("v0.0.1", "late-runner")
        self.assertIn("newer than v0.0.1: left alone", out)
        self.assertPinned(self.c2)

    def test_rerun_of_the_same_release_is_a_no_op(self):
        self.release("v0.0.2")
        head = sh("git", "ls-remote", str(self.repo.remote), "main", cwd=self.repo.root)
        self.assertIn("already pin", self.release("v0.0.2", "again"))
        self.assertEqual(head, sh("git", "ls-remote", str(self.repo.remote), "main", cwd=self.repo.root))

    def race(self, slow, fast):
        """slow's push is rejected because fast's pin lands from a pre-push
        hook, between slow's read of main and its push."""
        d = self.repo.clone(f"slow-{slow}")
        other = self.repo.clone(f"fast-{fast}")
        hook = d / ".git" / "hooks" / "pre-push"
        marker = d / ".git" / "raced"
        script = HERE / "release-pins.py"
        py = sys.executable.replace(os.sep, "/")
        hook.write_text(
            "#!/bin/sh\n"
            "unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE\n"
            f'[ -e "{marker.as_posix()}" ] && exit 0\n'
            f': >"{marker.as_posix()}"\n'
            f'cd "{other.as_posix()}" && "{py}" "{script.as_posix()}" pin --sha {self.repo.commits[fast]} --tag {fast} >/dev/null\n',
            encoding="utf-8", newline="")
        hook.chmod(0o755)
        out = quiet(pins["pin"], self.repo.commits[slow], slow, cwd=str(d))
        self.assertTrue(marker.exists(), "the race was not staged")
        self.assertIn("push rejected", out)
        return out

    def test_race_newer_lands_first(self):
        self.race(slow="v0.0.1", fast="v0.0.2")
        self.assertPinned(self.c2)

    def test_race_older_lands_first(self):
        self.race(slow="v0.0.2", fast="v0.0.1")
        self.assertPinned(self.c2)

    def test_a_pin_whose_installer_names_no_release_is_an_error(self):
        work = self.repo.work
        (work / "install.sh").write_text('#!/bin/sh\nVERSION="vdev"\n', encoding="utf-8", newline="")
        sh("git", "commit", "--quiet", "-am", "a dev installer", cwd=work)
        dev = sh("git", "rev-parse", "HEAD", cwd=work)
        for f in FILES:
            (work / f).write_text(README.format(sha=dev), encoding="utf-8", newline="")
        sh("git", "commit", "--quiet", "-am", "pin to the dev installer", cwd=work)
        sh("git", "push", "--quiet", "origin", "main", cwd=work)
        with self.assertRaisesRegex(RuntimeError, "not a release tag"):
            self.release("v0.0.2")
        for f, got in self.repo.pins_on_main().items():
            self.assertEqual(got, {dev}, f)

    def test_a_pin_on_an_unknown_commit_is_an_error_not_an_overwrite(self):
        work = self.repo.work
        for f in FILES:
            (work / f).write_text(README.format(sha="f" * 40), encoding="utf-8", newline="")
        sh("git", "commit", "--quiet", "-am", "pin to nowhere", cwd=work)
        sh("git", "push", "--quiet", "origin", "main", cwd=work)
        with self.assertRaises(RuntimeError):
            self.release("v0.0.2")
        for f, got in self.repo.pins_on_main().items():
            self.assertEqual(got, {"f" * 40}, f)


class ArchiveTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Repo(self.tmp.name, ["v0.0.1", "v0.0.2"])
        self.c1, self.c2 = self.repo.commits["v0.0.1"], self.repo.commits["v0.0.2"]
        self.dist = Path(self.tmp.name) / "dist"
        self.dist.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def readme_for(self, sha):
        out = Path(self.tmp.name) / "README.md"
        cwd = os.getcwd()
        os.chdir(self.repo.work)
        try:
            pins["archive_readme"](sha, str(out))
        finally:
            os.chdir(cwd)
        return out.read_text(encoding="utf-8")

    def pack(self, readme, name="assay_0.0.2_linux_amd64.tar.gz"):
        p = self.dist / name
        data = readme.encode("utf-8")
        if name.endswith(".zip"):
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("README.md", data)
        else:
            with tarfile.open(p, "w:gz") as t:
                info = tarfile.TarInfo("README.md")
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))

    def check(self, sha, tag):
        return quiet(pins["check_archives"], sha, tag, str(self.dist), cwd=str(self.repo.work))

    def test_the_packaged_readme_pins_the_release_commit(self):
        text = self.readme_for(self.c2)
        self.assertEqual(set(pins["pinned"](text)), {self.c2})
        self.assertEqual(len(pins["pinned"](text)), 4)
        committed = (self.repo.work / "README.md").read_text(encoding="utf-8")
        self.assertEqual(text, pins["rewrite"](committed, self.c2))
        self.pack(text)
        self.pack(text, "assay_0.0.2_windows_amd64.zip")
        self.assertIn("2 archives", self.check(self.c2, "v0.0.2"))

    def test_the_committed_readme_is_refused(self):
        # F14's archives: the README as committed, pinning the release before.
        self.pack(README.format(sha=self.c1))
        with self.assertRaisesRegex(RuntimeError, "not the release commit"):
            self.check(self.c2, "v0.0.2")

    def test_one_stale_archive_among_good_ones_is_refused(self):
        self.pack(self.readme_for(self.c2))
        self.pack(README.format(sha=self.c1), "assay_0.0.2_windows_amd64.zip")
        with self.assertRaisesRegex(RuntimeError, "windows_amd64.zip"):
            self.check(self.c2, "v0.0.2")

    def test_an_installer_defaulting_to_another_release_is_refused(self):
        self.pack(self.readme_for(self.c1))
        with self.assertRaisesRegex(RuntimeError, "defaults to v0.0.1, not v0.0.2"):
            self.check(self.c1, "v0.0.2")

    def test_a_readme_with_no_install_line_is_refused(self):
        self.pack("# assay\nno installer named here\n")
        with self.assertRaisesRegex(RuntimeError, "pins no installer"):
            self.check(self.c2, "v0.0.2")

    def test_an_archive_without_a_readme_is_refused(self):
        with tarfile.open(self.dist / "assay_0.0.2_linux_amd64.tar.gz", "w:gz"):
            pass
        with self.assertRaisesRegex(RuntimeError, "no README.md"):
            self.check(self.c2, "v0.0.2")

    def test_no_archives_is_refused(self):
        with self.assertRaisesRegex(RuntimeError, "no release archive"):
            self.check(self.c2, "v0.0.2")


class LatestTest(unittest.TestCase):
    def test_latest_is_the_highest_stable_tag(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Repo(tmp, ["v0.9.0", "v0.10.0", "v0.11.0-rc1"])
            cwd = str(repo.work)
            self.assertTrue(pins["latest"]("v0.10.0", cwd=cwd))
            self.assertFalse(pins["latest"]("v0.9.0", cwd=cwd))
            self.assertFalse(pins["latest"]("v0.11.0-rc1", cwd=cwd))

    def test_version_order(self):
        k = pins["version_key"]
        self.assertLess(k("v0.9.9"), k("v0.10.0"))
        self.assertLess(k("v1.0.0-rc1"), k("v1.0.0"))
        self.assertIsNone(k("main"))


if __name__ == "__main__":
    unittest.main()
