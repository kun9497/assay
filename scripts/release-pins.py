"""Release documentation pins (D137), shared by GoReleaser and release.yml.

  release-pins.py archive-readme --sha SHA --out PATH
      README.md with every install one-liner pinned to SHA, for the archives
      (QA 2026-12-02 F14). The tagged commit cannot name its own SHA, so the
      committed README pins the release before it; the copy packaged with a
      release pins the release itself.

  release-pins.py check-archives --sha SHA --tag TAG DIR
      Read README.md back out of every archive in DIR and require that each
      one-liner pins SHA, and that SHA's install.sh defaults to TAG.

  release-pins.py pin --sha SHA --tag TAG [--remote R] [--branch B]
      Pin README.md, README.ko.md and the two CI examples on B to SHA -- only
      where the release they pin now is not newer than TAG (QA 2026-12-02
      F15: a release whose job finished late rolled all four back). A push
      that loses a race is retried against the branch as it now stands.

  release-pins.py latest --tag TAG
      Print "true" when TAG is the highest stable release tag, else "false",
      for `gh release edit --latest` when the draft is published.

Only the standard library and git: this runs on the release runner.
"""

import argparse
import io
import re
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

PIN_FILES = ("README.md", "README.ko.md", "docs/ci/github-actions.yml", "docs/ci/gitlab-ci.yml")

# The three spellings a one-liner pins a commit in. Kept to exactly what the
# release step has always rewritten (it used sed with these expressions).
PIN_PATTERNS = (
    re.compile(r"(raw\.githubusercontent\.com/kun9497/assay/)([^/\s]+)(/install\.(?:sh|ps1))"),
    re.compile(r"(api\.github\.com/repos/kun9497/assay/contents/install\.(?:sh|ps1)\?ref=)([0-9a-f]{40})()"),
    re.compile(r"(git -C assay-install checkout --detach )([0-9a-f]{40})()"),
)

VERSION_LINE = re.compile(r'(?m)^VERSION="(v[^"]+)"$')
TAG = re.compile(r"^v(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$")


def pinned(text):
    """Every commit the text's one-liners pin, in order of appearance."""
    out = []
    for p in PIN_PATTERNS:
        out.extend(m.group(2) for m in p.finditer(text))
    return out


def rewrite(text, sha):
    for p in PIN_PATTERNS:
        text = p.sub(lambda m: m.group(1) + sha + m.group(3), text)
    return text


def version_key(tag):
    """A sortable key for a release tag: semver order, a pre-release below its
    release. None for anything that is not a release tag."""
    m = TAG.match(tag)
    if not m:
        return None
    pre = m.group(4)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), 0 if pre else 1, pre or "")


def git(*args, cwd=None, check=True):
    # UTF-8 whatever the locale: install.sh carries non-ASCII prose, and a
    # Windows code page cannot decode it.
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, encoding="utf-8", errors="replace")
    if check and r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {r.stderr.strip()}")
    return r


def installer_version(sha, cwd=None, remote="origin"):
    """The Unix installer default at sha: the release that commit installs."""
    r = git("show", f"{sha}:install.sh", cwd=cwd, check=False)
    if r.returncode != 0:
        git("fetch", "--quiet", remote, sha, cwd=cwd, check=False)
        r = git("show", f"{sha}:install.sh", cwd=cwd, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"cannot read install.sh at {sha}: the pinned commit is not in this repository")
    m = VERSION_LINE.search(r.stdout)
    if not m:
        raise RuntimeError(f"install.sh at {sha} names no VERSION")
    return m.group(1)


def archive_readme(sha, out, src="README.md"):
    text = Path(src).read_text(encoding="utf-8")
    if not pinned(text):
        raise RuntimeError(f"{src} has no install one-liner to pin")
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8", newline="") as f:
        f.write(rewrite(text, sha))


def readme_of(path):
    if path.name.endswith(".tar.gz"):
        with tarfile.open(path, "r:gz") as t:
            for m in t.getmembers():
                if m.isfile() and m.name.lstrip("./") == "README.md":
                    return t.extractfile(m).read().decode("utf-8")
    elif path.name.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                if n.lstrip("./") == "README.md":
                    return z.read(n).decode("utf-8")
    return None


def check_archives(sha, tag, directory, cwd=None):
    archives = sorted(p for p in Path(directory).iterdir() if p.name.endswith((".tar.gz", ".zip")))
    if not archives:
        raise RuntimeError(f"no release archive in {directory}")
    problems = []
    for a in archives:
        text = readme_of(a)
        if text is None:
            problems.append(f"{a.name}: no README.md")
            continue
        pins = pinned(text)
        if not pins:
            problems.append(f"{a.name}: README.md pins no installer")
        stale = sorted(set(p for p in pins if p != sha))
        if stale:
            problems.append(f"{a.name}: README.md pins {', '.join(stale)}, not the release commit {sha}")
    have = installer_version(sha, cwd=cwd)
    if have != tag:
        problems.append(f"install.sh at {sha} defaults to {have}, not {tag}")
    if problems:
        raise RuntimeError("; ".join(problems))
    print(f"{len(archives)} archives: README.md pins {sha}, whose installer defaults to {tag}")


def plan_pins(root, sha, tag, cwd=None, remote="origin"):
    """The files to rewrite, and a note for each one left alone."""
    want = version_key(tag)
    if want is None:
        raise RuntimeError(f"{tag} is not a release tag")
    rewrite_files, notes = [], []
    for f in PIN_FILES:
        text = (Path(root) / f).read_text(encoding="utf-8")
        current = [(installer_version(p, cwd=cwd, remote=remote), p) for p in sorted(set(pinned(text))) if p != sha]
        for v, p in current:
            # Neither older nor newer can be said, so neither is assumed.
            if version_key(v) is None:
                raise RuntimeError(f"{f} pins {p}, whose install.sh defaults to {v!r}, not a release tag")
        newer = [(v, p) for v, p in current if version_key(v) > want]
        if newer:
            notes.append(f"{f} pins {newer[0][0]} ({newer[0][1]}), newer than {tag}: left alone")
        elif rewrite(text, sha) != text:
            rewrite_files.append(f)
    return rewrite_files, notes


def pin(sha, tag, remote="origin", branch="main", attempts=5, cwd=None):
    for attempt in range(1, attempts + 1):
        git("fetch", "--quiet", remote, branch, cwd=cwd)
        git("checkout", "--quiet", "-B", branch, f"{remote}/{branch}", cwd=cwd)
        root = git("rev-parse", "--show-toplevel", cwd=cwd).stdout.strip()
        files, notes = plan_pins(root, sha, tag, cwd=cwd, remote=remote)
        for n in notes:
            print(n)
        if not files:
            print(f"install one-liners already pin {tag} or a newer release")
            return
        for f in files:
            p = Path(root) / f
            text = p.read_text(encoding="utf-8")
            with open(p, "w", encoding="utf-8", newline="") as fh:
                fh.write(rewrite(text, sha))
        git("add", "--", *files, cwd=cwd)
        git("commit", "--quiet", "-m", f"docs: pin the install one-liner to {tag} ({sha})", cwd=cwd)
        if git("push", "--quiet", remote, f"HEAD:{branch}", cwd=cwd, check=False).returncode == 0:
            print(f"pinned {', '.join(files)} to {tag} ({sha})")
            return
        # Another push landed first -- possibly a newer release's pin. Start
        # again from the branch as it is now, so this one cannot undo it.
        print(f"push rejected (attempt {attempt}/{attempts}); re-reading {remote}/{branch}")
    raise RuntimeError(f"could not push the pin after {attempts} attempts")


def latest(tag, cwd=None):
    want = version_key(tag)
    if want is None or want[3] == 0:
        return False
    tags = git("tag", "--list", "v*", cwd=cwd).stdout.split()
    return all(version_key(t) is None or version_key(t)[3] == 0 or version_key(t) <= want for t in tags)


def main(argv):
    ap = argparse.ArgumentParser(prog="release-pins.py")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("archive-readme")
    a.add_argument("--sha", required=True)
    a.add_argument("--out", required=True)
    c = sub.add_parser("check-archives")
    c.add_argument("--sha", required=True)
    c.add_argument("--tag", required=True)
    c.add_argument("dir")
    p = sub.add_parser("pin")
    p.add_argument("--sha", required=True)
    p.add_argument("--tag", required=True)
    p.add_argument("--remote", default="origin")
    p.add_argument("--branch", default="main")
    lt = sub.add_parser("latest")
    lt.add_argument("--tag", required=True)
    args = ap.parse_args(argv)
    if args.cmd != "latest" and not re.fullmatch(r"[0-9a-f]{40}", args.sha):
        raise RuntimeError(f"--sha {args.sha!r} is not a full commit SHA")
    if args.cmd == "archive-readme":
        archive_readme(args.sha, args.out)
    elif args.cmd == "check-archives":
        check_archives(args.sha, args.tag, args.dir)
    elif args.cmd == "pin":
        pin(args.sha, args.tag, args.remote, args.branch)
    else:
        print("true" if latest(args.tag) else "false")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except RuntimeError as e:
        sys.exit(f"release-pins: {e}")
