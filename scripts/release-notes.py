#!/usr/bin/env python3
"""Print a release's notes from CHANGELOG.md: python3 scripts/release-notes.py vX.Y.Z [CHANGELOG.md]

The release workflow hands this to GoReleaser as the release notes, so the
published notes are the CHANGELOG section the release was prepared with --
its schema and compatibility statements included -- rather than GoReleaser's
list of commit subjects (QA 2026-12-04 release check: schema 25 and the
provenance sidecar's schema 2 sat in [Unreleased] and nothing carried them to
a release's notes; every earlier release's notes were pasted in by hand after
publication).

Exits 2, printing nothing to stdout, when the version has no section or its
section is empty: a release prepared without renaming [Unreleased] to its
version must fail before anything is built, not publish empty notes.
"""

import re
import sys
from pathlib import Path


def section(text, version):
    """The body of '## [version] - date' up to the next '## ' heading, or None."""
    head = re.compile(r"^## \[" + re.escape(version) + r"\](?:\s|$)", re.M)
    m = head.search(text)
    if not m:
        return None
    rest = text[m.end():]
    rest = rest.split("\n", 1)[1] if "\n" in rest else ""
    nxt = re.search(r"^## ", rest, re.M)
    body = rest[: nxt.start()] if nxt else rest
    # Link reference definitions at the file's foot are not part of a section.
    body = re.sub(r"^\[[^\]]+\]: \S+\s*$", "", body, flags=re.M)
    body = body.strip("\n")
    return body if body.strip() else None


def main(argv):
    if len(argv) not in (2, 3) or not re.fullmatch(r"v\d+\.\d+\.\d+", argv[1]):
        print("usage: release-notes.py vX.Y.Z [CHANGELOG.md]", file=sys.stderr)
        return 2
    version = argv[1][1:]
    path = Path(argv[2]) if len(argv) == 3 else Path(__file__).resolve().parent.parent / "CHANGELOG.md"
    body = section(path.read_text(encoding="utf-8"), version)
    if body is None:
        print(f"release-notes: {path.name} has no non-empty '## [{version}]' section; "
              f"rename [Unreleased] to [{version}] - <date> when preparing the release", file=sys.stderr)
        return 2
    sys.stdout.write(f"## Changes (CHANGELOG.md, {version})\n\n{body}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
