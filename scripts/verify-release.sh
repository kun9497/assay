#!/bin/sh
# Verify a built release before it is published (release.yml runs this while
# the GitHub Release is still a draft).
#
#   sh scripts/verify-release.sh <tag> <commit> <dist>
#
# QA 2026-12-02 F14: the README inside every archive must pin <commit>, whose
# installers default to <tag>. QA 2026-12-03 H9: the checksums signature must
# verify against the keys the TAGGED installer embeds -- the one a user runs
# for this release -- so a signing secret rotated to a key that installer does
# not carry fails here instead of in every install. The check is the tagged
# install.sh itself, run against <dist> (ASSAY_RELEASE_DIR), on this runner's
# platform: the signature, the archive checksum, the extracted binary, and
# that the binary names <commit>. A prepared rotation passes, because the
# rotating release's installer carries both keys.
#
# Needs python3, git, openssl, tar and sha256sum (or shasum), as install.sh does.
set -eu
if [ "$#" -ne 3 ]; then
	echo "usage: verify-release.sh <tag> <commit> <dist>" >&2
	exit 2
fi
tag=$1
commit=$2
dist=$3
here=$(cd "$(dirname "$0")" && pwd)

python3 "$here/release-pins.py" check-archives --sha "$commit" --tag "$tag" "$dist"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# The installer as tagged, not the working tree's: the release step may run
# after a checkout of another branch.
git show "$commit:install.sh" >"$work/install.sh"
mkdir "$work/bin"
# Never the unsigned fallback: a verifier missing from the runner is a
# failure of this check, not a reason to skip it.
if ! env -u ASSAY_ALLOW_UNSIGNED ASSAY_RELEASE_DIR="$dist" sh "$work/install.sh" -b "$work/bin" "$tag"; then
	echo "verify-release: the installer tagged $tag refuses this release's assets" >&2
	exit 1
fi
got=$("$work/bin/assay" version)
case "$got" in
"assay ${tag#v} (commit $commit,"*) ;;
*)
	echo "verify-release: the installed binary reports '$got', not ${tag#v} at $commit" >&2
	exit 1
	;;
esac
echo "verify-release: the $tag installer verified and installed this release ($got)" >&2
