#!/bin/sh
# Harness for scripts/verify-release.sh (QA 2026-12-02 F14, 2026-12-03 H9).
# Builds a throwaway repository whose release commit carries install.sh with
# test keys, and a fake dist/ signed with openssl the way cosign sign-blob
# signs, then checks that a release the tagged installer cannot verify -- or
# whose archive README pins another commit -- is refused, and that a genuine
# one and a prepared key rotation pass. Run from the repository root:
#   sh scripts/verify_release_test.sh
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
PY=$(command -v python3 2>/dev/null || command -v python 2>/dev/null) || { echo "harness: need python3"; exit 2; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails="$tmp/failures"
export ASSAY_OS=linux ASSAY_ARCH=amd64
# verify-release.sh calls python3; give it whichever interpreter exists.
mkdir "$tmp/pybin"
printf '#!/bin/sh\nexec "%s" "$@"\n' "$PY" >"$tmp/pybin/python3"
chmod +x "$tmp/pybin/python3"
PATH="$tmp/pybin:$PATH"

for k in key1 key2 attacker; do
	openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/$k.pem" 2>/dev/null
	openssl ec -in "$tmp/$k.pem" -pubout -out "$tmp/$k.pub" 2>/dev/null
done
sha256() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | awk '{print $1}'
}

# repo <dir> <version> <pubfiles...>: a repository with one release commit
# whose install.sh defaults to <version> and trusts the given keys; prints
# the commit. The README and the CI examples pin the commit before it.
repo() {
	dir=$1 version=$2
	shift 2
	git init --quiet "$dir"
	git -C "$dir" config user.name t
	git -C "$dir" config user.email t@example.invalid
	git -C "$dir" config core.autocrlf false
	printf 'base\n' >"$dir/base"
	git -C "$dir" add -A
	git -C "$dir" commit --quiet -m base
	prev=$(git -C "$dir" rev-parse HEAD)
	{
		sed -n '1,/^# BEGIN TRUSTED KEYS$/p' "$here/install.sh" | sed "s/^VERSION=.*/VERSION=\"$version\"/"
		printf "TRUSTED_KEYS='\n"
		for p in "$@"; do cat "$p"; done
		printf "'\n"
		sed -n '/^# END TRUSTED KEYS$/,$p' "$here/install.sh"
	} >"$dir/install.sh"
	sed "s#/assay/[0-9a-f]\{40\}/install#/assay/$prev/install#g; s#ref=[0-9a-f]\{40\}#ref=$prev#g; s#--detach [0-9a-f]\{40\}#--detach $prev#g" "$here/README.md" >"$dir/README.md"
	git -C "$dir" add -A
	git -C "$dir" commit --quiet -m release
	git -C "$dir" rev-parse HEAD
}

# dist <dir> <repo> <commit> <tag> <key> [readme-sha] [binary-commit]: the
# archive (README from archive-readme, a fake binary that reports its
# version), the checksums file and its base64 DER signature.
dist() {
	d=$1 r=$2 c=$3 tag=$4 key=$5 readme=${6:-$3} bincommit=${7:-$3}
	ver=${tag#v}
	mkdir -p "$d" "$tmp/stage"
	rm -rf "$tmp/stage"/*
	(cd "$r" && python3 "$here/scripts/release-pins.py" archive-readme --sha "$readme" --out "$tmp/stage/README.md")
	printf '#!/bin/sh\necho "assay %s (commit %s, built 2026-12-03T00:00:00Z)"\n' "$ver" "$bincommit" >"$tmp/stage/assay"
	chmod +x "$tmp/stage/assay"
	tar -czf "$d/assay_${ver}_linux_amd64.tar.gz" -C "$tmp/stage" assay README.md
	printf '%s  %s\n' "$(sha256 "$d/assay_${ver}_linux_amd64.tar.gz")" "assay_${ver}_linux_amd64.tar.gz" >"$d/assay_${ver}_checksums.txt"
	openssl dgst -sha256 -sign "$tmp/$key.pem" -out "$tmp/sig.der" "$d/assay_${ver}_checksums.txt"
	base64 <"$tmp/sig.der" | tr -d '\n' >"$d/assay_${ver}_checksums.txt.sig"
}

# check <case> <want-exit> <needle> <tag> <commit> <dist> <repo>
check() {
	name=$1 want=$2 needle=$3 tag=$4 c=$5 d=$6 r=$7
	set +e
	(cd "$r" && sh "$here/scripts/verify-release.sh" "$tag" "$c" "$d") >"$tmp/$name.out" 2>&1
	code=$?
	set -e
	if [ "$code" != "$want" ] || ! grep -q -- "$needle" "$tmp/$name.out"; then
		echo "FAIL $name: exit=$code want=$want; output:"; sed 's/^/    /' "$tmp/$name.out"
		echo "$name" >>"$fails"
	else
		echo "ok   $name (exit $code)"
	fi
}

r1="$tmp/r1"
c1=$(repo "$r1" v9.9.1 "$tmp/key1.pub")
prev1=$(git -C "$r1" rev-parse HEAD~1)

dist "$tmp/d-good" "$r1" "$c1" v9.9.1 key1
check V1-genuine 0 "verified and installed" v9.9.1 "$c1" "$tmp/d-good" "$r1"

# F14: the archive packaged the committed README, pinning the release before.
dist "$tmp/d-stale" "$r1" "$c1" v9.9.1 key1 "$prev1"
check V2-stale-readme 1 "not the release commit" v9.9.1 "$c1" "$tmp/d-stale" "$r1"

# H9: signed with a key the tagged installer does not carry.
dist "$tmp/d-rekey" "$r1" "$c1" v9.9.1 attacker
check V3-untrusted-key 1 "refuses this release's assets" v9.9.1 "$c1" "$tmp/d-rekey" "$r1"
check V3-untrusted-key-reason 1 "does not verify against any key embedded" v9.9.1 "$c1" "$tmp/d-rekey" "$r1"

# A prepared rotation: the release's installer carries keys 1 and 2, and
# the release is signed with 2.
r2="$tmp/r2"
c2=$(repo "$r2" v9.9.2 "$tmp/key1.pub" "$tmp/key2.pub")
dist "$tmp/d-rot" "$r2" "$c2" v9.9.2 key2
check V4-prepared-rotation 0 "verified and installed" v9.9.2 "$c2" "$tmp/d-rot" "$r2"

# A binary built from another commit than the one tagged.
dist "$tmp/d-bin" "$r1" "$c1" v9.9.1 key1 "$c1" "$prev1"
check V5-other-binary 1 "not 9.9.1 at" v9.9.1 "$c1" "$tmp/d-bin" "$r1"

# The tag the release is cut for is not what its installer defaults to.
dist "$tmp/d-tag" "$r1" "$c1" v9.9.3 key1
check V6-installer-default 1 "defaults to v9.9.1, not v9.9.3" v9.9.3 "$c1" "$tmp/d-tag" "$r1"

# The tagged installer is read from the commit, not the working tree: a
# working tree whose install.sh trusts the attacker key changes nothing.
sed -n '1,/^# BEGIN TRUSTED KEYS$/p' "$r1/install.sh" >"$tmp/wt.sh"
{ printf "TRUSTED_KEYS='\n"; cat "$tmp/attacker.pub"; printf "'\n"; sed -n '/^# END TRUSTED KEYS$/,$p' "$r1/install.sh"; } >>"$tmp/wt.sh"
cp "$tmp/wt.sh" "$r1/install.sh"
check V7-working-tree-ignored 1 "refuses this release's assets" v9.9.1 "$c1" "$tmp/d-rekey" "$r1"
git -C "$r1" checkout --quiet -- install.sh

if [ -s "$fails" ]; then
	echo "verify-release harness: FAILURES"
	exit 1
fi
echo "verify-release harness: all cases passed"
