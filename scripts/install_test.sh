#!/bin/sh
# Attack harness for install.sh (D137). Builds two fake releases signed with
# two test keys (openssl, so CI needs nothing installed), serves them from a
# local python http.server, renders the installer with the test keys in
# place of the embedded ones, and runs every case the design names. Each
# case asserts the exit code and a message substring; any mismatch fails
# the harness. Run from the repository root: sh scripts/install_test.sh
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
INSTALL_SH="${INSTALL_SH:-$here/install.sh}"
PY=$(command -v python3 2>/dev/null || command -v python 2>/dev/null || { echo "harness: need python3"; exit 2; })
tmp=$(mktemp -d)
trap '[ -n "${srvpid:-}" ] && kill "$srvpid" 2>/dev/null; sleep 0.3; rm -rf "$tmp" 2>/dev/null || true' EXIT
# Failures are recorded in a file, not a variable: every case that sets
# environment variables for one run is called in a subshell (below), and a
# subshell cannot set the parent's variables. The subshell is the point:
# `VAR=x f` before a shell FUNCTION is unspecified by POSIX, and macOS's
# /bin/sh (bash 3.2 in POSIX mode) keeps the assignment after f returns,
# so one case's ABSENT, ASSAY_RELEASE_BASE or ASSAY_ALLOW_UNSIGNED leaked
# into every case after it (first macOS run, 2026-10-27).
fails="$tmp/failures"
os="${ASSAY_OS:-$(uname -s | tr '[:upper:]' '[:lower:]')}"
case "$os" in linux | darwin) ;; *) os=linux ;; esac
arch="${ASSAY_ARCH:-amd64}"
case "$arch" in x86_64) arch=amd64 ;; aarch64) arch=arm64 ;; esac
export ASSAY_OS="$os" ASSAY_ARCH="$arch"

# --- keys ---------------------------------------------------------------------
for k in key1 key2 attacker; do
	openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/$k.pem" 2>/dev/null
	openssl ec -in "$tmp/$k.pem" -pubout -out "$tmp/$k.pub" 2>/dev/null
done

# --- portable helpers ---------------------------------------------------------
# The harness runs on Linux and on macOS CI, so it uses neither GNU-only
# flags (base64 -w0, sha256sum --text) nor anything macOS lacks.
sha256() {
	if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else shasum -a 256 "$1"; fi | awk '{print $1}'
}

# --- fake releases ------------------------------------------------------------
# release <tag> <key> <dir> [label]: archive + GoReleaser-format checksums +
# base64 DER signature, the shape cosign sign-blob writes.
release() {
	tag=$1 key=$2 dir=$3 label=${4:-genuine}
	ver=${tag#v}
	mkdir -p "$dir/$tag"
	work="$tmp/work-$tag-$label"
	mkdir -p "$work"
	printf '#!/bin/sh\necho "assay %s (%s build)"\n' "$tag" "$label" >"$work/assay"
	chmod +x "$work/assay"
	# Model the published tar's build-runner owner, even in a non-root CI.
	"$PY" - "$work/assay" "$dir/$tag/assay_${ver}_${os}_${arch}.tar.gz" <<'PYTHON'
import sys, tarfile
with tarfile.open(sys.argv[2], "w:gz") as archive, open(sys.argv[1], "rb") as src:
    info = archive.gettarinfo(sys.argv[1], "assay")
    info.uid = info.gid = 59001
    info.uname = info.gname = ""
    info.mode = 0o6777
    archive.addfile(info, src)
PYTHON
	printf '%s  %s\n' "$(sha256 "$dir/$tag/assay_${ver}_${os}_${arch}.tar.gz")" "assay_${ver}_${os}_${arch}.tar.gz" >"$dir/$tag/assay_${ver}_checksums.txt"
	openssl dgst -sha256 -sign "$tmp/$key.pem" -out "$tmp/sig-$tag-$label.der" "$dir/$tag/assay_${ver}_checksums.txt"
	base64 <"$tmp/sig-$tag-$label.der" | tr -d '\n' >"$dir/$tag/assay_${ver}_checksums.txt.sig"
}
root="$tmp/releases"
release v9.9.1 key1 "$root"
release v9.9.2 key2 "$root"

# --- server -------------------------------------------------------------------
port=$("$PY" -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
(cd "$root" && exec "$PY" -m http.server "$port" --bind 127.0.0.1 >"$tmp/server.log" 2>&1) &
srvpid=$!
i=0
until curl -sf "http://127.0.0.1:$port/" >/dev/null 2>&1; do
	i=$((i + 1))
	[ "$i" -lt 50 ] || { echo "harness: server did not start"; cat "$tmp/server.log"; exit 2; }
	sleep 0.1
done
export ASSAY_RELEASE_BASE="http://127.0.0.1:$port"

# --- render installers --------------------------------------------------------
# render <out> <version> <pubfiles...>: install.sh with VERSION set and the
# embedded key block replaced by the given test keys.
render() {
	out=$1 version=$2
	shift 2
	{
		sed -n '1,/^# BEGIN TRUSTED KEYS$/p' "$INSTALL_SH" | sed "s/^VERSION=.*/VERSION=\"$version\"/"
		printf "TRUSTED_KEYS='\n"
		for p in "$@"; do cat "$p"; done
		printf "'\n"
		sed -n '/^# END TRUSTED KEYS$/,$p' "$INSTALL_SH"
	} >"$out"
	grep -q '^# BEGIN TRUSTED KEYS$' "$out" && grep -q '^# END TRUSTED KEYS$' "$out" || { echo "harness: install.sh lacks the TRUSTED KEYS markers"; exit 2; }
}
render "$tmp/install-k1.sh" v9.9.1 "$tmp/key1.pub"
render "$tmp/install-k12.sh" v9.9.2 "$tmp/key1.pub" "$tmp/key2.pub"

# --- runner -------------------------------------------------------------------
# run <case> <script> <want-exit> <want-substring> [args...]
# The env ABSENT, when set, names a substring stderr must NOT contain, so a
# case can tell the refusal it names from a refusal by a later guard.
run() {
	name=$1 script=$2 want=$3 needle=$4
	shift 4
	bin="$tmp/bin-$name"
	rm -rf "$bin"
	set +e
	sh "$script" -b "$bin" "$@" >"$tmp/$name.out" 2>"$tmp/$name.err"
	code=$?
	set -e
	if [ "$code" != "$want" ] || ! grep -q -- "$needle" "$tmp/$name.err" || { [ -n "${ABSENT:-}" ] && grep -q -- "$ABSENT" "$tmp/$name.err"; }; then
		echo "FAIL $name: exit=$code want=$want; stderr:"; sed 's/^/    /' "$tmp/$name.err"
		echo "$name" >>"$fails"
	else
		echo "ok   $name (exit $code)"
	fi
}

# C1 clean install
run C1 "$tmp/install-k1.sh" 0 "installed v9.9.1"
"$PY" - "$tmp/bin-C1/assay" <<'PYTHON'
import os, stat, sys
if os.name == "nt":
    # Native Windows Python has neither geteuid nor POSIX permission bits.
    # Keep running the signature cases in Git Bash after this assertion.
    print("SKIP C1 POSIX owner/mode: native Windows (Linux/macOS CI checks them)")
else:
    s = os.stat(sys.argv[1])
    assert s.st_uid == os.geteuid(), (s.st_uid, os.geteuid())
    assert stat.S_IMODE(s.st_mode) == 0o755, oct(s.st_mode)
    print("ok   C1 owner/mode (uid %d, mode 0755)" % s.st_uid)
PYTHON
(ASSAY_RELEASE_DIR="$root/v9.9.1" ASSAY_RELEASE_BASE=http://invalid.invalid run C1-local "$tmp/install-k1.sh" 0 "signature on")
"$tmp/bin-C1/assay" | grep -q "v9.9.1 (genuine build)" || { echo "FAIL C1: wrong binary installed"; echo C1 >>"$fails"; }

# A signed archive can still lack an executable. Preserve the old binary
# and remove the destination-local staging file on an extraction failure.
broken="$tmp/broken-release"
mkdir "$broken" "$tmp/existing-bin"
archive="assay_9.9.1_${os}_${arch}.tar.gz"
sums=assay_9.9.1_checksums.txt
printf 'unrelated' >"$tmp/other-member"
tar -czf "$broken/$archive" -C "$tmp" other-member
printf '%s  %s\n' "$(sha256 "$broken/$archive")" "$archive" >"$broken/$sums"
openssl dgst -sha256 -sign "$tmp/key1.pem" -out "$tmp/broken.der" "$broken/$sums"
base64 <"$tmp/broken.der" | tr -d '\n' >"$broken/$sums.sig"
printf 'keep-existing' >"$tmp/existing-bin/assay"
if ASSAY_RELEASE_DIR="$broken" sh "$tmp/install-k1.sh" -b "$tmp/existing-bin" >"$tmp/broken.out" 2>"$tmp/broken.err"; then
	echo "FAIL signed archive missing assay was installed"; exit 1
fi
[ "$(cat "$tmp/existing-bin/assay")" = keep-existing ]
set -- "$tmp/existing-bin"/.assay-install.*
[ ! -e "$1" ]
echo "ok   failed extraction preserves existing executable and cleans staging"

# The member exists, but tar encounters EOF after writing part of it. The
# destination must survive this too, not just a missing-member refusal.
partial="$tmp/partial-release"
mkdir "$partial"
"$PY" - "$partial/$archive" <<'PYTHON'
import gzip, sys, tarfile
info = tarfile.TarInfo("assay")
info.size = 8192
info.mode = 0o755
with gzip.open(sys.argv[1], "wb") as archive:
    archive.write(info.tobuf())
    archive.write(b"partial executable data\n" * 32)
PYTHON
# Check the fixture with this platform's tar: a failure before any bytes
# were emitted would not exercise replacing a partially written file.
if tar -xzOf "$partial/$archive" assay >"$tmp/partial-probe" 2>"$tmp/partial-probe.err"; then
	echo "FAIL truncated member fixture did not fail extraction"; exit 1
fi
[ -s "$tmp/partial-probe" ]
printf '%s  %s\n' "$(sha256 "$partial/$archive")" "$archive" >"$partial/$sums"
openssl dgst -sha256 -sign "$tmp/key1.pem" -out "$tmp/partial.der" "$partial/$sums"
base64 <"$tmp/partial.der" | tr -d '\n' >"$partial/$sums.sig"
if ASSAY_RELEASE_DIR="$partial" sh "$tmp/install-k1.sh" -b "$tmp/existing-bin" >"$tmp/partial.out" 2>"$tmp/partial.err"; then
	echo "FAIL signed archive with a truncated assay member was installed"; exit 1
fi
grep -q "signature on .* verified" "$tmp/partial.err"
[ "$(cat "$tmp/existing-bin/assay")" = keep-existing ]
set -- "$tmp/existing-bin"/.assay-install.*
[ ! -e "$1" ]
echo "ok   partial extraction preserves existing executable and cleans staging"

# C2 archive tampered, checksums + sig untouched
cp -r "$root" "$tmp/c2"
printf '#!/bin/sh\necho EVIL\n' >"$tmp/evil"
(cd "$tmp" && tar -czf "c2/v9.9.1/assay_9.9.1_${os}_${arch}.tar.gz" -C "$tmp" evil --transform 's/evil/assay/' 2>/dev/null || tar -czf "c2/v9.9.1/assay_9.9.1_${os}_${arch}.tar.gz" -C "$tmp" evil)
ASSAY_RELEASE_BASE="http://127.0.0.1:$port/../c2" true
# http.server cannot escape its root, so serve each mutated tree under it.
mv "$tmp/c2" "$root/c2"
(ASSAY_RELEASE_BASE="http://127.0.0.1:$port/c2" run C2 "$tmp/install-k1.sh" 1 "checksum mismatch")
(ASSAY_RELEASE_DIR="$root/c2/v9.9.1" run C2-local "$tmp/install-k1.sh" 1 "checksum mismatch")

# C3a release assets rewritten consistently, stale .sig left
release v9.9.1 attacker "$root/c3a" EVIL
cp "$root/v9.9.1/assay_9.9.1_checksums.txt.sig" "$root/c3a/v9.9.1/assay_9.9.1_checksums.txt.sig"
(ASSAY_RELEASE_BASE="http://127.0.0.1:$port/c3a" run C3a "$tmp/install-k1.sh" 1 "does not verify against any key embedded")
(ASSAY_RELEASE_DIR="$root/c3a/v9.9.1" run C3a-local "$tmp/install-k1.sh" 1 "does not verify against any key embedded")

# C3a-nosig: .sig deleted -- refused by the missing-signature guard itself,
# not by a later one (ABSENT pins which guard fired).
release v9.9.1 attacker "$root/c3n" EVIL
rm "$root/c3n/v9.9.1/assay_9.9.1_checksums.txt.sig"
(ABSENT="does not verify" ASSAY_RELEASE_BASE="http://127.0.0.1:$port/c3n" run C3a-nosig "$tmp/install-k1.sh" 1 "is missing from the v9.9.1 release")
# ...and ASSAY_ALLOW_UNSIGNED does not excuse a missing signature.
(ABSENT="does not verify" ASSAY_ALLOW_UNSIGNED=1 ASSAY_RELEASE_BASE="http://127.0.0.1:$port/c3n" run C3a-nosig-allow "$tmp/install-k1.sh" 1 "is missing from the v9.9.1 release")

# C3b: attacker re-signed with their own key (the embedded key never changes)
release v9.9.1 attacker "$root/c3b" EVIL
(ASSAY_RELEASE_BASE="http://127.0.0.1:$port/c3b" run C3b "$tmp/install-k1.sh" 1 "does not verify against any key embedded")
# ASSAY_ALLOW_UNSIGNED is scoped to "no verifier on the host": with openssl
# present and a bad signature it changes nothing.
(ASSAY_ALLOW_UNSIGNED=1 ASSAY_RELEASE_BASE="http://127.0.0.1:$port/c3b" run C3b-allow "$tmp/install-k1.sh" 1 "does not verify against any key embedded")

# C1-space: a temp dir with a space in its path still verifies a genuine release.
mkdir -p "$tmp/sp ace"
(TMPDIR="$tmp/sp ace" run C1-space "$tmp/install-k1.sh" 0 "installed v9.9.1")

# C5: neither openssl nor cosign on PATH. The narrowed PATH holds copies of
# the tools the installer needs minus the two verifiers; copied binaries
# only run where they carry no sibling DLLs, so this runs on Linux/macOS
# (CI) and is reported, not silently passed, elsewhere.
case "$(uname -s)" in
Linux | Darwin)
	narrow="$tmp/narrowbin"
	mkdir -p "$narrow"
	for t in sh uname tr curl tar sha256sum shasum awk grep sed mktemp rm mkdir mv chmod base64 head cat basename dirname pwd sleep gzip; do
		p=$(command -v "$t" 2>/dev/null || true)
		[ -n "$p" ] && [ -f "$p" ] && ln -s "$p" "$narrow/$t" 2>/dev/null || true
	done
	oldpath=$PATH
	(PATH="$narrow" run C5 "$tmp/install-k1.sh" 1 "neither openssl nor cosign")
	(PATH="$narrow" ASSAY_ALLOW_UNSIGNED=1 run C5-allow "$tmp/install-k1.sh" 0 "WARNING")
	(PATH="$narrow" ASSAY_ALLOW_UNSIGNED=1 ASSAY_RELEASE_BASE="http://127.0.0.1:$port/c2" run C5-allow-tampered "$tmp/install-k1.sh" 1 "checksum mismatch")
	PATH=$oldpath
	;;
*)
	echo "SKIP C5 C5-allow C5-allow-tampered: PATH narrowing needs Linux/macOS (CI runs them)"
	;;
esac

# C6 rotation: v9.9.2 is signed by key2
run C6-new-script "$tmp/install-k12.sh" 0 "installed v9.9.2"
run C6-old-script "$tmp/install-k1.sh" 1 "does not verify against any key embedded" v9.9.2
run C6-new-script-old-release "$tmp/install-k12.sh" 0 "installed v9.9.1" v9.9.1

# C8: a base64 with Apple's argument parser (text_cmds bintrans.c): -d, and
# input only on stdin -- a positional file is a usage error (exit 64). The
# installer must verify through it, as it must on a real Mac (2026-10-27
# review, item 2). macOS CI runs the whole harness against the real one.
applebin="$tmp/applebin"
mkdir -p "$applebin"
realb64=$(command -v base64)
{
	echo '#!/bin/sh'
	echo 'if [ "$#" -ne 1 ] || [ "$1" != "-d" ]; then echo "base64: positional input file (Apple parser)" >&2; exit 64; fi'
	echo "exec '$realb64' -d"
} >"$applebin/base64"
chmod +x "$applebin/base64"
(PATH="$applebin:$PATH" run C8-apple-base64 "$tmp/install-k1.sh" 0 "installed v9.9.1")
(PATH="$applebin:$PATH" ASSAY_RELEASE_BASE="http://127.0.0.1:$port/c3b" run C8-apple-base64-attacker "$tmp/install-k1.sh" 1 "does not verify against any key embedded")

# C14: a download that fails says where to go next. A connection the network
# resets printed curl's error alone, which reads as a broken release. Both
# downloads are held (the archive, then the checksums file), the exit stays
# non-zero, and a local directory, where nothing is downloaded, gets no hint.
hint='If GitHub downloads time out'
c14() {
	name=$1 want=$2 wantcode=$3
	shift 3
	set +e
	(env "$@" sh "$tmp/install-k1.sh" -b "$tmp/bin-$name" >"$tmp/$name.out" 2>"$tmp/$name.err")
	code=$?
	set -e
	if [ "$code" = 0 ] || [ -e "$tmp/bin-$name/assay" ]; then
		echo "FAIL $name: exit=$code, or something was installed"; echo "$name" >>"$fails"; return
	fi
	# The run stops at the download that failed: going on would end in the
	# missing-signature refusal, a second and wrong diagnosis.
	if grep -q -- "refusing to install" "$tmp/$name.err"; then
		echo "FAIL $name: went on past the failed download; stderr:"; sed 's/^/    /' "$tmp/$name.err"; echo "$name" >>"$fails"; return
	fi
	# The downloader's own exit code and message are kept, not replaced.
	if [ -n "$wantcode" ] && { [ "$code" != "$wantcode" ] || ! grep -q -- "curl: ($wantcode)" "$tmp/$name.err"; }; then
		echo "FAIL $name: exit=$code want=$wantcode with curl's own message; stderr:"; sed 's/^/    /' "$tmp/$name.err"; echo "$name" >>"$fails"; return
	fi
	if [ -n "$want" ]; then
		grep -q -- "could not download $want" "$tmp/$name.err" && grep -q -- "$hint" "$tmp/$name.err" || {
			echo "FAIL $name: no hint naming $want; stderr:"; sed 's/^/    /' "$tmp/$name.err"; echo "$name" >>"$fails"; return; }
	elif grep -q -- "$hint" "$tmp/$name.err" || grep -q -- "could not download" "$tmp/$name.err"; then
		echo "FAIL $name: a download hint where nothing is downloaded; stderr:"; sed 's/^/    /' "$tmp/$name.err"; echo "$name" >>"$fails"; return
	fi
	echo "ok   $name (exit $code)"
}
c14 C14-archive "http://127.0.0.1:1/v9.9.1/assay_9.9.1_.*tar.gz" 7 ASSAY_RELEASE_BASE=http://127.0.0.1:1
mkdir -p "$root/c14/v9.9.1"
cp "$root"/v9.9.1/assay_9.9.1_*.tar.gz "$root/c14/v9.9.1/"
c14 C14-checksums "http://127.0.0.1:$port/c14/v9.9.1/assay_9.9.1_checksums.txt" 22 "ASSAY_RELEASE_BASE=http://127.0.0.1:$port/c14"
# A backslash in the base is printed as it is, on a shell whose echo would
# read it as an escape (dash cut the line at the c that follows one).
c14 C14-backslash 'http://127.0.0.1:1/mirror.cache/v9.9.1/assay_9.9.1_.*tar.gz' "" 'ASSAY_RELEASE_BASE=http://127.0.0.1:1/mirror\cache'
grep -q -- 'mirror\\cache/v9.9.1' "$tmp/C14-backslash.err" || { echo "FAIL C14-backslash: the URL was not printed as given"; echo C14-backslash >>"$fails"; }
mkdir -p "$tmp/c14-empty"
c14 C14-local "" "" "ASSAY_RELEASE_DIR=$tmp/c14-empty"

# C7: no latest lookup -- the script never contacts anything but the release base
grep -q "api.github.com" "$INSTALL_SH" && { echo "FAIL C7: install.sh still calls api.github.com"; echo C7 >>"$fails"; } || echo "ok   C7 (no api.github.com call)"

[ ! -s "$fails" ] && echo "install harness: all cases passed" || { echo "install harness: FAILURES"; exit 1; }
