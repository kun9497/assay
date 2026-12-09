#!/bin/sh
# assay installer. Downloads this release's prebuilt binary for your OS/arch
# from the GitHub Release, verifies the release's checksums file against the
# project's signing key embedded below (D137), verifies the archive's SHA256
# against that file, and installs the one binary.
#
#   sh -c 't=$(mktemp) && curl -sSfL -o "$t" https://raw.githubusercontent.com/kun9497/assay/<commit>/install.sh && sh "$t"; s=$?; rm -f "$t"; exit $s'
#
# Download to a temporary file first, then run and remove it: piping curl
# into sh returns 0 on a failed download, because sh reads nothing and
# exits clean (Linux QA of v0.18.1), and a fixed file name in the working
# directory overwrote a file of that name (main QA of 672fe7a).
#
# The README pins the installer to an immutable Git commit.
# This script installs the version it was published with (VERSION below);
# a tag after the flags (`sh "$t" -b /usr/local/bin vX.Y.Z`) installs another release, still verified against the
# keys embedded here, so an older script cannot install a release signed by
# a key it predates (run the installer published with that release).
#
# Flags:
#   -b <dir>   install directory (default: ./bin)
#   <version>  a tag to install, e.g. v0.12.0 (default: VERSION below)
#
# Environment:
#   ASSAY_RELEASE_DIR        local directory containing the archive, checksums
#                            and signature downloaded from the release.
#   ASSAY_ALLOW_UNSIGNED=1   if neither openssl nor cosign is available,
#                            fall back to the SHA256 check alone (loudly).
#                            Never needed on a stock Linux or macOS.
#   ASSAY_OS / ASSAY_ARCH    override the detected platform (cross-install).
#
# POSIX sh, no bashisms -- needs curl (or wget), tar, sha256sum (or shasum),
# base64, and openssl (or cosign) to verify the signature. It never runs
# anything it downloads; it only extracts one binary.
set -eu

REPO="kun9497/assay"
BINDIR="./bin"
# Set by scripts/prepare-release.sh when preparing a release.
# Releases before the first signed one carry no checksums signature and are
# refused by this script; the README says which release that is.
VERSION="v0.21.0"
RELEASE_BASE="${ASSAY_RELEASE_BASE:-https://github.com/${REPO}/releases/download}"

# The public keys this installer trusts, PEM, one per release signing key.
# Rotation: release N+1's script carries keys N and N+1; a later one drops N.
# BEGIN TRUSTED KEYS
TRUSTED_KEYS='
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIJp1pXQuHML8/s3OnIas+O/upoke
VxyV0PZvba/q+F7T/1S10tKP7JL5QUE9DXJZPcYDVWoCyvM0NfUJuNvv0Q==
-----END PUBLIC KEY-----
'
# END TRUSTED KEYS

usage() {
	echo "usage: install.sh [-b <dir>] [<version>]" >&2
	exit 2
}

while [ $# -gt 0 ]; do
	case "$1" in
	-b)
		[ $# -ge 2 ] || usage
		BINDIR="$2"
		shift 2
		;;
	-h | --help) usage ;;
	v*)
		VERSION="$1"
		shift
		;;
	*) usage ;;
	esac
done

# --- detect platform ---------------------------------------------------------
os="${ASSAY_OS:-$(uname -s | tr '[:upper:]' '[:lower:]')}"
case "$os" in
linux | darwin) ;;
*)
	echo "assay: no prebuilt binary for OS '$os' — try 'go install github.com/${REPO}/cmd/assay@latest'" >&2
	exit 1
	;;
esac

arch="${ASSAY_ARCH:-$(uname -m)}"
case "$arch" in
x86_64 | amd64) arch="amd64" ;;
aarch64 | arm64) arch="arm64" ;;
*)
	echo "assay: no prebuilt binary for arch '$arch' — try 'go install github.com/${REPO}/cmd/assay@latest'" >&2
	exit 1
	;;
esac

# --- download helper ---------------------------------------------------------
if [ -n "${ASSAY_RELEASE_DIR:-}" ]; then
	# The recovery downloader stages these three files together. Copy them
	# into our private directory and run the normal signature and hash checks.
	fetch() { cp "${ASSAY_RELEASE_DIR}/${1##*/}" "$2"; }
elif command -v curl >/dev/null 2>&1; then
	fetch() { curl -sSfL "$1" -o "$2"; }
elif command -v wget >/dev/null 2>&1; then
	fetch() { wget -qO "$2" "$1"; }
else
	echo "assay: need curl or wget to download" >&2
	exit 1
fi

# GoReleaser's archive names strip the leading 'v' from the version.
ver_noV=$(echo "$VERSION" | sed 's/^v//')
archive="assay_${ver_noV}_${os}_${arch}.tar.gz"
sums="assay_${ver_noV}_checksums.txt"
base="${RELEASE_BASE}/${VERSION}"

tmp=$(mktemp -d)
staged=""
trap 'rm -rf "$tmp"; [ -z "$staged" ] || rm -f "$staged"' EXIT

# A failed download keeps the downloader's own message and exit code, and
# adds where to go next: a connection the network resets (curl 35, seen on
# release-assets.githubusercontent.com) otherwise reads as a broken release.
# Not for ASSAY_RELEASE_DIR, where nothing is downloaded, and not for the
# signature below, whose absence has its own refusal.
download() {
	fetch "$1" "$2" && return 0
	code=$?
	if [ -z "${ASSAY_RELEASE_DIR:-}" ]; then
		# printf, not echo: the URL is the caller's text, and dash's echo
		# reads a backslash in it as an escape.
		printf 'assay: could not download %s\n' "$1" >&2
		echo "assay:   if the release exists and the connection failed, see \"If GitHub downloads time out\" in the README: https://github.com/${REPO}#install" >&2
	fi
	exit "$code"
}

echo "assay: installing ${archive} (${VERSION})" >&2
download "${base}/${archive}" "${tmp}/${archive}"
download "${base}/${sums}" "${tmp}/${sums}"
if ! fetch "${base}/${sums}.sig" "${tmp}/${sums}.sig" 2>/dev/null; then
	# Refused, never warned about: every release from the first signed one
	# onward attaches the signature, so a missing one is a stripped one.
	echo "assay: ${sums}.sig is missing from the ${VERSION} release — refusing to install an unsigned checksums file" >&2
	exit 1
fi

# --- verify the checksums file's signature -----------------------------------
# cosign sign-blob writes the base64 of a DER ECDSA-P256-SHA256 signature;
# openssl verifies exactly that once decoded, and is on every stock Linux and
# macOS where cosign is not. Each embedded key is tried in turn.
verified=""
n=0
printf '%s\n' "$TRUSTED_KEYS" | awk -v dir="$tmp" '
	/-----BEGIN PUBLIC KEY-----/ { n++; f = dir "/key" n ".pub" }
	f != "" { print > f }
	/-----END PUBLIC KEY-----/ { close(f); f = "" }
'
for k in "$tmp"/key*.pub; do
	[ -f "$k" ] || continue
	n=$((n + 1))
done
[ "$n" -gt 0 ] || {
	echo "assay: this installer embeds no trusted key; it is not a published copy — refusing to install" >&2
	exit 1
}
# The key files are iterated as a quoted glob, never through a space-joined
# list: a temp dir with a space in its path would otherwise split every
# key path and refuse a genuine release as "does not verify".
verify_with_openssl() {
	# On stdin, never as an argument: Apple's base64 takes its input only
	# from stdin (or -i), and a positional file is a usage error there, so
	# a genuine release failed to verify on every Mac (2026-10-27 review).
	base64 -d <"${tmp}/${sums}.sig" >"${tmp}/sig.der" 2>/dev/null || return 1
	for k in "$tmp"/key*.pub; do
		[ -f "$k" ] || continue
		if openssl dgst -sha256 -verify "$k" -signature "${tmp}/sig.der" "${tmp}/${sums}" >/dev/null 2>&1; then
			verified="$(basename "$k")"
			return 0
		fi
	done
	return 1
}
verify_with_cosign() {
	for k in "$tmp"/key*.pub; do
		[ -f "$k" ] || continue
		if cosign verify-blob --key "$k" --signature "${tmp}/${sums}.sig" --insecure-ignore-tlog=true "${tmp}/${sums}" >/dev/null 2>&1; then
			verified="$(basename "$k")"
			return 0
		fi
	done
	return 1
}
if command -v openssl >/dev/null 2>&1; then
	verify_with_openssl || {
		echo "assay: signature on ${sums} does not verify against any key embedded in this installer (${VERSION}) — refusing to install" >&2
		echo "assay:   run the installer published with the release you want; see the README" >&2
		exit 1
	}
	echo "assay: signature on ${sums} verified (openssl, ${verified})" >&2
elif command -v cosign >/dev/null 2>&1; then
	verify_with_cosign || {
		echo "assay: signature on ${sums} does not verify against any key embedded in this installer (${VERSION}) — refusing to install" >&2
		echo "assay:   run the installer published with the release you want; see the README" >&2
		exit 1
	}
	echo "assay: signature on ${sums} verified (cosign, ${verified})" >&2
elif [ "${ASSAY_ALLOW_UNSIGNED:-}" = "1" ]; then
	echo "assay: WARNING: neither openssl nor cosign is available; ${sums}.sig was NOT checked and the checksums file itself is not authenticated — continuing with the SHA256 check alone because ASSAY_ALLOW_UNSIGNED=1" >&2
else
	echo "assay: neither openssl nor cosign is available to verify ${sums}.sig — refusing to install (set ASSAY_ALLOW_UNSIGNED=1 to accept the sha256 check alone)" >&2
	exit 1
fi

# --- verify checksum ---------------------------------------------------------
expected=$(grep " ${archive}\$" "${tmp}/${sums}" | awk '{print $1}')
[ -n "$expected" ] || {
	echo "assay: ${archive} is not listed in ${sums} — refusing to install unverified" >&2
	exit 1
}
if command -v sha256sum >/dev/null 2>&1; then
	actual=$(sha256sum "${tmp}/${archive}" | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
	actual=$(shasum -a 256 "${tmp}/${archive}" | awk '{print $1}')
else
	echo "assay: need sha256sum or shasum to verify the download" >&2
	exit 1
fi
if [ "$expected" != "$actual" ]; then
	echo "assay: checksum mismatch for ${archive}" >&2
	echo "  expected ${expected}" >&2
	echo "  actual   ${actual}" >&2
	exit 1
fi

# --- install -----------------------------------------------------------------
mkdir -p "$BINDIR"
if [ -d "$BINDIR/assay" ]; then
	echo "assay: $BINDIR/assay is a directory" >&2
	exit 1
fi
# A root extraction restores the release builder's numeric UID from tar.
# Stream only the bytes into our own file, on the destination filesystem,
# so a failed extraction also leaves the existing executable intact.
staged=$(mktemp "$BINDIR/.assay-install.XXXXXXXX")
tar -xzOf "$tmp/$archive" assay >"$staged"
if [ ! -s "$staged" ]; then
	echo "assay: the release archive contained no executable data" >&2
	exit 1
fi
chmod 0755 "$staged"
mv -f "$staged" "$BINDIR/assay"
staged=""

echo "assay: installed ${VERSION} to ${BINDIR}/assay" >&2
case ":$PATH:" in
*":${BINDIR}:"*) ;;
*)
	# Not on PATH: hand the user a copy-pasteable next step instead of a
	# description of one -- "assay: command not found" right after a
	# successful install is this script's most likely support question.
	case "$BINDIR" in
	/*) absdir="$BINDIR" ;;
	*) absdir="$(pwd)/${BINDIR#./}" ;;
	esac
	echo "assay: ${BINDIR} is not on your PATH. Either:" >&2
	echo "assay:   sudo install ${absdir}/assay /usr/local/bin/" >&2
	echo "assay:   # or: export PATH=\"${absdir}:\$PATH\"" >&2
	;;
esac
