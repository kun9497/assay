package report

import (
	"net/url"
	"runtime"
	"strings"
)

// localImagePrefixes are the image schemes whose remainder is a path on this
// machine (internal/source's schemeTarball and schemeLayout; report does not
// import source, so the two spellings are repeated here).
var localImagePrefixes = []string{"docker-archive:", "oci-dir:"}

// targetLocationURI is the artifactLocation.uri of a run-level result, the
// ones that are about the whole scanned target (QA 2026-12-08).
//
// The target used to be written as typed. That is right for a registry
// reference, which is a name and not a path, and wrong for a file: the SBOM
// `clean Alpine #1.cdx.json` parsed as the path `clean Alpine ` and the
// fragment `1.cdx.json`, and `C:\work\sbom.json` as the scheme `c`. D179 made
// it matter, because every Alpine SBOM now carries such a result.
//
// The test of a URI written here is not its spelling: parsed and resolved, it
// names the file that was read.
//
// localPath is the target as a path, prefix stripped, when the scan read a
// file or a directory; "" for an image. A registry reference stays as typed:
// encoding it would turn `alpine:3.19` into another string, and nothing
// resolves it as a file anyway. A docker-archive: or oci-dir: target keeps
// its prefix, which says what kind of thing the path is, and has the path
// behind it encoded.
func targetLocationURI(target, localPath string) string {
	return targetLocationURIFor(target, localPath, runtime.GOOS == "windows")
}

// targetLocationURIFor takes the host's path convention as an argument so
// both conventions are testable on either host.
func targetLocationURIFor(target, localPath string, windows bool) string {
	if localPath != "" {
		if windows && UnnameableWindowsPath(localPath) {
			return ""
		}
		return fileURI(localPath, windows)
	}
	for _, prefix := range localImagePrefixes {
		if rest, ok := strings.CutPrefix(target, prefix); ok {
			if windows {
				if UnnameableWindowsPath(rest) {
					return ""
				}
				rest = windowsPath(rest)
			}
			if strings.HasPrefix(rest, "//") {
				return prefix + afterScheme(rest, windows)
			}
			return prefix + escapeSegments(rest)
		}
	}
	return target
}

// fileURI is a path on this machine as a URI reference that resolves to the
// same path. A relative path stays relative, and an absolute POSIX path stays
// an absolute-path reference, so a path with nothing to encode is written
// exactly as before. A Windows path has its separators turned first, since a
// backslash is not one in a URI; a drive or UNC path then needs the file
// scheme, because `C:/x` alone names the scheme `c`. On any other host a
// backslash is an ordinary file-name character and is encoded as one.
//
// A path that starts with two slashes needs the scheme on either host: a
// reference that starts "//" has an authority, so the POSIX path
// `//tmp/qa.json` written bare named the host `tmp` (QA 2026-12-08).
//
// A drive-relative Windows path (`C:sbom.json`) has no URI form of its own:
// what it names depends on that drive's current directory. The caller
// resolves it before it gets here (scancmd's sarifLocalPath); one that
// arrives anyway is written as a relative path with the colon encoded, which
// at least is not read as a scheme.
func fileURI(p string, windows bool) string {
	if windows {
		p = windowsPath(p)
		if isDriveAbsolute(p) {
			return "file:///" + escapeSegments(p)
		}
	}
	if strings.HasPrefix(p, "//") {
		return "file:" + afterScheme(p, windows)
	}
	return pathURI(p)
}

// UnnameableWindowsPath reports whether a Windows path names a file that no
// file URI opens as the same file in every reader (QA 2026-12-08, measured).
//
// Under the extended-length prefix `\\?\` Windows takes every name as
// written, so `bill.cdx.json.` and `bill.cdx.json ` are files of their own
// beside `bill.cdx.json`. Without the prefix Win32 drops the trailing dot or
// space and all three are one name. A file URI carries no prefix, so what a
// reader opens depends on the reader. For `\\?\C:\d\bill.cdx.json.`:
//
//	file:///C:/d/bill.cdx.json.       Node the file; Python and .NET bill.cdx.json
//	file:////%3F/C:/d/bill.cdx.json.  Node and .NET refuse it; Python bill.cdx.json
//
// Each form opens another file somewhere, and a location that opens another
// file is worse than none. Such a target gets "" here, the renderer points
// its run-level results at the placeholder it uses for a target with no
// name, and scancmd says so on stderr. A reserved device name (`NUL`,
// `COM1`) is in the same position.
//
// It is exported for scancmd's warning; the path is the caller's, as typed.
func UnnameableWindowsPath(p string) bool {
	rest, ok := strings.CutPrefix(strings.ReplaceAll(p, `\`, "/"), "//?/")
	if !ok {
		return false
	}
	for _, seg := range strings.Split(rest, "/") {
		if win32Alters(seg) {
			return true
		}
	}
	return false
}

// Win32RewritesPath reports whether a Windows path written WITHOUT the
// extended-length prefix holds a name Win32 changes before it opens the
// file: the scan of `bill.cdx.json.` read `bill.cdx.json`. The URI must name
// the file that was read, so scancmd resolves such a path first, which
// applies the same rewrite. "." and ".." are directory references here, not
// names.
func Win32RewritesPath(p string) bool {
	p = strings.ReplaceAll(p, `\`, "/")
	if strings.HasPrefix(p, "//?/") {
		return false
	}
	for _, seg := range strings.Split(p, "/") {
		if seg != "." && seg != ".." && win32Alters(seg) {
			return true
		}
	}
	return false
}

// win32Alters reports whether Win32 path normalisation changes a path
// segment: it drops trailing dots and spaces, and takes a reserved device
// name, with any extension, for the device.
func win32Alters(seg string) bool {
	if seg == "" {
		return false
	}
	if last := seg[len(seg)-1]; last == '.' || last == ' ' {
		return true
	}
	base, _, _ := strings.Cut(seg, ".")
	switch base = strings.ToUpper(strings.TrimRight(base, " ")); base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	return len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '0' && base[3] <= '9'
}

// windowsPath turns a Windows path's separators and drops the extended-length
// and device prefixes (QA 2026-12-08). `\\?\C:\work\s.json` is the file
// `C:\work\s.json` and `\\?\UNC\srv\share\s.json` is `\\srv\share\s.json`;
// read as an ordinary UNC path, the first had "?" for its server and came out
// as `file://%3F/C:/...`, which a URI parser refuses. A prefix in front of
// anything else (a volume GUID) stays, and afterScheme keeps it whole.
func windowsPath(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	for _, prefix := range []string{"//?/", "//./"} {
		rest, ok := strings.CutPrefix(p, prefix)
		if !ok {
			continue
		}
		if len(rest) >= 4 && strings.EqualFold(rest[:4], "UNC/") {
			return "//" + rest[4:]
		}
		if isDriveAbsolute(rest) {
			return rest
		}
	}
	return p
}

// afterScheme is what follows a scheme's colon for a path that starts with
// two slashes. A Windows UNC path's server is the URI's authority when it can
// be one. Everything else gets an empty authority in front of the whole path,
// both slashes kept, so no part of the path is taken for a host and the path
// that comes back is the path that went in: `file:////tmp/qa.json` has the
// path `//tmp/qa.json`, and `file:////%3F/Volume%7B..%7D/s.json` the path
// `//?/Volume{..}/s.json`, which is the volume path again once its slashes
// are turned.
//
// One spelling has no faithful form: the device namespace `\\.\pipe\x`. Its
// "." is a dot segment to any resolver, and percent-encoding a dot changes
// nothing. A scan target is a file or a directory, never one of these.
func afterScheme(p string, windows bool) string {
	if windows {
		if host, _, _ := strings.Cut(p[2:], "/"); isURIHost(host) {
			return escapeSegments(p)
		}
	}
	return "//" + escapeSegments(p)
}

// isURIHost reports whether a UNC server name can stand as a URI's host:
// letters, digits, "-", "_", "." and bytes outside ASCII, which a host may
// carry percent-encoded (a server named in Korean stays a server). Not "?" or
// a space, which no parser accepts there; not "." alone, the device
// namespace; and not "localhost", which a file URI reads as this machine's
// own path and not as the share `\\localhost\share`.
func isURIHost(h string) bool {
	if h == "" || h == "." || strings.EqualFold(h, "localhost") {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if c < 0x80 && !isDriveLetter(c) && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

// isDriveAbsolute reports whether a slash-separated path starts `X:/`.
func isDriveAbsolute(p string) bool {
	return len(p) >= 3 && isDriveLetter(p[0]) && p[1] == ':' && p[2] == '/'
}

func isDriveLetter(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// escapeSegments percent-encodes each segment and keeps the "/" between
// them. It is pathURI without the first segment's colon rule, for the
// callers that put a scheme in front: there a drive's colon cannot be read
// as one.
func escapeSegments(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}
