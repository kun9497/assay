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
	if localPath == NoFileLocation {
		return ""
	}
	for _, prefix := range localImagePrefixes {
		if rest, ok := strings.CutPrefix(target, prefix); ok {
			// A caller that knows the path (scancmd) passes the one to write,
			// with a layout's selector kept apart from it (LayoutLocation);
			// otherwise the path is the target's own.
			selector := ""
			if localPath != "" {
				rest, selector, _ = strings.Cut(localPath, NoFileLocation)
			}
			if windows {
				rest = windowsPath(rest)
			}
			// The selector is a name inside the layout, not a path: its
			// separators are not turned. A ref name `a\b` written `a/b`
			// names no image.
			if strings.HasPrefix(rest, "//") {
				// A UNC path stays a UNC path here, whatever its server:
				// this location is read by scanning it again, and the
				// empty-authority form the file scheme needs for a server
				// such as `localhost` is four slashes, which Windows does
				// not open (QA 2026-12-08: such a location exited 2).
				if windows {
					return prefix + escapeSegments(rest) + escapeSegments(selector)
				}
				return prefix + afterScheme(rest, windows) + escapeSegments(selector)
			}
			return prefix + escapeSegments(rest) + escapeSegments(selector)
		}
	}
	if localPath != "" {
		return fileURI(localPath, windows)
	}
	return target
}

// resultFileURI is the location path p of a finding, a skip or an unread part
// as a URI (review 2026-12-23). file is the path of the one file the scan
// read, "" when it read anything else, and target the URI the run-level
// results give that file.
//
// p is that file, or an entry in it ("app.jar!BOOT-INF/lib/x.jar"), exactly
// as the target was typed. On Windows the typed path is not one a URI can be
// split from: `C:\work\app.jar` came out as the one segment
// C%3A%5Cwork%5Capp.jar while the same document's run-level results said
// file:///C:/work/app.jar. It is written as they write it, with the entry
// behind it as before. Every other host keeps the path as typed, encoded.
//
// A file with no URI every reader opens as itself (NoFileLocation; target is
// "") keeps the encoded path too. A run-level result goes without a location
// then, but a finding without one is a finding code scanning drops.
func resultFileURI(p, file, target string, windows bool) string {
	if !windows || file == "" || target == "" {
		return pathURI(p)
	}
	entry, ok := strings.CutPrefix(p, file)
	if !ok || entry != "" && entry[0] != '!' {
		return pathURI(p)
	}
	return target + pathURI(entry)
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
// what it names depends on that drive's current directory. On Windows the
// caller replaces it with the file's final path before it gets here
// (scancmd's checkedLocalPath); one that arrives anyway is written as a
// relative path with the colon encoded, which at least is not read as a
// scheme.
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

// NoFileLocation is the localPath a caller passes when the scanned target has
// no file URI that is safe to write (QA 2026-12-08): the run-level results
// then carry no location. It is a NUL, which no path holds.
//
// Windows is where this happens. Under the extended-length prefix `\\?\`
// every name is taken as written, so `bill.cdx.json.` is a file of its own
// beside `bill.cdx.json`; without the prefix Win32 drops the trailing dot. A
// file URI carries no prefix, so what a reader opens depends on the reader.
// Measured for `\\?\C:\d\bill.cdx.json.`:
//
//	file:///C:/d/bill.cdx.json.       Node the file; Python and .NET bill.cdx.json
//	file:////%3F/C:/d/bill.cdx.json.  Node and .NET refuse it; Python bill.cdx.json
//
// Each form opens another file somewhere, and a location that opens another
// file is worse than none. Which targets are in that position is not decided
// from the spelling, here or anywhere: scancmd opens the path a URI would
// carry both ways and compares the file with the one the scan read.
var NoFileLocation = string(rune(0))

// LayoutLocation is the localPath for an oci-dir: target: the layout's
// directory, and the `@which` that picks one of its images, "" when there is
// none. They travel apart because only the first is a path.
func LayoutLocation(dir, selector string) string {
	if selector == "" {
		return dir
	}
	return dir + NoFileLocation + selector
}

// WindowsURIPath is the absolute Windows path the URI written for p carries,
// separators turned back, and whether there is one: a drive path or a UNC
// path. It is what a reader of that URI opens, so it is what scancmd checks
// against the scanned file before the URI is written.
func WindowsURIPath(p string) (string, bool) {
	p = windowsPath(p)
	switch {
	case isDriveAbsolute(p):
	case strings.HasPrefix(p, "//") && !strings.HasPrefix(p, "//?/") && !strings.HasPrefix(p, "//./") && len(p) > 2 && p[2] != '/':
	default:
		return "", false
	}
	return strings.ReplaceAll(p, "/", `\`), true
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
