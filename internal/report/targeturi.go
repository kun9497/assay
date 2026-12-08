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
		return fileURI(localPath, windows)
	}
	for _, prefix := range localImagePrefixes {
		if rest, ok := strings.CutPrefix(target, prefix); ok {
			if windows {
				rest = strings.ReplaceAll(rest, `\`, "/")
			}
			return prefix + escapeSegments(rest)
		}
	}
	return target
}

// fileURI is a path on this machine as a URI reference whose path component
// decodes to the same path. A relative path stays relative, and an absolute
// POSIX path stays an absolute-path reference, so a path with nothing to
// encode is written exactly as before. A Windows path has its separators
// turned first, since a backslash is not one in a URI; a drive or UNC path
// then needs the file scheme, because `C:/x` alone names the scheme `c`. On
// any other host a backslash is an ordinary file-name character and is
// encoded as one.
func fileURI(p string, windows bool) string {
	if !windows {
		return pathURI(p)
	}
	p = strings.ReplaceAll(p, `\`, "/")
	switch {
	case strings.HasPrefix(p, "//"):
		// UNC: the server is the URI's authority.
		return "file:" + escapeSegments(p)
	case len(p) >= 3 && isDriveLetter(p[0]) && p[1] == ':' && p[2] == '/':
		return "file:///" + escapeSegments(p)
	}
	return pathURI(p)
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
