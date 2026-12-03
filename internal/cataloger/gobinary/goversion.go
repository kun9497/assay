package gobinary

import "github.com/kun9497/assay/internal/pkgmeta"

// normalizeGoVersion is pkgmeta.NormalizeGoVersion, which the SBOM readers
// call on a `pkg:golang/stdlib` purl as well (QA 2026-12-03, J5): one
// normalization for every reader of a toolchain version, so a binary and the
// SBOM of it are judged on the same stdlib version.
func normalizeGoVersion(v string) (string, bool) {
	return pkgmeta.NormalizeGoVersion(v)
}
