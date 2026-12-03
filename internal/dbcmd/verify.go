package dbcmd

import (
	"errors"
	"fmt"
	"io"

	"github.com/kun9497/assay/internal/store"
)

// contentVerifies holds the database at path to the digests its build
// recorded (D173) and reports whether it may be published or installed. A
// database that records no digests was built before D173 and has nothing to
// compare; it is let through with a warning, the same compatibility
// `--verify-db` cannot offer but a publish or an install can, because both
// have the previous database to fall back on. what names it in messages.
func contentVerifies(path, what string, stderr io.Writer) bool {
	db, err := store.Open(path)
	if err != nil {
		fmt.Fprintf(stderr, "error: %s is not a usable database: %v\n", what, err)
		return false
	}
	defer db.Close()
	return verifyOpened(db, what, stderr)
}

// verifyOpened is contentVerifies after the open, shared with seedVerifies,
// which opens a seed one schema behind as well.
func verifyOpened(db *store.Bolt, what string, stderr io.Writer) bool {
	_, err := db.Verify()
	switch {
	case err == nil:
		return true
	case errors.Is(err, store.ErrNoDigests):
		fmt.Fprintf(stderr, "warning: %s records no content digests (built before D173); its contents cannot be verified\n", what)
		return true
	default:
		fmt.Fprintf(stderr, "error: %s: %v\n", what, err)
		return false
	}
}

// Verify is `assay db verify` (D173): 0 when every entry is what the build
// recorded, 2 when it is not or the database records nothing to compare.
func Verify(dbPath string, stdout, stderr io.Writer) int {
	db, err := store.Open(dbPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	defer db.Close()
	n, err := db.Verify()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		fmt.Fprintln(stderr, "run `assay db update` to download it again, or `assay db build` to build it from source")
		return 2
	}
	if _, err := fmt.Fprintf(stdout, "%s: %d entries verified\n", dbPath, n); err != nil {
		return 2
	}
	return 0
}
