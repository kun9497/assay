package arch

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/kun9497/assay/internal/provider/buildepoch"
	"github.com/kun9497/assay/internal/store"
)

// DefaultArchiveURL is the Arch Linux Archive, which keeps the package files
// Arch has published (some from 2013, most from 2019 on) and a copy of its
// repositories' databases.
const DefaultArchiveURL = "https://archive.archlinux.org"

const (
	listingMaxBytes = 32 << 20
	repoMaxBytes    = 128 << 20
)

// repositories are the ones a package a tracker group names can be in.
var repositories = []string{"core", "extra", "multilib"}

// archivedBuilds is what the archive holds of the packages asked about: for
// each it answered for, the version of every build. A package absent here was
// not asked about or not answered for.
type archivedBuilds map[string][]string

// readArchive lists the builds of every package some fix of which may be
// written without its epoch, or with a wrong one. That is a package whose
// current build has an epoch, or that the repositories no longer hold, or
// that a group or the seed gives one. An epoch never goes down, so a package
// whose current build has none never had one: 65 of the tracker's packages
// are left on 2026-12-28, where asking for every one was over 600 requests.
//
// A repository that cannot be read leaves the packages it holds looking
// removed, so then only an epoch some other source gives is a reason to ask.
// An error comes with what was answered.
func readArchive(ctx context.Context, base string, rows []row, prior map[string]store.BuildEpoch) (archivedBuilds, error) {
	current := map[string]int{}
	reposErr := buildepoch.Each(ctx, repositories, func(repo string) error {
		u := fmt.Sprintf("%s/repos/last/%s/os/x86_64/%s.db", base, repo, repo)
		data, _, err := buildepoch.Request(ctx, u, nil, repoMaxBytes)
		if err != nil {
			return err
		}
		if err := readRepository(data, current); err != nil {
			return fmt.Errorf("%s: %w", u, err)
		}
		return nil
	})
	if reposErr != nil {
		reposErr = fmt.Errorf("repository databases: %w", reposErr)
		if len(current) == 0 {
			return nil, reposErr
		}
	}

	want := map[string]bool{}
	for _, r := range rows {
		fixed, ok := r.fixedIn()
		if !ok {
			continue
		}
		stated, _ := cutEpoch(fixed)
		for _, p := range r.Packages {
			epoch, held := current[p]
			_, known := prior[buildepoch.Key(p, fixed)]
			if p != "" && (stated > 0 || epoch > 0 || (!held && reposErr == nil) || known) {
				want[p] = true
			}
		}
	}
	names := make([]string, 0, len(want))
	for p := range want {
		names = append(names, p)
	}
	slices.Sort(names)

	out := archivedBuilds{}
	err := buildepoch.Each(ctx, names, func(p string) error {
		u := fmt.Sprintf("%s/packages/%s/%s/", base, url.PathEscape(p[:1]), url.PathEscape(p))
		data, status, err := buildepoch.Request(ctx, u, nil, listingMaxBytes)
		if status == http.StatusNotFound {
			return nil
		}
		if err != nil {
			return err
		}
		builds := readListing(string(data), p)
		if len(builds) == 0 {
			return fmt.Errorf("%s names no build of %s: the archive's listing may have changed shape", u, p)
		}
		out[p] = builds
		return nil
	})
	if err != nil {
		err = fmt.Errorf("package listings: %w", err)
	}
	return out, errors.Join(reposErr, err)
}

// readRepository adds the epoch of every package a repository database holds.
// Each package is a directory of the tar named <name>-<version>-<release>.
func readRepository(data []byte, epochs map[string]int) error {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return err
	}
	tr := tar.NewReader(zr)
	n := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		dir, _, _ := strings.Cut(h.Name, "/")
		if m := nameVersion.FindStringSubmatch(dir); m != nil {
			epochs[m[1]], _ = cutEpoch(m[2])
			n++
		}
	}
	if n == 0 {
		return errors.New("the repository database names no package")
	}
	return nil
}

var (
	nameVersion = regexp.MustCompile(`^(.+)-([^-]+-[^-]+)$`)
	listed      = regexp.MustCompile(`href="([^"/]+)\.pkg\.tar(?:\.[a-z0-9]+)?"`)
)

// readListing is the versions a package's directory listing names, one for
// each build whatever its architectures. The signature beside each file does
// not match.
func readListing(page, pkg string) []string {
	var out []string
	for _, m := range listed.FindAllStringSubmatch(page, -1) {
		file, err := url.PathUnescape(m[1])
		if err != nil {
			continue
		}
		rest, ok := strings.CutPrefix(file, pkg+"-")
		i := strings.LastIndexByte(rest, '-') // before the architecture
		if !ok || i < 0 {
			continue
		}
		if v := rest[:i]; strings.Count(v, "-") == 1 && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// recorded is the epochs the archive's builds of exactly this package and
// version have, and the lowest epoch it knows any build of the package by, -1
// when it was not asked or holds none.
func (a archivedBuilds) recorded(pkg, vr string) (exact []int, lowest int) {
	lowest = -1
	for _, b := range a[pkg] {
		epoch, v := cutEpoch(b)
		if v == vr {
			exact = append(exact, epoch)
		}
		if lowest < 0 || epoch < lowest {
			lowest = epoch
		}
	}
	return exact, lowest
}
