package source

import (
	"archive/tar"
	"context"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
)

// HardlinkedFiles reads the files behind hardlink entries a probe pass
// recorded (D180): for each name in links, the regular file its target was
// in the layer that made the link. It is one pass over the layers whatever
// the number of links, where resolving each through Files costs a
// comparison per link for every tar entry -- 5,000 pnpm manifests in a
// 100,000-entry layer took 49 seconds that way.
//
// The rule is D130's, narrowed to what a package manager's store needs. A
// hardlink is a second name for the file as the link's own layer and the
// layers beneath it left it; what a later layer did to the target's name
// (pnpm's store pruned or removed after the install) does not reach it. So
// for a link made in layer L the target is looked for in L, then L-1, and
// so on: the last regular entry at the target's name in the first layer
// that has one. A layer at or below L that deletes the name, makes one of
// its ancestors opaque, or puts something other than a regular file there,
// ends the search with nothing. Two things Files would follow are not
// followed here and leave the link without a file: a target that is itself
// a link, and a target reached through a symlinked directory. Within L
// itself the entry's position is not consulted: a target rewritten in that
// same layer after the link was made is read as rewritten.
//
// The result is keyed by the link's own name and carries the link's layer,
// since that is when the image got a file at that name. A link with no
// entry in the result did not resolve; the caller says so. decline, when
// given, is asked for each link with its target's stated size, before any of
// the target is read, whether to skip it, as the pass declines a regular file
// at its header; a target every one of its links declines is not read, and
// those links are returned in declined, neither files nor failures. A target
// that is read and is over the per-file limit is an error (D112).
func (img *Image) HardlinkedFiles(ctx context.Context, links map[string]Link, decline func(name string, size int64) bool) (files map[string]FileFromLayer, declined map[string]bool, err error) {
	layerIndex := map[string]int{}
	for i, l := range img.Layers {
		layerIndex[l.DiffID] = i
	}
	type request struct {
		name    string
		ceiling int
		settled bool
	}
	// byTarget lists, per target path, the links that want it.
	byTarget := map[string][]*request{}
	top := -1
	names := make([]string, 0, len(links))
	for name := range links {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		l := links[name]
		if !l.Hard {
			continue
		}
		ceiling, ok := layerIndex[l.DiffID]
		if !ok {
			continue
		}
		// A hardlink's linkname is a path from the archive root.
		target := normaliseEntry(l.Target)
		if target == "" || target == "." {
			continue
		}
		byTarget[target] = append(byTarget[target], &request{name: name, ceiling: ceiling})
		if ceiling > top {
			top = ceiling
		}
	}
	out := map[string]FileFromLayer{}
	declined = map[string]bool{}
	if len(byTarget) == 0 {
		return out, declined, nil
	}
	// wantedIn keeps a layer above a link from being read for it. It changes
	// no result -- settling below asks for the ceiling again, and the walk
	// starts at the highest ceiling -- so a mutation dropping either survives
	// alone; together they are what keeps the reads, and the budget charged
	// for them, to the layers a link can see.
	wantedIn := func(target string, i int) bool {
		for _, r := range byTarget[target] {
			if !r.settled && r.ceiling >= i {
				return true
			}
		}
		return false
	}

	for i := top; i >= 0; i-- {
		l := img.Layers[i]
		// last is what this layer most recently wrote at a target's name:
		// the bytes of a regular file, or nil for anything else.
		last := map[string][]byte{}
		oversize := map[string]bool{}
		seen := map[string]bool{}
		deleted := map[string]bool{}
		opaque := map[string]bool{}

		err := img.readLayer(ctx, i, func(name string, h *tar.Header, r io.Reader) error {
			d, base := path.Split(name)
			switch {
			case base == whiteoutOpaque:
				opaque[path.Clean(d)] = true
				return nil
			case strings.HasPrefix(base, whiteoutPrefix):
				deleted[path.Join(d, strings.TrimPrefix(base, whiteoutPrefix))] = true
				return nil
			}
			if _, ok := byTarget[name]; !ok || !wantedIn(name, i) {
				return nil
			}
			seen[name] = true
			delete(last, name)
			delete(oversize, name)
			switch h.Typeflag {
			case tar.TypeReg, tar.TypeGNUSparse, tar.TypeCont:
			default:
				return nil
			}
			if decline != nil {
				all := true
				for _, req := range byTarget[name] {
					if !req.settled && req.ceiling >= i && !decline(req.name, h.Size) {
						all = false
					}
				}
				if all {
					oversize[name] = true
					return nil
				}
			}
			b, err := img.readEntry(name, r)
			if err != nil {
				return err
			}
			last[name] = b
			return nil
		})
		if err != nil {
			return nil, nil, fmt.Errorf("read layer %s: %w", l.DiffID, err)
		}

		for target, reqs := range byTarget {
			hidden := false
			if !seen[target] {
				// The layer wrote nothing at the name. A deletion or an
				// opaque ancestor here still ends the search: it hides
				// every layer beneath this one.
				if deleted[target] || opaque["."] {
					hidden = true
				}
				for p := path.Dir(target); !hidden && p != "." && p != "/" && p != ""; p = path.Dir(p) {
					hidden = deleted[p] || opaque[p]
				}
				if !hidden {
					continue
				}
			}
			for _, req := range reqs {
				if req.settled || req.ceiling < i {
					continue
				}
				req.settled = true
				switch b, ok := last[target]; {
				case hidden:
				case oversize[target]:
					declined[req.name] = true
				case ok:
					out[req.name] = FileFromLayer{Data: b, DiffID: img.Layers[req.ceiling].DiffID, EntryPath: req.name}
				}
			}
		}
	}
	return out, declined, nil
}
