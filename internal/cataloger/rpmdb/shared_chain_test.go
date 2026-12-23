package rpmdb

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"testing"
)

// sharedBDB is a BerkeleyDB hash database of 4,096-byte pages in which
// chains[i] is a header blob in one overflow chain of its own and records
// says how many records point at each.
func sharedBDB(t *testing.T, blobs [][]byte, records []int) []byte {
	t.Helper()
	const size = 4096
	le := binary.LittleEndian
	db := make([]byte, 2*size)
	hash := db[size:]
	hash[bdbHashMetaAtOff] = bdbHash
	slot, end := bdbPageHeaderLen, size
	item := func(b []byte) {
		end -= len(b)
		if slot+2 > end {
			t.Fatal("the records do not fit on one hash page")
		}
		copy(hash[end:], b)
		le.PutUint16(hash[slot:], uint16(end))
		slot += 2
	}
	var hnum uint32
	for i, blob := range blobs {
		first := uint32(len(db) / size)
		for r := 0; r < records[i]; r++ {
			hnum++
			item(le.AppendUint32([]byte{bdbKeyData}, hnum))
			item(le.AppendUint32(le.AppendUint32([]byte{bdbOffPage, 0, 0, 0}, first), uint32(len(blob))))
		}
		for rest := blob; len(rest) > 0; {
			n := min(len(rest), size-bdbPageHeaderLen)
			p := make([]byte, size)
			p[bdbHashMetaAtOff] = bdbOverflow
			le.PutUint16(p[22:], uint16(n))
			if n < len(rest) {
				le.PutUint32(p[16:], uint32(len(db)/size)+1)
			}
			copy(p[bdbPageHeaderLen:], rest[:n])
			rest = rest[n:]
			db = append(db, p...)
			hash = db[size:]
		}
	}
	le.PutUint16(hash[20:], uint16((slot-bdbPageHeaderLen)/2))
	le.PutUint32(db[12:], bdbHashMagic)
	le.PutUint32(db[20:], size)
	db[bdbHashMetaAtOff] = bdbHashMeta
	le.PutUint32(db[32:], uint32(len(db)/size)-1)
	return db
}

// sharedSQLite is an rpmdb.sqlite of 4,096-byte pages whose Packages table is
// one leaf page: blobs[i] is one cell with an overflow chain, and records
// says how many of the page's cell pointers name it.
func sharedSQLite(t *testing.T, blobs [][]byte, records []int) []byte {
	t.Helper()
	const size = 4096
	be := binary.BigEndian
	varint := func(v uint64) []byte {
		out := []byte{byte(v & 0x7f)}
		for v >>= 7; v > 0; v >>= 7 {
			out = append([]byte{byte(v&0x7f) | 0x80}, out...)
		}
		return out
	}
	record := func(types []uint64, body []byte) []byte {
		var hdr []byte
		for _, v := range types {
			hdr = append(hdr, varint(v)...)
		}
		return append(append(varint(uint64(len(hdr)+1)), hdr...), body...)
	}
	db := make([]byte, 2*size)
	leaf := func(page, at int, cells [][]byte, times []int) {
		p, end, ptr := db[page*size:(page+1)*size], size, at+8
		p[at] = pageLeafTable
		n := 0
		for i, c := range cells {
			end -= len(c)
			copy(p[end:], c)
			for r := 0; r < times[i]; r++ {
				be.PutUint16(p[ptr:], uint16(end))
				ptr, n = ptr+2, n+1
			}
		}
		if ptr > end {
			t.Fatal("the cells do not fit on one page")
		}
		be.PutUint16(p[at+3:], uint16(n))
	}
	schema := record([]uint64{23, 29, 29, 1, 13}, append([]byte("tablePackagesPackages"), 2))
	leaf(0, sqliteHeaderLen, [][]byte{append(append(varint(uint64(len(schema))), 1), schema...)}, []int{1})

	var cells [][]byte
	var chains []byte
	for i, blob := range blobs {
		payload := record([]uint64{0, 12 + 2*uint64(len(blob))}, blob)
		// The format's own split, for a 4,096-byte page (leafCell).
		const x, m = size - 35, (size-12)*32/255 - 23
		if len(payload) <= x {
			t.Fatal("the blob needs no overflow chain")
		}
		local := m + (len(payload)-m)%(size-4)
		if local > x {
			local = m
		}
		next := uint32(2+len(chains)/size) + 1
		cell := append(append(varint(uint64(len(payload))), byte(i+1)), payload[:local]...)
		cells = append(cells, be.AppendUint32(cell, next))
		for rest := payload[local:]; len(rest) > 0; {
			n := min(len(rest), size-4)
			p := make([]byte, size)
			next++
			if n < len(rest) {
				be.PutUint32(p, next)
			}
			copy(p[4:], rest[:n])
			rest = rest[n:]
			chains = append(chains, p...)
		}
	}
	leaf(1, 0, cells, records)
	copy(db, sqliteMagic)
	be.PutUint16(db[16:], size)
	db[18], db[19] = 2, 2
	return append(db, chains...)
}

// bigHeader is a package header of n bytes, most of them its summary.
func bigHeader(name string, n int) []byte {
	const tagSummary = 1004
	h := func(s string) []byte {
		return buildHeader(strTag(tagName, name), strTag(tagVersion, "1.0"), strTag(tagRelease, "1"), strTag(tagArch, "x86_64"),
			strTag(tagSummary, s))
	}
	return h(strings.Repeat("s", n-len(h(""))))
}

var sharedBackends = []struct {
	name  string
	build func(*testing.T, [][]byte, []int) []byte
	read  func([]byte) (Result, error)
	want  error
}{
	{"BerkeleyDB", sharedBDB, func(b []byte) (Result, error) { return ReadBDB(b, "RHEL:8", "Packages") }, ErrBDB},
	{"SQLite", sharedSQLite, func(b []byte) (Result, error) { return ReadSQLite(b, WALAbsent, "RHEL:9", "rpmdb.sqlite") }, ErrSQLite},
}

// Many records can point at one overflow chain. Each then decoded the whole
// of it: 100 records over one 197,000-byte header were 20 MB read out of a
// 209 KB file, and twice the records twice that. The records of a database
// cannot hold more bytes than its file, so one that says they do is refused.
func TestRead_RecordsSharingOneChainAreRefused(t *testing.T) {
	for _, be := range sharedBackends {
		t.Run(be.name, func(t *testing.T) {
			res, err := be.read(be.build(t, [][]byte{bigHeader("one", 197000)}, []int{100}))
			if !errors.Is(err, be.want) || !strings.Contains(err.Error(), "more bytes than the file") {
				t.Errorf("100 records on one chain: %d packages, %v; want %v naming the bound", len(res.Packages), err, be.want)
			}
			// Two records with a chain each are an ordinary database. (At
			// these lengths both SQLite cells fit on their page.)
			res, err = be.read(be.build(t, [][]byte{bigHeader("one", 197000), bigHeader("two", 98792)}, []int{1, 1}))
			if err != nil || len(res.Packages) != 2 || len(res.Skipped) != 0 || res.Packages[1].Name != "two" {
				t.Errorf("a chain each: %+v, %v; want both packages", res.Packages, err)
			}
		})
	}
}

// Both sides of the bound: two records on one chain that together are
// exactly as long as the file are read, and one byte more in each is not.
func TestRead_RecordsMayHoldAsManyBytesAsTheFile(t *testing.T) {
	// The header lengths at which that is so. BerkeleyDB: 2 pages and 3 of
	// chain are 20,480 bytes. SQLite: 2 and 2 are 16,384, of which the
	// schema's own row takes 28 and each record 4 beside its header.
	for i, n := range []int{10240, 8174} {
		be := sharedBackends[i]
		t.Run(be.name, func(t *testing.T) {
			db := be.build(t, [][]byte{bigHeader("one", n)}, []int{2})
			if res, err := be.read(db); err != nil || len(res.Packages) != 2 {
				t.Errorf("at the bound: %d packages, %v; want 2", len(res.Packages), err)
			}
			over := be.build(t, [][]byte{bigHeader("one", n+1)}, []int{2})
			if len(over) != len(db) {
				t.Fatalf("one byte more made the file %d bytes, not %d", len(over), len(db))
			}
			if _, err := be.read(over); !errors.Is(err, be.want) || !strings.Contains(err.Error(), fmt.Sprintf("the file's %d", len(db))) {
				t.Errorf("past the bound: %v, want it refused", err)
			}
		})
	}
}

// A record whose first page is no overflow page costs nothing by the length
// it claims: each had allocated that length, up to the file's size, before
// the page was looked at, so twice the records were twice the memory out of
// one 209 KB file.
func TestReadBDB_AClaimedLengthAllocatesNothingBeforeItsChain(t *testing.T) {
	allocated := func(k int, pageType, used byte) uint64 {
		db := sharedBDB(t, [][]byte{bigHeader("one", 197000)}, []int{k})
		db[2*4096+bdbHashMetaAtOff] = pageType
		if used > 0 {
			// An overflow page that holds one byte and ends its chain, and
			// nothing in the pages the chain went on to.
			clear(db[3*4096:])
			copy(db[2*4096+16:], []byte{0, 0, 0, 0, 0, 0, used, 0})
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		res, err := ReadBDB(db, "RHEL:8", "Packages")
		runtime.ReadMemStats(&after)
		if err != nil || len(res.Packages) != 0 || len(res.Skipped) != k {
			t.Fatalf("%d records: %d packages, %d skipped, %v; want every record skipped", k, len(res.Packages), len(res.Skipped), err)
		}
		return after.TotalAlloc - before.TotalAlloc
	}
	for name, page := range map[string][2]byte{
		"a hash page":                {bdbHash, 0},
		"an overflow page of 1 byte": {bdbOverflow, 1},
	} {
		small, large := allocated(90, page[0], page[1]), allocated(180, page[0], page[1])
		t.Logf("%s: %d bytes for 90 records, %d for 180", name, small, large)
		if small > 4<<20 || large > 4<<20 {
			t.Errorf("%s: allocated %d bytes for 90 records and %d for 180, claiming 197,000 each", name, small, large)
		}
	}
}
