package parent

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ahmetozer/gosamba/internal/smb2"
)

// limitFixture is a share with a limit of 4 MiB and one connection.
func limitFixture(t *testing.T) (*idxFixture, *idxConn, *Session, *Tree) {
	t.Helper()
	f := newIdxFixture(t)
	f.share.TimeMachine, f.share.TimeMachineMaxSize = true, 4*testMiB
	c := f.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	return f, c, sess, tree
}

func (c *idxConn) tryWrite(t *testing.T, sess *Session, o *Open, offset, size int) smb2.Status {
	t.Helper()
	var out bytes.Buffer
	c.hs.disp.handleWrite(&out, smb2.Header{Command: smb2.CommandWrite, SessionID: sess.ID},
		buildWriteBody(o.FileID, uint64(offset), bytes.Repeat([]byte{1}, size)), sess)
	return frameStatus(t, &out)
}

// waitScan waits until no scan is running.
func waitScan(t *testing.T, m *usageMeter) {
	t.Helper()
	for {
		m.mu.Lock()
		s := m.scan
		m.mu.Unlock()
		if s == nil || !s.running() {
			return
		}
		select {
		case <-s.done:
		case <-time.After(10 * time.Second):
			t.Fatal("the scan does not end")
		}
	}
}

// fillUp appends to o until the server refuses, and returns the size reached.
func (c *idxConn) fillUp(t *testing.T, sess *Session, o *Open) int {
	t.Helper()
	for size := 0; size < 16*testMiB; size += testMiB / 4 {
		switch st := c.tryWrite(t, sess, o, size, testMiB/4); st {
		case smb2.StatusSuccess:
			waitScan(t, o.usage.meter)
		case smb2.StatusDiskFull:
			return size
		default:
			t.Fatalf("write = %#x", uint32(st))
		}
	}
	t.Fatal("the server never refused a write")
	return 0
}

func onDisk(t *testing.T, dir string) (total uint64) {
	t.Helper()
	if err := countDiskUsage(dir, func(_ string, info os.FileInfo) { total += uint64(diskBytes(info)) }); err != nil {
		t.Fatal(err)
	}
	return total
}

func TestSizeLimit_RefusesGrowthOnly(t *testing.T) {
	f, c, sess, tree := limitFixture(t)
	other := c.createWith(t, sess, tree, "other", smb2.CreateDispositionCreate, 0)
	c.mustSet(t, sess, other, smb2.FileEndOfFileInformation, eofBuf(testMiB)) // a hole
	if st := c.tryWrite(t, sess, other, 0, 100); st != smb2.StatusSuccess {
		t.Fatal(st)
	}
	big := c.createWith(t, sess, tree, "big", smb2.CreateDispositionCreate, 0)
	size := c.fillUp(t, sess, big)
	if size < 4*testMiB || size > 6*testMiB {
		t.Errorf("refused after %d bytes, want a little more than 4 MiB", size)
	}
	if _, free := reportedSize(t, tree.Share); free != 0 {
		t.Errorf("free = %d on a full share", free)
	}

	for _, w := range []struct {
		name         string
		o            *Open
		offset, size int
		want         smb2.Status
	}{
		{"inside", big, testMiB, testMiB, smb2.StatusSuccess},
		{"rest of the last block", other, 100, 1000, smb2.StatusSuccess},
		{"past the end", big, size - 10, 8192, smb2.StatusDiskFull},
		{"far past the end", big, 2 * size, 1, smb2.StatusDiskFull},
		{"into a hole", other, 512 << 10, 10, smb2.StatusDiskFull},
		{"nothing", big, size, 0, smb2.StatusSuccess},
	} {
		if st := c.tryWrite(t, sess, w.o, w.offset, w.size); st != w.want {
			t.Errorf("write %s = %#x, want %#x", w.name, uint32(st), uint32(w.want))
		}
	}
	if st := c.setInfo(t, sess, big, smb2.FileEndOfFileInformation, eofBuf(uint64(2*size))); st != smb2.StatusDiskFull {
		t.Errorf("extending = %#x, want DISK_FULL", uint32(st))
	}
	key := resumeKeyFor(t, c.hs.disp, sess, big)
	if st := copyStatus(t, c, sess, other, key, 512<<10); st != smb2.StatusDiskFull {
		t.Errorf("copying into a hole = %#x, want DISK_FULL", uint32(st))
	}
	if st := copyStatus(t, c, sess, big, key, testMiB); st != smb2.StatusSuccess {
		t.Errorf("copying inside the file = %#x", uint32(st))
	}

	// A client must be able to end what it does and to make room.
	small := c.createWith(t, sess, tree, "small", smb2.CreateDispositionCreate, 0)
	c.mustSet(t, sess, small, smb2.FileRenameInformation, buildRenameBuffer("renamed", false))
	c.mustClose(t, sess, small)
	c.mustSet(t, sess, big, smb2.FileEndOfFileInformation, eofBuf(testMiB))
	if st := c.tryWrite(t, sess, big, testMiB, testMiB); st != smb2.StatusSuccess {
		t.Errorf("write after shrinking = %#x", uint32(st))
	}
	c.deleteThrough(t, sess, big)
	// The size on disk of a file with a hole can still change after its last handle
	// is gone: APFS was seen to fill this one. Nobody tells the server, so only the
	// next scan counts that. Without the hole there is nothing left to change.
	if st := c.tryWrite(t, sess, other, 0, testMiB); st != smb2.StatusSuccess {
		t.Errorf("filling the hole = %#x", uint32(st))
	}
	c.mustClose(t, sess, other)
	if got, want := tree.usage.used(), onDisk(t, f.dir); got != want {
		t.Errorf("counted %d, on disk are %d", got, want)
	}
}

func copyStatus(t *testing.T, c *idxConn, sess *Session, target *Open, key [smb2.ResumeKeyLen]byte, offset uint64) smb2.Status {
	t.Helper()
	var out bytes.Buffer
	c.hs.disp.handleCopyChunk(&out, smb2.Header{Command: smb2.CommandIoctl, SessionID: sess.ID}, smb2.IoctlRequest{
		CtlCode: smb2.FsctlSrvCopyChunkWrite, FileID: target.FileID,
		InputBuffer: buildCopyChunkInput(key, []smb2.SrvCopyChunk{{TargetOffset: offset, Length: 8192}}),
	}, sess)
	return frameStatus(t, &out)
}

// The count says that the share is full, but someone made room on the server.
func TestSizeLimit_NoFalseRefusal(t *testing.T) {
	f, c, sess, tree := limitFixture(t)
	fill(t, filepath.Join(f.dir, "old"), 4*testMiB)
	o := c.createWith(t, sess, tree, "new", smb2.CreateDispositionCreate, 0)
	waitScan(t, tree.usage)
	if err := os.Remove(filepath.Join(f.dir, "old")); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if st := c.tryWrite(t, sess, o, i*testMiB, testMiB); st != smb2.StatusSuccess {
			t.Fatalf("write %d = %#x", i, uint32(st))
		}
	}
	waitScan(t, tree.usage)
	if got, want := tree.usage.used(), onDisk(t, f.dir); got != want {
		t.Errorf("counted %d after the scan, on disk are %d", got, want)
	}

	// It happens when writes are refused already: the next count finds out.
	size := 3 * testMiB
	for ; c.tryWrite(t, sess, o, size, testMiB) == smb2.StatusSuccess; size += testMiB {
		waitScan(t, tree.usage)
		if size > 16*testMiB {
			t.Fatal("never refused")
		}
	}
	if err := os.Truncate(filepath.Join(f.dir, "new"), 0); err != nil {
		t.Fatal(err)
	}
	tree.usage.mu.Lock()
	tree.usage.recheck = time.Now()
	tree.usage.mu.Unlock()
	c.tryWrite(t, sess, o, 0, testMiB)
	waitScan(t, tree.usage)
	if st := c.tryWrite(t, sess, o, 0, testMiB); st != smb2.StatusSuccess {
		t.Errorf("write after the recheck = %#x", uint32(st))
	}
}

func TestSizeLimit_FirstScanRunning(t *testing.T) {
	_, c, sess, tree := limitFixture(t)
	tree.usage.mu.Lock()
	tree.usage.scan = &usageScan{started: time.Now(), done: make(chan struct{})}
	tree.usage.mu.Unlock()
	o := c.createWith(t, sess, tree, "file", smb2.CreateDispositionCreate, 0)
	for i := range 6 {
		if st := c.tryWrite(t, sess, o, i*testMiB, testMiB); st != smb2.StatusSuccess {
			t.Fatalf("write %d = %#x", i, uint32(st))
		}
	}
}

func TestSizeLimit_SharesWithoutLimit(t *testing.T) {
	f := newIdxFixture(t)
	c := f.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	if o := c.createWith(t, sess, tree, "file", smb2.CreateDispositionCreate, 0); tree.usage != nil || o.usage != nil {
		t.Error("a share without a limit is counted")
	}
}

// Between two scans the count follows everything that clients do.
func TestSizeLimit_CountStaysCurrent(t *testing.T) {
	f, c, sess, tree := limitFixture(t)
	fill(t, filepath.Join(f.dir, "a"), 300<<10)
	fill(t, filepath.Join(f.dir, "linked"), 200<<10)
	if err := os.Link(filepath.Join(f.dir, "linked"), filepath.Join(f.dir, "second")); err != nil {
		t.Fatal(err)
	}
	tree.usage.refresh()
	waitScan(t, tree.usage)
	scan := tree.usage.scan
	open := func(name string, disposition uint32) *Open {
		return c.createWith(t, sess, tree, name, disposition, 0)
	}
	check := func(step string) {
		t.Helper()
		if got, want := tree.usage.used(), onDisk(t, f.dir); got != want {
			t.Errorf("%s: counted %d, on disk are %d", step, got, want)
		}
	}
	write := func(o *Open, offset, size int) {
		t.Helper()
		if st := c.tryWrite(t, sess, o, offset, size); st != smb2.StatusSuccess {
			t.Fatalf("write = %#x", uint32(st))
		}
	}
	check("start")
	c.mustClose(t, sess, c.createWith(t, sess, tree, "dir", smb2.CreateDispositionCreate, smb2.CreateOptDirectoryFile))
	check("new folder")
	a, a2 := open("a", smb2.CreateDispositionOpen), open("a", smb2.CreateDispositionOpen)
	write(a, 300<<10, 100<<10)
	write(a2, 400<<10, 100<<10)
	c.mustClose(t, sess, a)
	c.mustClose(t, sess, a2)
	check("two handles")
	c.mustClose(t, sess, open("a", smb2.CreateDispositionOverwriteIf))
	check("overwritten")
	b := open("b", smb2.CreateDispositionCreate)
	write(b, 0, testMiB)
	check("a whole step")
	c.mustSet(t, sess, b, smb2.FileEndOfFileInformation, eofBuf(100<<10))
	check("truncated")
	open("b", smb2.CreateDispositionSupersede)
	check("truncated under another handle")
	write(b, 0, 100<<10)
	c.mustClose(t, sess, b)
	check("written again")
	c.renameTo(t, sess, tree, "b", "a")
	check("replaced by a rename")
	c.renameTo(t, sess, tree, "linked", "second")
	c.deleteThrough(t, sess, open("linked", smb2.CreateDispositionOpen))
	check("one of two names deleted")
	c.deleteThrough(t, sess, open("second", smb2.CreateDispositionOpen))
	check("both names deleted")
	gone, still := open("a", smb2.CreateDispositionOpen), open("a", smb2.CreateDispositionOpen)
	c.deleteThrough(t, sess, gone)
	write(still, testMiB, testMiB)
	check("deleted while open")
	c.mustClose(t, sess, still)
	check("end")
	write(open("lost", smb2.CreateDispositionCreate), 0, 50<<10)
	releaseConnOpens(c.hs.h.Sessions, f.dur)
	check("connection lost")
	if tree.usage.scan != scan {
		t.Error("a scan ran, so this proves nothing")
	}
	if n := len(tree.usage.files); n != 0 {
		t.Errorf("%d files are still registered", n)
	}
}

// What changes while a scan runs is counted once, on whichever side of the scan
// it is.
func TestSizeLimit_ChangesDuringAScan(t *testing.T) {
	f, c, sess, tree := limitFixture(t)
	if err := os.Mkdir(filepath.Join(f.dir, "m"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", "m/b", "m/x", "z", "del1", "zdel"} {
		fill(t, filepath.Join(f.dir, name), 40<<10)
	}
	m := tree.usage
	m.refresh()
	waitScan(t, m)

	s := &usageScan{started: time.Now(), done: make(chan struct{}), created: make(map[string]struct{})}
	m.mu.Lock()
	m.scan = s
	m.mu.Unlock()
	write := func(name string) { // appends, because APFS fills small holes at the end
		o := c.createWith(t, sess, tree, name, smb2.CreateDispositionOpenIf, 0)
		info, err := o.File.Stat()
		if err != nil {
			t.Fatal(err)
		}
		if st := c.tryWrite(t, sess, o, int(info.Size()), 80<<10); st != smb2.StatusSuccess {
			t.Fatalf("write = %#x", uint32(st))
		}
		c.mustClose(t, sess, o)
	}
	if err := countDiskUsage(f.dir, func(path string, info os.FileInfo) {
		m.passed(s, path, info)
		if path == filepath.Join(f.dir, "m", "b") {
			for _, name := range []string{"a", `m\b`, `m\x`, "z", `m\new`, `m\new`, "znew"} {
				write(name)
			}
			for _, name := range []string{"del1", "zdel"} {
				c.deleteThrough(t, sess, c.createWith(t, sess, tree, name, smb2.CreateDispositionOpen, 0))
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
	if got, want := int64(s.counted.Load())+s.missed, int64(onDisk(t, f.dir)); got != want {
		t.Errorf("counted %d, on disk are %d", got, want)
	}
	if got, want := m.bytes, int64(onDisk(t, f.dir)); got != want {
		t.Errorf("the running count is %d, on disk are %d", got, want)
	}
	close(s.done)
}

func TestWalkOrder(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"a/x/y", "a.b", "a0/c", "B", "é/1", "a/x.y"} {
		if err := os.MkdirAll(filepath.Join(dir, p), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	last := ""
	_ = filepath.WalkDir(dir, func(path string, _ fs.DirEntry, _ error) error {
		if last != "" && (walkOrder(last, path) >= 0 || walkOrder(path, last) <= 0) {
			t.Errorf("%q comes before %q", last, path)
		}
		last = path
		return nil
	})
}

func BenchmarkUsage_SmallFile(b *testing.B) {
	path := filepath.Join(b.TempDir(), "file")
	if err := os.WriteFile(path, make([]byte, 4096), 0o600); err != nil {
		b.Fatal(err)
	}
	info, _ := os.Lstat(path)
	for _, limit := range []uint64{0, 1 << 40} {
		b.Run(fmt.Sprint(limit), func(b *testing.B) {
			o := &Open{Path: path, Tree: &Tree{}}
			if limit != 0 {
				o.Tree.usage = &usageMeter{path: filepath.Dir(path), limit: limit}
			}
			for b.Loop() {
				if o.Tree.usage != nil {
					o.usage = o.Tree.usage.open(info)
				}
				_ = o.room(0, 4096)
				o.written(4096)
				o.closeUsage(info)
			}
		})
	}
}
