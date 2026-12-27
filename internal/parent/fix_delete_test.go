package parent

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ahmetozer/gosamba/internal/smb2"
)

// named records what o's name leads to, as CREATE does, for a handle that a test
// builds by hand.
func named(o *Open) *Open {
	o.nameInfo, _ = os.Lstat(o.namePath())
	o.nameBirth, _ = birthTime(o.namePath())
	return o
}

// createWith opens name with the given disposition and options, sharing
// everything, and returns the handle.
func (c *idxConn) createWith(t *testing.T, sess *Session, tree *Tree, name string,
	disposition, options uint32, ctxs ...smb2.CreateContext) *Open {
	t.Helper()
	var buf bytes.Buffer
	c.hs.disp.handleCreate(&buf, smb2.Header{Command: smb2.CommandCreate, SessionID: sess.ID, TreeID: tree.ID},
		buildCreateBodyShare(name, disposition, options, smb2.AccessGenericAll, shareAll,
			smb2.EncodeCreateContexts(ctxs)), sess)
	hdr, resp, _ := readCreateResponse(t, &buf)
	if smb2.Status(hdr.Status) != smb2.StatusSuccess {
		t.Fatalf("create %q: status 0x%08X", name, hdr.Status)
	}
	return sess.GetOpen(resp.FileID)
}

// setInfo sends one SET_INFO and returns its status.
func (c *idxConn) setInfo(t *testing.T, sess *Session, o *Open, class uint8, buf []byte) smb2.Status {
	t.Helper()
	var out bytes.Buffer
	c.hs.disp.handleSetInfo(&out, smb2.Header{Command: smb2.CommandSetInfo, SessionID: sess.ID},
		buildSetInfoBody(smb2.InfoTypeFile, class, o.FileID, buf), sess)
	return frameStatus(t, &out)
}

func (c *idxConn) closeOpen(t *testing.T, sess *Session, o *Open) smb2.Status {
	t.Helper()
	var out bytes.Buffer
	c.hs.disp.handleClose(&out, smb2.Header{Command: smb2.CommandClose, SessionID: sess.ID},
		buildCloseBody(o.FileID), sess)
	return frameStatus(t, &out)
}

func fileExists(t *testing.T, path string) bool {
	t.Helper()
	_, err := os.Lstat(path)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return err == nil
}

// TestFixDelete_EveryEndOfAHandleDeletes: a client marks a file for deletion and
// goes away without a CLOSE. The file, the directory and the stream stayed
// forever, because only CLOSE looked at the mark.
func TestFixDelete_EveryEndOfAHandleDeletes(t *testing.T) {
	ends := map[string]func(t *testing.T, c *idxConn, sess *Session, tree *Tree){
		"tree disconnect": func(t *testing.T, c *idxConn, sess *Session, tree *Tree) {
			c.hs.disp.handleTreeDisconnect(&bytes.Buffer{}, smb2.Header{TreeID: tree.ID}, []byte{4, 0, 0, 0}, sess)
		},
		"logoff": func(t *testing.T, c *idxConn, sess *Session, tree *Tree) {
			c.hs.disp.handleLogoff(&bytes.Buffer{}, smb2.Header{SessionID: sess.ID}, sess)
		},
		"connection loss": func(t *testing.T, c *idxConn, sess *Session, tree *Tree) {
			releaseConnOpens(c.hs.h.Sessions, c.f.dur)
		},
		"superseded session": func(t *testing.T, c *idxConn, sess *Session, tree *Tree) {
			c.f.connect(t).auth(t, 1, "alice", "test123", sess.ID)
		},
	}
	for name, end := range ends {
		t.Run(name, func(t *testing.T) {
			f := newIdxFixture(t)
			c := f.connect(t)
			sess, tree := c.auth(t, 1, "alice", "test123", 0)
			keep := filepath.Join(f.dir, "keep.txt")
			if err := os.WriteFile(keep, nil, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := writeStreamXattr(keep, "tag", []byte("x")); err != nil {
				t.Skip("no xattr support:", err)
			}

			c.createWith(t, sess, tree, "file.txt", smb2.CreateDispositionCreate, smb2.CreateOptDeleteOnClose)
			c.createWith(t, sess, tree, "dir", smb2.CreateDispositionCreate,
				smb2.CreateOptDirectoryFile|smb2.CreateOptDeleteOnClose)
			stream := c.createWith(t, sess, tree, "keep.txt:tag", smb2.CreateDispositionOpen, 0)
			if st := c.setInfo(t, sess, stream, smb2.FileDispositionInformation, []byte{1}); st != smb2.StatusSuccess {
				t.Fatalf("disposition = %#x", uint32(st))
			}
			c.createWith(t, sess, tree, "keep.txt", smb2.CreateDispositionOpen, 0)

			end(t, c, sess, tree)

			for _, gone := range []string{"file.txt", "dir"} {
				if fileExists(t, filepath.Join(f.dir, gone)) {
					t.Errorf("%s survived", gone)
				}
			}
			if !fileExists(t, keep) {
				t.Error("a file that nobody marked was deleted")
			}
			if ok, _ := streamExists(keep, "tag"); ok {
				t.Error("the stream survived")
			}
		})
	}
}

// TestFixDelete_DurableHandleDeletesWhenItEnds: a detached durable handle is
// still open, so its file must be there for the reconnect. It goes when the
// handle ends, here by expiry.
func TestFixDelete_DurableHandleDeletesWhenItEnds(t *testing.T) {
	f := newIdxFixture(t)
	c := f.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	o := c.createWith(t, sess, tree, "band", smb2.CreateDispositionCreate, smb2.CreateOptDeleteOnClose, buildDH2Q(0))
	if !o.IsDurable {
		t.Fatal("the handle is not durable")
	}
	path := filepath.Join(f.dir, "band")

	releaseConnOpens(c.hs.h.Sessions, f.dur)
	if !fileExists(t, path) {
		t.Fatal("the disconnect deleted the file of a handle that its client can still reclaim")
	}
	if n := f.dur.Expire(time.Now().Add(time.Hour)); n != 1 {
		t.Fatalf("%d handles expired, want 1", n)
	}
	if fileExists(t, path) {
		t.Error("the file survived the handle")
	}
}

// TestFixDelete_DurableDirectoryDetaches: a directory has no descriptor, and the
// teardown skipped such handles before it looked at the durable table. The entry
// stayed attached forever, so the client was refused when it came back.
func TestFixDelete_DurableDirectoryDetaches(t *testing.T) {
	f := newIdxFixture(t)
	c := f.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	o := c.createWith(t, sess, tree, "dir", smb2.CreateDispositionCreate, smb2.CreateOptDirectoryFile, buildDH2Q(0))
	releaseConnOpens(c.hs.h.Sessions, f.dur)
	if _, ok := f.dur.reclaimForReconnect(o.DurableClientGuid, o.DurableCreateGuid, "share", "alice"); !ok {
		t.Error("the directory handle cannot be reclaimed")
	}
}

// TestFixDelete_NewerObjectSurvives: the file was replaced since the client
// opened it. Deleting by name removed the newer one.
func TestFixDelete_NewerObjectSurvives(t *testing.T) {
	f := newIdxFixture(t)
	c := f.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name    string
		options uint32
		make    func(path string) error
	}{
		{"file", 0, func(p string) error { return os.WriteFile(p, nil, 0o644) }},
		{"dir", smb2.CreateOptDirectoryFile, func(p string) error { return os.Mkdir(p, 0o755) }},
		{"link", 0, func(p string) error { return os.Symlink("target", p) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			must(os.WriteFile(filepath.Join(f.dir, "target"), nil, 0o644))
			path := filepath.Join(f.dir, tc.name)
			must(tc.make(path))
			if _, ok := birthTime(path); !ok && tc.name != "file" {
				t.Skip("no birth times here")
			}
			o := c.createWith(t, sess, tree, tc.name, smb2.CreateDispositionOpen, tc.options|smb2.CreateOptDeleteOnClose)

			// Birth times have the resolution of the kernel's clock tick. The
			// new object can get the inode number of the old one.
			time.Sleep(20 * time.Millisecond)
			must(os.Remove(path))
			must(tc.make(path))
			if tc.name != "file" {
				// Some filesystems do that at once, others never.
				o.nameInfo, _ = os.Lstat(path)
			}

			if st := c.closeOpen(t, sess, o); st != smb2.StatusSuccess {
				t.Errorf("CLOSE = %#x, want SUCCESS: what the client opened is gone", uint32(st))
			}
			if !fileExists(t, path) {
				t.Error("CLOSE deleted the newer object")
			}
		})
	}
}

// TestFixDelete_FullDirectoryIsRefusedAtOnce: the client was told that the
// directory is marked and only CLOSE failed, when nobody looks any more.
func TestFixDelete_FullDirectoryIsRefusedAtOnce(t *testing.T) {
	f := newIdxFixture(t)
	c := f.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	child := filepath.Join(f.dir, "dir", "child")
	if err := os.Mkdir(filepath.Dir(child), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(child, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("dir", filepath.Join(f.dir, "link")); err != nil {
		t.Fatal(err)
	}
	mark := func(o *Open, on byte, want smb2.Status) {
		t.Helper()
		if st := c.setInfo(t, sess, o, smb2.FileDispositionInformation, []byte{on}); st != want {
			t.Errorf("disposition %d = %#x, want %#x", on, uint32(st), uint32(want))
		}
	}

	link := c.createWith(t, sess, tree, "link", smb2.CreateDispositionOpen, 0)
	mark(link, 1, smb2.StatusSuccess)
	c.closeOpen(t, sess, link)
	if fileExists(t, filepath.Join(f.dir, "link")) {
		t.Error("the link to the directory survived")
	}

	dir := c.createWith(t, sess, tree, "dir", smb2.CreateDispositionOpen, 0)
	mark(dir, 1, smb2.StatusDirectoryNotEmpty)
	mark(dir, 0, smb2.StatusSuccess)
	if dir.DeleteOnClose {
		t.Error("the refused directory is marked all the same")
	}
	if err := os.Remove(child); err != nil {
		t.Fatal(err)
	}
	mark(dir, 1, smb2.StatusSuccess)
	c.closeOpen(t, sess, dir)
	if fileExists(t, filepath.Dir(child)) {
		t.Error("the empty directory survived")
	}
}

// TestFixRename_WithoutReplaceOnlyOneWins: the server looked whether the new name
// was free and renamed afterwards, so of two clients that moved a file to one
// name at the same time both succeeded and one file was lost.
func TestFixRename_WithoutReplaceOnlyOneWins(t *testing.T) {
	f := newIdxFixture(t)
	c := f.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	dispatchers := []*Dispatcher{c.hs.disp, f.connect(t).hs.disp}
	for i := range 300 {
		start := make(chan struct{})
		results := make(chan smb2.Status, 2)
		var opens []*Open
		for n, d := range dispatchers {
			o := c.createWith(t, sess, tree, fmt.Sprintf("from%d-%d", n, i), smb2.CreateDispositionCreate, 0)
			opens = append(opens, o)
			go func() {
				var out bytes.Buffer
				<-start
				d.handleSetInfo(&out, smb2.Header{Command: smb2.CommandSetInfo},
					buildSetInfoBody(smb2.InfoTypeFile, smb2.FileRenameInformation, o.FileID,
						buildRenameBuffer(fmt.Sprintf("to%d", i), false)), sess)
				results <- frameStatus(t, &out)
			}()
		}
		close(start)
		x, y := <-results, <-results
		if x != smb2.StatusSuccess {
			x, y = y, x
		}
		if x != smb2.StatusSuccess || y != smb2.StatusObjectNameCollision {
			t.Fatalf("round %d: statuses %#x and %#x, want one SUCCESS and one OBJECT_NAME_COLLISION",
				i, uint32(x), uint32(y))
		}
		for _, o := range opens {
			c.closeOpen(t, sess, o)
		}
	}
}

// TestFixRename_NewerFileStays: a rename through an old handle moved whatever had
// the name by then.
func TestFixRename_NewerFileStays(t *testing.T) {
	f := newIdxFixture(t)
	c := f.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	o := c.createWith(t, sess, tree, "name", smb2.CreateDispositionCreate, 0)
	path := filepath.Join(f.dir, "name")
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("newer"), 0o644); err != nil {
		t.Fatal(err)
	}
	if st := c.setInfo(t, sess, o, smb2.FileRenameInformation, buildRenameBuffer("moved", true)); st != smb2.StatusObjectNameNotFound {
		t.Errorf("rename = %#x, want OBJECT_NAME_NOT_FOUND", uint32(st))
	}
	if !fileExists(t, path) || fileExists(t, filepath.Join(f.dir, "moved")) {
		t.Error("the newer file was renamed")
	}
}

// TestFixRename_RenamedDirectoryCanBeDeleted: what a handle remembers of its name
// has to move along with it.
func TestFixRename_RenamedDirectoryCanBeDeleted(t *testing.T) {
	f := newIdxFixture(t)
	c := f.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	o := c.createWith(t, sess, tree, "dir", smb2.CreateDispositionCreate, smb2.CreateOptDirectoryFile|smb2.CreateOptDeleteOnClose)
	if st := c.setInfo(t, sess, o, smb2.FileRenameInformation, buildRenameBuffer("moved", false)); st != smb2.StatusSuccess {
		t.Fatalf("rename = %#x", uint32(st))
	}
	if st := c.closeOpen(t, sess, o); st != smb2.StatusSuccess || fileExists(t, filepath.Join(f.dir, "moved")) {
		t.Errorf("CLOSE = %#x and the directory is still there: %v", uint32(st), fileExists(t, filepath.Join(f.dir, "moved")))
	}
}

// TestFixRename_WithoutKernelSupport covers the filesystems that cannot refuse to
// replace.
func TestFixRename_WithoutKernelSupport(t *testing.T) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, "from"), filepath.Join(dir, "to")
	for _, p := range []string{from, to} {
		if err := os.WriteFile(p, []byte(p), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkedRename(entryOf(t, from), entryOf(t, to)); statusFromErr(err) != smb2.StatusObjectNameCollision {
		t.Errorf("rename to an existing name: %v", err)
	}
	if err := checkedRename(entryOf(t, from), entryOf(t, to+"2")); err != nil || !fileExists(t, to+"2") {
		t.Errorf("rename to a free name: %v", err)
	}
}
