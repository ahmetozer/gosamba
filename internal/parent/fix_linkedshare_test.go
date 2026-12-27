package parent

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/ahmetozer/gosamba/internal/smb2"
)

// A share may lie below a symlink, as everything in /tmp and /var does on a Mac.
// All of it has to work as in any other share, also for a file that is open in a
// second share, which has the path without the symlink.

// linkedCase is a client with the same folder in two shares.
type linkedCase struct {
	*idxFixture // dir has no symlinks, but share.Path has one
	c           *idxConn
	sess        *Session
	linked      *Tree
	direct      *Tree
}

func newLinkedCase(t *testing.T, limit uint64) *linkedCase {
	t.Helper()
	f := newIdxFixture(t)
	link := filepath.Join(t.TempDir(), "var")
	if err := os.Symlink(filepath.Dir(f.dir), link); err != nil {
		t.Fatal(err)
	}
	direct := f.share
	direct.Name = "direct"
	f.share.Path = filepath.Join(link, filepath.Base(f.dir))
	f.share.TimeMachineMaxSize, direct.TimeMachineMaxSize = limit, limit
	l := &linkedCase{idxFixture: f, c: f.connect(t)}
	l.sess, l.linked = l.c.auth(t, 1, "alice", "test123", 0)
	l.direct = l.sess.AddTree(direct)
	return l
}

func (l *linkedCase) open(t *testing.T, tree *Tree, name string, disposition, options uint32) *Open {
	t.Helper()
	return l.c.createWith(t, l.sess, tree, name, disposition, options)
}

func (l *linkedCase) wantGone(t *testing.T, names ...string) {
	t.Helper()
	for _, name := range names {
		if fileExists(t, filepath.Join(l.dir, name)) {
			t.Errorf("%s is still there", name)
		}
	}
}

func TestLinkedShare_RenamesReachOtherHandles(t *testing.T) {
	for _, way := range []string{"renamed in the linked share", "renamed in the other"} {
		t.Run(way, func(t *testing.T) {
			l := newLinkedCase(t, 0)
			opener, renamer := l.direct, l.linked
			if way == "renamed in the other" {
				opener, renamer = renamer, opener
			}
			if err := os.MkdirAll(filepath.Join(l.dir, "dir", "sub"), 0o755); err != nil {
				t.Fatal(err)
			}
			writeText(t, filepath.Join(l.dir, "dir", "file"), "mine")
			if err := os.Symlink("file", filepath.Join(l.dir, "dir", "link")); err != nil {
				t.Fatal(err)
			}
			var opens []*Open
			for _, name := range []string{"file", "sub", "link"} {
				opens = append(opens, l.open(t, opener, `dir\`+name, smb2.CreateDispositionOpen, 0))
			}
			l.c.renameTo(t, l.sess, renamer, "dir", "moved")
			for i, name := range []string{"file", "sub", "link"} {
				if got, want := opens[i].namePath(), filepath.Join(l.dir, "moved", name); got != want {
					t.Errorf("path = %q, want %q", got, want)
				}
				l.c.mustQuery(t, l.sess, opens[i], smb2.FileStreamInformation)
			}
			// The link goes first, and only the link.
			l.c.deleteThrough(t, l.sess, opens[2])
			if !fileExists(t, filepath.Join(l.dir, "moved", "file")) {
				t.Error("deleting the link deleted the file")
			}
			l.c.deleteThrough(t, l.sess, opens[0])
			l.c.deleteThrough(t, l.sess, opens[1])
			l.wantGone(t, "moved/file", "moved/sub", "moved/link")
		})
	}
}

func TestLinkedShare_DeleteOnClose(t *testing.T) {
	l := newLinkedCase(t, 0)
	for name, options := range map[string]uint32{"file": 0, "dir": smb2.CreateOptDirectoryFile} {
		o := l.open(t, l.linked, name, smb2.CreateDispositionCreate, options|smb2.CreateOptDeleteOnClose)
		if !fileExists(t, filepath.Join(l.dir, name)) {
			t.Errorf("%s was not created", name)
		}
		l.c.mustClose(t, l.sess, o)
	}
	l.wantGone(t, "file", "dir")

	root := l.open(t, l.linked, "", smb2.CreateDispositionOpen, smb2.CreateOptDirectoryFile)
	root.DeleteOnClose = true
	if st := l.c.closeOpen(t, l.sess, root); st != smb2.StatusAccessDenied {
		t.Errorf("deleting the share's own folder = %#x, want ACCESS_DENIED", uint32(st))
	}
}

func TestLinkedShare_Streams(t *testing.T) {
	l := newLinkedCase(t, 0)
	path := filepath.Join(l.dir, "doc")
	writeText(t, path, "body")
	if !xattrSupported(t, path) {
		t.Skip("filesystem does not support user xattrs")
	}
	o := l.open(t, l.linked, "doc:tag", smb2.CreateDispositionCreate, 0)
	l.c.renameTo(t, l.sess, l.direct, "doc", "moved")
	l.c.writeAt(t, l.sess, o, "text")
	if got, err := readStreamXattr(filepath.Join(l.dir, "moved"), "tag"); string(got) != "text" {
		t.Errorf("stream on disk = %q, %v", got, err)
	}
	l.c.deleteThrough(t, l.sess, o)
	if ok, err := streamExists(filepath.Join(l.dir, "moved"), "tag"); ok || err != nil {
		t.Errorf("the stream is still there (%v)", err)
	}
}

func TestLinkedShare_Notify(t *testing.T) {
	l := newLinkedCase(t, 0)
	root := l.open(t, l.linked, "", smb2.CreateDispositionOpen, smb2.CreateOptDirectoryFile)
	w := &syncWriter{}
	l.c.hs.disp.handleChangeNotify(w, smb2.Header{Command: smb2.CommandChangeNotify, SessionID: l.sess.ID, MessageID: 5},
		buildChangeNotifyBody(root.FileID, smb2.NotifyWatchTree, 64<<10, 0), l.sess)
	if h := awaitFrame(t, w, 1, 5*time.Second); smb2.Status(h.Status) != smb2.StatusPending {
		t.Fatalf("CHANGE_NOTIFY = %#x, want PENDING", h.Status)
	}
	writeText(t, filepath.Join(l.dir, "new"), "")
	if h := awaitFrame(t, w, 2, 5*time.Second); smb2.Status(h.Status) != smb2.StatusSuccess {
		t.Fatalf("the notification = %#x", h.Status)
	}
	l.c.mustClose(t, l.sess, root)
	buf := w.snapshot()
	buf = buf[4+binary.BigEndian.Uint32(buf):] // the second frame
	if names := notifyNames(buf[4+smb2.HeaderSize+8:]); !slices.Contains(names, "new") {
		t.Errorf("notified of %q", names)
	}
}

func TestLinkedShare_DurableReconnect(t *testing.T) {
	l := newLinkedCase(t, 0)
	o := durableLockedOpen(t, l.c, l.sess, l.linked, "band")
	releaseConnOpens(l.c.hs.h.Sessions, l.dur)

	c := l.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	if st := c.reclaim(t, sess, tree, "band", o.FileID); st != smb2.StatusSuccess {
		t.Fatalf("reconnect = %#x", uint32(st))
	}
	back := sess.GetOpen(o.FileID)
	c.mustSet(t, sess, back, smb2.FileRenameInformation, buildRenameBuffer("moved", false))
	c.deleteThrough(t, sess, back)
	l.wantGone(t, "band", "moved")
}

func TestLinkedShare_SizeLimit(t *testing.T) {
	l := newLinkedCase(t, 4*testMiB)
	if l.linked.usage != l.direct.usage {
		t.Error("the same folder is counted twice")
	}
	o := l.open(t, l.linked, "big", smb2.CreateDispositionCreate, 0)
	if size := l.c.fillUp(t, l.sess, o); size < 4*testMiB || size > 6*testMiB {
		t.Errorf("refused after %d bytes, want a little more than 4 MiB", size)
	}
	l.c.deleteThrough(t, l.sess, o)
	o = l.open(t, l.linked, "small", smb2.CreateDispositionCreate, 0)
	if st := l.c.tryWrite(t, l.sess, o, 0, 100<<10); st != smb2.StatusSuccess {
		t.Errorf("write after making room = %#x", uint32(st))
	}
	l.c.mustClose(t, l.sess, o)
	if got, want := l.linked.usage.used(), onDisk(t, l.share.Path); got != want {
		t.Errorf("counted %d, on disk are %d", got, want)
	}
}

// That the share's own path may have a symlink must not let one in below it.
func TestLinkedShare_SwappedFolderIsRefused(t *testing.T) {
	l := newLinkedCase(t, 0)
	outside := t.TempDir()
	for _, dir := range []string{outside, filepath.Join(l.dir, "a")} {
		if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		writeText(t, filepath.Join(dir, "file"), "text")
	}
	file := l.open(t, l.linked, `a\file`, smb2.CreateDispositionOpen, 0)
	sub := l.open(t, l.linked, `a\sub`, smb2.CreateDispositionOpen, smb2.CreateOptDirectoryFile)
	if err := os.Rename(filepath.Join(l.dir, "a"), filepath.Join(l.dir, "b")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(l.dir, "a")); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	l.c.hs.disp.handleChangeNotify(&out, smb2.Header{Command: smb2.CommandChangeNotify, SessionID: l.sess.ID, MessageID: 5},
		buildChangeNotifyBody(sub.FileID, 0, 64<<10, 0), l.sess)
	if st := frameStatus(t, &out); st == smb2.StatusPending {
		t.Error("a folder outside the share is watched")
	}
	for _, o := range []*Open{file, sub} {
		if st := l.c.setInfo(t, l.sess, o, smb2.FileRenameInformation, buildRenameBuffer("taken", true)); st == smb2.StatusSuccess {
			t.Error("a rename through the symlink succeeded")
		}
		l.c.setInfo(t, l.sess, o, smb2.FileDispositionInformation, []byte{1})
		l.c.closeOpen(t, l.sess, o)
	}
	if st := l.c.tryCreate(t, l.sess, l.linked, `a\file`); st != smb2.StatusAccessDenied {
		t.Errorf("CREATE through the symlink = %#x, want ACCESS_DENIED", uint32(st))
	}
	for _, name := range []string{"file", "sub"} {
		if !fileExists(t, filepath.Join(outside, name)) {
			t.Errorf("%s was taken from outside the share", name)
		}
	}
}
