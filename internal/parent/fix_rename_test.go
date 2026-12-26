package parent

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ahmetozer/gosamba/internal/smb2"
)

// A rename through one handle moves the file for every other handle on it, in
// whatever session. Finder does it all the time: it renames a file that an
// application still has open, through a second handle.

// query sends one QUERY_INFO for a file information class.
func (c *idxConn) query(t *testing.T, sess *Session, o *Open, class uint8) (smb2.Status, []byte) {
	t.Helper()
	var out bytes.Buffer
	c.hs.disp.handleQueryInfo(&out, smb2.Header{Command: smb2.CommandQueryInfo, SessionID: sess.ID},
		buildQueryInfoBody(o.FileID, smb2.InfoTypeFile, class, 64<<10), sess)
	body := frameBody(t, bytes.NewBuffer(slices.Clone(out.Bytes())))
	st := frameStatus(t, &out)
	if st != smb2.StatusSuccess {
		return st, nil
	}
	return st, body[8:]
}

func (c *idxConn) mustQuery(t *testing.T, sess *Session, o *Open, class uint8) []byte {
	t.Helper()
	st, b := c.query(t, sess, o, class)
	if st != smb2.StatusSuccess {
		t.Fatalf("query class %d = %#x", class, uint32(st))
	}
	return b
}

func (c *idxConn) writeAt(t *testing.T, sess *Session, o *Open, data string) {
	t.Helper()
	var out bytes.Buffer
	c.hs.disp.handleWrite(&out, smb2.Header{Command: smb2.CommandWrite, SessionID: sess.ID},
		buildWriteBody(o.FileID, 0, []byte(data)), sess)
	if st := frameStatus(t, &out); st != smb2.StatusSuccess {
		t.Fatalf("write = %#x", uint32(st))
	}
}

func (c *idxConn) mustSet(t *testing.T, sess *Session, o *Open, class uint8, buf []byte) {
	t.Helper()
	if st := c.setInfo(t, sess, o, class, buf); st != smb2.StatusSuccess {
		t.Fatalf("set-info class %d = %#x", class, uint32(st))
	}
}

func (c *idxConn) mustClose(t *testing.T, sess *Session, o *Open) {
	t.Helper()
	if st := c.closeOpen(t, sess, o); st != smb2.StatusSuccess {
		t.Fatalf("CLOSE = %#x", uint32(st))
	}
}

// list sends one QUERY_DIRECTORY and returns the names in the answer.
func (c *idxConn) list(t *testing.T, sess *Session, o *Open, flags uint8, size uint32) []string {
	t.Helper()
	var out bytes.Buffer
	c.hs.disp.handleQueryDirectory(&out, smb2.Header{Command: smb2.CommandQueryDirectory, SessionID: sess.ID},
		buildQueryDirBody(o.FileID, smb2.InfoFileDirectoryInformation, flags, size, "*"), sess)
	if st := frameStatus(t, bytes.NewBuffer(slices.Clone(out.Bytes()))); st == smb2.StatusNoMoreFiles {
		return nil
	} else if st != smb2.StatusSuccess {
		t.Fatalf("query-dir = %#x", uint32(st))
	}
	return decodeDirRecordNames(t, queryDirBuffer(t, &out), 64, 60)
}

func timesBuf(when time.Time) []byte {
	buf := make([]byte, 40)
	binary.LittleEndian.PutUint64(buf[8:], filetimeFromTime(when))
	binary.LittleEndian.PutUint64(buf[16:], filetimeFromTime(when))
	return buf
}

// renameCase is a file that is open while another handle renames it, or the
// folder that it is in, and a new file that then takes the old name.
type renameCase struct {
	f            *idxFixture
	c, other     *idxConn // other renames; it can be the same connection
	sess, oSess  *Session
	tree, oTree  *Tree
	folder       bool
	moved, decoy string // paths after the rename
}

const decoyText = "a newer file"

func eachRename(t *testing.T, run func(t *testing.T, r *renameCase)) {
	for _, who := range []string{"same session", "other connection"} {
		for _, what := range []string{"file", "folder"} {
			t.Run(who+"/"+what, func(t *testing.T) {
				r := &renameCase{f: newIdxFixture(t), folder: what == "folder"}
				r.c = r.f.connect(t)
				r.sess, r.tree = r.c.auth(t, 1, "alice", "test123", 0)
				r.other, r.oSess, r.oTree = r.c, r.sess, r.tree
				if who == "other connection" {
					r.other = r.f.connect(t)
					r.oSess, r.oTree = r.other.auth(t, 1, "alice", "test123", 0)
				}
				old := filepath.Join(r.f.dir, "dir", "old")
				if err := os.Mkdir(filepath.Dir(old), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(old, []byte("mine"), 0o644); err != nil {
					t.Fatal(err)
				}
				if err := writeStreamXattr(old, "tag", []byte("mine")); err != nil {
					t.Skip("no xattr support:", err)
				}
				run(t, r)
			})
		}
	}
}

func (r *renameCase) open(t *testing.T, name string) *Open {
	t.Helper()
	return r.c.createWith(t, r.sess, r.tree, name, smb2.CreateDispositionOpen, 0)
}

// rename moves the file away and puts a new one under its old name.
func (r *renameCase) rename(t *testing.T) {
	t.Helper()
	from, to := "dir\\old", "dir\\new"
	r.moved = filepath.Join(r.f.dir, "dir", "new")
	if r.folder {
		from, to = "dir", "dir2"
		r.moved = filepath.Join(r.f.dir, "dir2", "old")
	}
	b := r.other.createWith(t, r.oSess, r.oTree, from, smb2.CreateDispositionOpen, 0)
	r.other.mustSet(t, r.oSess, b, smb2.FileRenameInformation, buildRenameBuffer(to, false))
	r.other.mustClose(t, r.oSess, b)

	r.decoy = filepath.Join(r.f.dir, "dir", "old")
	if err := os.MkdirAll(filepath.Dir(r.decoy), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.decoy, []byte(decoyText), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeStreamXattr(r.decoy, "tag", []byte("decoy")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(r.decoy, time.Unix(1e9, 0), time.Unix(1e9, 0)); err != nil {
		t.Fatal(err)
	}
}

// checkDecoy fails if anything touched the file that has the old name now.
func (r *renameCase) checkDecoy(t *testing.T) {
	t.Helper()
	data, err := os.ReadFile(r.decoy)
	if err != nil || string(data) != decoyText {
		t.Errorf("the newer file holds %q, %v", data, err)
	}
	if st, err := os.Stat(r.decoy); err != nil || !st.ModTime().Equal(time.Unix(1e9, 0)) {
		t.Errorf("the newer file's time changed: %v", err)
	}
	if tag, err := readStreamXattr(r.decoy, "tag"); string(tag) != "decoy" {
		t.Errorf("the newer file's stream is %q, %v", tag, err)
	}
	if names, _ := os.ReadDir(filepath.Dir(r.decoy)); r.folder && len(names) != 1 {
		t.Errorf("the newer folder holds %v", names)
	}
}

func TestFixRename_OtherHandleQueries(t *testing.T) {
	eachRename(t, func(t *testing.T, r *renameCase) {
		a := r.open(t, "dir\\old")
		tag := r.open(t, "dir\\old:tag")
		r.rename(t)
		st, err := os.Stat(r.moved)
		if err != nil {
			t.Fatal(err)
		}
		_, ino := unixModeAndInode(st)

		basic := r.c.mustQuery(t, r.sess, a, smb2.FileBasicInformation)
		if got := binary.LittleEndian.Uint64(basic[16:]); got != filetimeFromTime(st.ModTime()) {
			t.Error("basic information has another file's time")
		}
		if bt, ok := birthTime(r.moved); ok && binary.LittleEndian.Uint64(basic) != filetimeFromTime(bt) {
			t.Error("basic information has another file's creation time")
		}
		if got := binary.LittleEndian.Uint64(r.c.mustQuery(t, r.sess, a, smb2.FileStandardInformation)[8:]); got != 4 {
			t.Errorf("size = %d, want 4", got)
		}
		wantName := string(utf16leName(filepath.Base(r.moved)))
		all := r.c.mustQuery(t, r.sess, a, smb2.FileAllInformation)
		if got := binary.LittleEndian.Uint64(all[64:]); got != ino {
			t.Errorf("file id = %d, want %d", got, ino)
		}
		if !strings.HasSuffix(string(all), wantName) {
			t.Error("all information has the old name")
		}
		if name := r.c.mustQuery(t, r.sess, a, smb2.FileNameInformation); string(name[4:]) != wantName {
			t.Errorf("name = %q", name[4:])
		}
		streams := r.c.mustQuery(t, r.sess, a, smb2.FileStreamInformation)
		if got := parseStreamInfoNames(t, streams); !slices.Contains(got, ":tag:$DATA") {
			t.Errorf("streams = %q", got)
		}
		if first := binary.LittleEndian.Uint64(streams[8:]); first != 4 {
			t.Errorf("the data stream has %d bytes, want 4", first)
		}
		if got := binary.LittleEndian.Uint64(r.c.mustQuery(t, r.sess, tag, smb2.FileInternalInformation)); got != ino {
			t.Errorf("file id of the stream = %d, want %d", got, ino)
		}

		var out bytes.Buffer
		r.c.hs.disp.handleClose(&out, smb2.Header{Command: smb2.CommandClose, SessionID: r.sess.ID},
			buildCloseBodyFlags(a.FileID, smb2.CloseFlagPostQueryAttrib), r.sess)
		resp := decodeCloseResp(t, &out)
		if resp.Flags != smb2.CloseFlagPostQueryAttrib || resp.EndOfFile != 4 || resp.LastWriteTime != filetimeFromTime(st.ModTime()) {
			t.Errorf("CLOSE answered %+v", resp)
		}
	})
}

func TestFixRename_OtherHandleChanges(t *testing.T) {
	eachRename(t, func(t *testing.T, r *renameCase) {
		a := r.open(t, "dir\\old")
		tag := r.open(t, "dir\\old:tag")
		r.rename(t)

		when := time.Unix(1_500_000_000, 123_456_700)
		r.c.mustSet(t, r.sess, a, smb2.FileBasicInformationSet, timesBuf(when))
		if st, err := os.Stat(r.moved); err != nil || !st.ModTime().Equal(when) {
			t.Errorf("the time was not set: %v", err)
		}
		r.c.mustSet(t, r.sess, a, smb2.FileFullEaInformation, buildFullEaList([]eaInfo{{Name: "NOTE", Value: []byte("x")}}))
		if got := decodeFullEaList(t, r.c.mustQuery(t, r.sess, a, smb2.FileFullEaInformation)); string(got["note"]) != "x" {
			t.Errorf("attributes = %q", got)
		}

		if got := readAll(t, r.c.hs.disp, r.sess, tag.FileID, 100); string(got) != "mine" {
			t.Errorf("stream = %q", got)
		}
		r.c.writeAt(t, r.sess, tag, "changed")
		r.c.mustClose(t, r.sess, tag)
		if got, _ := readStreamXattr(r.moved, "tag"); string(got) != "changed" {
			t.Errorf("stream on disk = %q", got)
		}
		r.checkDecoy(t)
	})
}

func TestFixRename_OtherHandleDeletesAndRenames(t *testing.T) {
	eachRename(t, func(t *testing.T, r *renameCase) {
		a := r.open(t, "dir\\old")
		tag := r.open(t, "dir\\old:tag")
		r.rename(t)

		r.c.mustSet(t, r.sess, tag, smb2.FileDispositionInformation, []byte{1})
		r.c.mustClose(t, r.sess, tag)
		if ok, _ := streamExists(r.moved, "tag"); ok {
			t.Error("the stream survived")
		}

		r.c.mustSet(t, r.sess, a, smb2.FileRenameInformation, buildRenameBuffer("again", false))
		again := filepath.Join(r.f.dir, "again")
		if fileExists(t, r.moved) || !fileExists(t, again) {
			t.Error("the second rename did not move the file")
		}
		r.c.mustSet(t, r.sess, a, smb2.FileDispositionInformation, []byte{1})
		r.c.mustClose(t, r.sess, a)
		if fileExists(t, again) {
			t.Error("the file survived its delete")
		}
		r.checkDecoy(t)
	})
}

// TestFixRename_OtherDirectoryHandle: a directory handle has no descriptor, so
// the name is all it has.
func TestFixRename_OtherDirectoryHandle(t *testing.T) {
	f := newIdxFixture(t)
	c, c2 := f.connect(t), f.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	sess2, tree2 := c2.auth(t, 1, "alice", "test123", 0)
	sub := filepath.Join(f.dir, "dir", "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	want := []string{"f1", "f2", "f3"}
	for _, n := range want {
		if err := os.WriteFile(filepath.Join(sub, n), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	a := c.createWith(t, sess, tree, "dir\\sub", smb2.CreateDispositionOpen, smb2.CreateOptDirectoryFile)
	got := c.list(t, sess, a, smb2.QueryDirReturnSingleEntry, 4096)

	b := c2.createWith(t, sess2, tree2, "dir", smb2.CreateDispositionOpen, 0)
	c2.mustSet(t, sess2, b, smb2.FileRenameInformation, buildRenameBuffer("dir2", false))
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(sub, time.Unix(1e9, 0), time.Unix(1e9, 0)); err != nil {
		t.Fatal(err)
	}

	// The enumeration that began before the rename goes on.
	for {
		names := c.list(t, sess, a, 0, 4096)
		if names == nil {
			break
		}
		got = append(got, names...)
	}
	if want := append([]string{".", ".."}, want...); !slices.Equal(got, want) {
		t.Errorf("listing = %q, want %q", got, want)
	}
	if got := c.list(t, sess, a, smb2.QueryDirRestartScans, 4096); len(got) != 5 {
		t.Errorf("new listing = %q", got)
	}
	when := time.Unix(1_500_000_000, 0)
	c.mustSet(t, sess, a, smb2.FileBasicInformationSet, timesBuf(when))
	basic := c.mustQuery(t, sess, a, smb2.FileBasicInformation)
	if binary.LittleEndian.Uint64(basic[16:]) != filetimeFromTime(when) {
		t.Error("the directory's time was not set")
	}
	if st, _ := os.Stat(sub); !st.ModTime().Equal(time.Unix(1e9, 0)) {
		t.Error("the newer directory's time was set")
	}
	if st := c.setInfo(t, sess, a, smb2.FileDispositionInformation, []byte{1}); st != smb2.StatusDirectoryNotEmpty {
		t.Errorf("disposition = %#x, want DIRECTORY_NOT_EMPTY", uint32(st))
	}
}

// TestFixRename_DetachedDurableHandle: the file is renamed while its client is
// away.
func TestFixRename_DetachedDurableHandle(t *testing.T) {
	f := newIdxFixture(t)
	c := f.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	o := c.createWith(t, sess, tree, "old", smb2.CreateDispositionCreate, smb2.CreateOptDeleteOnClose, buildDH2Q(0))
	releaseConnOpens(c.hs.h.Sessions, f.dur)

	c2 := f.connect(t)
	sess2, tree2 := c2.auth(t, 1, "alice", "test123", 0)
	b := c2.createWith(t, sess2, tree2, "old", smb2.CreateDispositionOpen, 0)
	c2.mustSet(t, sess2, b, smb2.FileRenameInformation, buildRenameBuffer("new", false))
	c2.mustClose(t, sess2, b)

	if n := f.dur.Expire(time.Now().Add(time.Hour)); n != 1 || o.File == nil {
		t.Fatalf("%d handles expired, want 1", n)
	}
	if fileExists(t, filepath.Join(f.dir, "new")) {
		t.Error("the file survived the handle that was to delete it")
	}
}

// TestFixRename_ReplacedFile: the renamed file takes the name of another one that
// is open. The handles of the replaced file must not act on it.
func TestFixRename_ReplacedFile(t *testing.T) {
	f := newIdxFixture(t)
	c := f.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	winner, loser := filepath.Join(f.dir, "winner"), filepath.Join(f.dir, "loser")
	for _, p := range []string{winner, loser} {
		if err := os.WriteFile(p, []byte(filepath.Base(p)), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := writeStreamXattr(p, "tag", []byte(filepath.Base(p))); err != nil {
			t.Skip("no xattr support:", err)
		}
	}
	a := c.createWith(t, sess, tree, "loser", smb2.CreateDispositionOpen, smb2.CreateOptDeleteOnClose)
	tag := c.createWith(t, sess, tree, "loser:tag", smb2.CreateDispositionOpen, 0)
	b := c.createWith(t, sess, tree, "winner", smb2.CreateDispositionOpen, 0)
	c.mustSet(t, sess, b, smb2.FileRenameInformation, buildRenameBuffer("loser", true))

	if got := binary.LittleEndian.Uint64(c.mustQuery(t, sess, a, smb2.FileStandardInformation)[8:]); got != 5 {
		t.Errorf("size = %d, want that of the replaced file, 5", got)
	}
	var out bytes.Buffer
	c.hs.disp.handleWrite(&out, smb2.Header{Command: smb2.CommandWrite, SessionID: sess.ID},
		buildWriteBody(tag.FileID, 0, []byte("wrong")), sess)
	if st := frameStatus(t, &out); st != smb2.StatusObjectNameNotFound {
		t.Errorf("WRITE to a stream of the replaced file = %#x, want OBJECT_NAME_NOT_FOUND", uint32(st))
	}
	c.mustClose(t, sess, tag)
	c.mustClose(t, sess, a)
	if data, err := os.ReadFile(loser); string(data) != "winner" {
		t.Errorf("the file that took the name holds %q, %v", data, err)
	}
	if got, _ := readStreamXattr(loser, "tag"); string(got) != "winner" {
		t.Errorf("its stream is %q", got)
	}
}

// TestFixRename_TargetOfALink: a handle opened through a symlink follows the
// target for its data and keeps the link for its name.
func TestFixRename_TargetOfALink(t *testing.T) {
	f := newIdxFixture(t)
	c := f.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	if err := os.MkdirAll(filepath.Join(f.dir, "real", "child"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(f.dir, "link")); err != nil {
		t.Fatal(err)
	}
	a := c.createWith(t, sess, tree, "link", smb2.CreateDispositionOpen, 0)
	b := c.createWith(t, sess, tree, "real", smb2.CreateDispositionOpen, 0)
	c.mustSet(t, sess, b, smb2.FileRenameInformation, buildRenameBuffer("moved", false))

	if got := c.list(t, sess, a, 0, 4096); !slices.Contains(got, "child") {
		t.Errorf("listing = %q", got)
	}
	c.mustSet(t, sess, a, smb2.FileDispositionInformation, []byte{1})
	c.mustClose(t, sess, a)
	if fileExists(t, filepath.Join(f.dir, "link")) || !fileExists(t, filepath.Join(f.dir, "moved", "child")) {
		t.Error("the delete has to remove the link and nothing else")
	}
}

// TestFixRename_GoneIsNotUnsupported: the server called every query for an object
// that it could not find an unsupported class. macOS stops asking for a class
// that is not supported.
func TestFixRename_GoneIsNotUnsupported(t *testing.T) {
	f := newIdxFixture(t)
	c := f.connect(t)
	var log bytes.Buffer
	c.hs.disp.Log = slog.New(slog.NewTextHandler(&log, nil))
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	dir := c.createWith(t, sess, tree, "dir", smb2.CreateDispositionCreate, smb2.CreateOptDirectoryFile)
	file := c.createWith(t, sess, tree, "file", smb2.CreateDispositionCreate, 0)
	for _, n := range []string{"dir", "file"} {
		if err := os.Remove(filepath.Join(f.dir, n)); err != nil {
			t.Fatal(err)
		}
	}
	if st, _ := c.query(t, sess, dir, smb2.FileStreamInformation); st != smb2.StatusObjectNameNotFound {
		t.Errorf("query of a deleted directory = %#x, want OBJECT_NAME_NOT_FOUND", uint32(st))
	}
	if strings.Contains(log.String(), "unsupported") {
		t.Errorf("log: %s", &log)
	}
	// A deleted file is still there for the handles that have it open.
	c.mustQuery(t, sess, file, smb2.FileStreamInformation)
	if st, _ := c.query(t, sess, file, 200); st != smb2.StatusNotSupported {
		t.Errorf("query of an unknown class = %#x, want NOT_SUPPORTED", uint32(st))
	}
}

// TestFixRename_QueriesDuringRenames: no query may fall between the rename and
// the moment the other handles learn of it.
func TestFixRename_QueriesDuringRenames(t *testing.T) {
	f := newIdxFixture(t)
	c, c2 := f.connect(t), f.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	sess2, tree2 := c2.auth(t, 1, "alice", "test123", 0)
	a := c.createWith(t, sess, tree, "dir0", smb2.CreateDispositionCreate, smb2.CreateOptDirectoryFile)
	b := c2.createWith(t, sess2, tree2, "dir0", smb2.CreateDispositionOpen, 0)
	failed := make(chan smb2.Status, 1)
	go func() {
		defer close(failed)
		for i := range 2000 {
			name := []string{"dir1", "dir0"}[i%2]
			if st := c2.setInfo(t, sess2, b, smb2.FileRenameInformation, buildRenameBuffer(name, false)); st != smb2.StatusSuccess {
				failed <- st
				return
			}
		}
	}()
	for {
		select {
		case st, bad := <-failed:
			if bad {
				t.Fatalf("rename = %#x", uint32(st))
			}
			return
		default:
			c.mustQuery(t, sess, a, smb2.FileStreamInformation)
		}
	}
}

// TestFixRename_EndedHandlesAreForgotten: the list of handles that renames go
// through must not grow with every CREATE.
func TestFixRename_EndedHandlesAreForgotten(t *testing.T) {
	f := newIdxFixture(t)
	c := f.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	count := func() int {
		openNames.RLock()
		defer openNames.RUnlock()
		n := 0
		for o := range openNames.opens {
			if strings.HasPrefix(o.Path, f.dir) {
				n++
			}
		}
		return n
	}
	open := func(name string, options uint32, ctxs ...smb2.CreateContext) *Open {
		return c.createWith(t, sess, tree, name, smb2.CreateDispositionOpenIf, options, ctxs...)
	}

	c.mustClose(t, sess, open("file", 0))
	c.mustClose(t, sess, open("dir", smb2.CreateOptDirectoryFile))
	c.mustClose(t, sess, open("file:AFP_AfpInfo", 0))
	if n := count(); n != 0 {
		t.Errorf("%d handles are left after CLOSE", n)
	}

	exclusive := c.create(t, sess, tree, "file", smb2.AccessGenericAll, 0, nil)
	var out bytes.Buffer
	c.hs.disp.handleCreate(&out, smb2.Header{Command: smb2.CommandCreate, SessionID: sess.ID, TreeID: tree.ID},
		buildCreateBodyShare("file", smb2.CreateDispositionOpen, 0, smb2.AccessGenericAll, 0, nil), sess)
	if st := frameStatus(t, &out); st == smb2.StatusSuccess {
		t.Fatal("the second exclusive open succeeded")
	}
	if n := count(); n != 1 {
		t.Errorf("%d handles after a refused CREATE, want 1", n)
	}
	c.mustClose(t, sess, exclusive)

	open("file", 0)
	open("file:AFP_AfpInfo", 0)
	open("band", 0, buildDH2Q(0))
	releaseConnOpens(c.hs.h.Sessions, f.dur)
	if n := count(); n != 1 {
		t.Errorf("%d handles after the connection ended, want the durable one", n)
	}
	f.dur.Expire(time.Now().Add(time.Hour))
	if n := count(); n != 0 {
		t.Errorf("%d handles are left at the end", n)
	}

	c = f.connect(t)
	sess, tree = c.auth(t, 1, "alice", "test123", 0)
	open("file", 0)
	c.hs.disp.releaseOpens(sess.TakeAllOpens())
	if n := count(); n != 0 {
		t.Errorf("%d handles are left after LOGOFF", n)
	}
}
