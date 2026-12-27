package parent

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/ahmetozer/gosamba/internal/smb2"
)

// Named streams live in extended attributes. What a client was told is written
// has to be there, whatever happens to the handle, and a handle that wrote
// nothing must not change anything.

// streamCase is a logged-in client and a file that can have streams.
type streamCase struct {
	c    *idxConn
	sess *Session
	tree *Tree
	path string
}

func newStreamCase(t *testing.T) *streamCase {
	t.Helper()
	f := newIdxFixture(t)
	s := &streamCase{c: f.connect(t), path: filepath.Join(f.dir, "doc")}
	s.sess, s.tree = s.c.auth(t, 1, "alice", "test123", 0)
	if err := os.WriteFile(s.path, []byte("body"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !xattrSupported(t, s.path) {
		t.Skip("filesystem does not support user xattrs")
	}
	return s
}

func (s *streamCase) open(t *testing.T, disposition uint32) *Open {
	t.Helper()
	return s.c.createWith(t, s.sess, s.tree, "doc:tag", disposition, 0)
}

func (s *streamCase) write(t *testing.T, o *Open, offset uint64, data []byte) smb2.Status {
	t.Helper()
	var out bytes.Buffer
	d := *s.c.hs.disp // every request has its own, as in a connection
	d.handleWrite(&out, smb2.Header{Command: smb2.CommandWrite, SessionID: s.sess.ID},
		buildWriteBody(o.FileID, offset, data), s.sess)
	return frameStatus(t, &out)
}

func (s *streamCase) check(t *testing.T, want string) {
	t.Helper()
	ok, err := streamExists(s.path, "tag")
	got, rerr := readStreamXattr(s.path, "tag")
	if !ok || err != nil || rerr != nil || string(got) != want {
		t.Errorf("stream on disk = %q (exists %v, %v, %v), want %q", got, ok, err, rerr, want)
	}
}

func eofBuf(size uint64) []byte { return binary.LittleEndian.AppendUint64(nil, size) }

func TestFixStreams_ReaderDoesNotUndoAWrite(t *testing.T) {
	s := newStreamCase(t)
	if err := writeStreamXattr(s.path, "tag", []byte("old")); err != nil {
		t.Fatal(err)
	}
	reader := s.open(t, smb2.CreateDispositionOpen)
	writer := s.open(t, smb2.CreateDispositionOpen)
	s.c.writeAt(t, s.sess, writer, "newer")
	s.c.mustClose(t, s.sess, writer)
	if got := readAll(t, s.c.hs.disp, s.sess, reader.FileID, 100); string(got) != "newer" {
		t.Errorf("the open reader sees %q, want %q", got, "newer")
	}
	s.c.mustClose(t, s.sess, reader)
	s.check(t, "newer")
}

func TestFixStreams_TwoWritersKeepEachOthersBytes(t *testing.T) {
	s := newStreamCase(t)
	var opens []*Open
	for range 32 {
		opens = append(opens, s.open(t, smb2.CreateDispositionOpenIf))
	}
	var wg sync.WaitGroup
	for i, o := range opens {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if st := s.write(t, o, uint64(i), []byte{'x'}); st != smb2.StatusSuccess {
				t.Errorf("write = %#x", uint32(st))
			}
		}()
	}
	wg.Wait()
	s.check(t, strings.Repeat("x", 32))
}

// A handle can end without a CLOSE. What was acknowledged has to stay.
func TestFixStreams_EndWithoutClose(t *testing.T) {
	for name, end := range map[string]func(s *streamCase){
		"tree disconnect": func(s *streamCase) { s.c.hs.disp.releaseOpens(s.sess.RemoveTreeAndOpens(s.tree.ID)) },
		"logoff":          func(s *streamCase) { s.c.hs.disp.releaseOpens(s.sess.TakeAllOpens()) },
		"lost connection": func(s *streamCase) {
			for _, o := range s.sess.TakeAllOpens() {
				releaseOpen(o)
			}
		},
		"server crash": func(*streamCase) {},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStreamCase(t)
			s.c.writeAt(t, s.sess, s.open(t, smb2.CreateDispositionOpenIf), "acknowledged")
			end(s)
			s.check(t, "acknowledged")
		})
		t.Run(name+"/resized", func(t *testing.T) {
			s := newStreamCase(t)
			if err := writeStreamXattr(s.path, "tag", []byte("long")); err != nil {
				t.Fatal(err)
			}
			s.c.mustSet(t, s.sess, s.open(t, smb2.CreateDispositionOpen), smb2.FileEndOfFileInformation, eofBuf(2))
			end(s)
			s.check(t, "lo")
		})
		t.Run(name+"/new and empty", func(t *testing.T) {
			s := newStreamCase(t)
			s.open(t, smb2.CreateDispositionCreate)
			end(s)
			s.check(t, "")
		})
	}
}

func TestFixStreams_FlushSyncsTheFile(t *testing.T) {
	s := newStreamCase(t)
	var synced []string
	old := syncFile
	syncFile = func(f *os.File) error { synced = append(synced, f.Name()); return old(f) }
	t.Cleanup(func() { syncFile = old })

	o := s.open(t, smb2.CreateDispositionOpenIf)
	s.c.writeAt(t, s.sess, o, "data")
	body := make([]byte, 24)
	binary.LittleEndian.PutUint16(body, 24)
	copy(body[8:], o.FileID[:])
	var out bytes.Buffer
	s.c.hs.disp.handleFlush(&out, smb2.Header{Command: smb2.CommandFlush}, body, s.sess)
	if st := frameStatus(t, &out); st != smb2.StatusSuccess {
		t.Fatalf("FLUSH = %#x", uint32(st))
	}
	if len(synced) != 1 || synced[0] != s.path {
		t.Errorf("FLUSH synced %q, want %q", synced, s.path)
	}
	s.check(t, "data")
}

// A stream that does not fit has to fail at the WRITE or SET_INFO that makes it
// too large, while the client still has the data, and keep what was there.
func TestFixStreams_TooLargeFailsAtOnce(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("attributes of 64 KiB and more can be stored")
	}
	s := newStreamCase(t)
	o := s.open(t, smb2.CreateDispositionOpenIf)
	s.c.writeAt(t, s.sess, o, "kept")
	if st := s.write(t, o, 4, make([]byte, 64<<10)); st != smb2.StatusDiskFull {
		t.Errorf("write = %#x, want DISK_FULL", uint32(st))
	}
	if st := s.c.setInfo(t, s.sess, o, smb2.FileEndOfFileInformation, eofBuf(64<<10+1)); st != smb2.StatusDiskFull {
		t.Errorf("end of file = %#x, want DISK_FULL", uint32(st))
	}
	s.c.mustClose(t, s.sess, o)
	s.check(t, "kept")
}

// A refused size must not cost memory first, and what the server holds of all
// streams together stays small.
func TestFixStreams_MemoryIsBounded(t *testing.T) {
	if held := maxStreamSize * len(streamLocks); held > 64<<20 {
		t.Errorf("streams can take %d MiB at a time, want at most 64", held>>20)
	}
	if runtime.GOOS != "linux" {
		t.Skip("attributes of 64 KiB and more can be stored")
	}
	s := newStreamCase(t)
	o := s.open(t, smb2.CreateDispositionOpenIf)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if st := s.c.setInfo(t, s.sess, o, smb2.FileEndOfFileInformation, eofBuf(64<<20)); st != smb2.StatusDiskFull {
		t.Errorf("end of file = %#x, want DISK_FULL", uint32(st))
	}
	runtime.ReadMemStats(&after)
	if n := after.TotalAlloc - before.TotalAlloc; n > 1<<20 {
		t.Errorf("a refused size allocated %d KiB", n>>10)
	}
}
