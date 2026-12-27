package parent

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ahmetozer/gosamba/internal/smb2"
	"github.com/ahmetozer/gosamba/internal/vfs"
)

// macOS moves the birth time of a file back when it gets a modification time
// before that. Every client that copies a folder and keeps its times does that. The
// handles that are known by the birth time only, which are those on folders,
// streams and symlinks, were lost then.

// likeMacOS makes birth times move as on macOS.
func likeMacOS(t *testing.T) {
	t.Helper()
	oldAt, oldMoves := birthTimeAt, birthMovesBack
	t.Cleanup(func() { birthTimeAt, birthMovesBack = oldAt, oldMoves })
	birthMovesBack = true
	birthTimeAt = func(dir int, name string) (time.Time, bool) {
		birth, ok := readBirthTime(dir, name)
		if info, err := vfs.LstatAt(dir, name); ok && err == nil && info.ModTime().Before(birth) {
			birth = info.ModTime().UTC()
		}
		return birth, ok
	}
}

func TestBirthTime_MovesBack(t *testing.T) {
	likeMacOS(t)
	when := time.Unix(1_500_000_000, 0)
	for _, by := range []string{"the handle", "another handle", "another program"} {
		t.Run(by, func(t *testing.T) {
			f := newIdxFixture(t)
			c := f.connect(t)
			sess, tree := c.auth(t, 1, "alice", "test123", 0)
			dir, file := filepath.Join(f.dir, "dir"), filepath.Join(f.dir, "file")
			if err := os.Mkdir(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			writeText(t, file, "text")
			withStream := xattrSupported(t, file)
			setTimes := func(o *Open, name string) {
				t.Helper()
				switch by {
				case "another program":
					if err := os.Chtimes(filepath.Join(f.dir, name), when, when); err != nil {
						t.Fatal(err)
					}
					return
				case "another handle":
					o = c.createWith(t, sess, tree, name, smb2.CreateDispositionOpen, 0)
				}
				c.mustSet(t, sess, o, smb2.FileBasicInformationSet, timesBuf(when))
			}

			o := c.createWith(t, sess, tree, "dir", smb2.CreateDispositionOpen, smb2.CreateOptDirectoryFile)
			setTimes(o, "dir")
			basic := c.mustQuery(t, sess, o, smb2.FileBasicInformation)
			if _, ok := birthTime(dir); ok && binary.LittleEndian.Uint64(basic) != filetimeFromTime(when) {
				t.Error("the client gets the old creation time")
			}
			if got := c.list(t, sess, o, 0, 4096); len(got) != 2 {
				t.Errorf("listing = %q", got)
			}
			c.mustSet(t, sess, o, smb2.FileRenameInformation, buildRenameBuffer("moved", false))
			c.deleteThrough(t, sess, o)
			if fileExists(t, dir) || fileExists(t, filepath.Join(f.dir, "moved")) {
				t.Error("the folder survived its delete")
			}

			if !withStream {
				return
			}
			tag := c.createWith(t, sess, tree, "file:tag", smb2.CreateDispositionCreate, 0)
			main := c.createWith(t, sess, tree, "file", smb2.CreateDispositionOpen, 0)
			setTimes(main, "file")
			c.writeAt(t, sess, tag, "text")
			if got := readAll(t, c.hs.disp, sess, tag.FileID, 100); string(got) != "text" {
				t.Errorf("stream = %q", got)
			}
		})
	}
}

// Something newer under the same name is still not what the client opened, also if
// it got the same inode number.
func TestBirthTime_NewerObjectOnMacOS(t *testing.T) {
	likeMacOS(t)
	f := newIdxFixture(t)
	c := f.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	path := filepath.Join(f.dir, "dir")
	o := c.createWith(t, sess, tree, "dir", smb2.CreateDispositionCreate, smb2.CreateOptDirectoryFile)
	if _, ok := birthTime(path); !ok {
		t.Skip("no birth times here")
	}
	time.Sleep(20 * time.Millisecond)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	o.nameInfo, _ = os.Lstat(path) // as if the number was used again
	if st, _ := c.query(t, sess, o, smb2.FileBasicInformation); st != smb2.StatusObjectNameNotFound {
		t.Errorf("query = %#x, want OBJECT_NAME_NOT_FOUND", uint32(st))
	}
	o.DeleteOnClose = true
	c.mustClose(t, sess, o)
	if !fileExists(t, path) {
		t.Error("CLOSE deleted the newer folder")
	}
}
