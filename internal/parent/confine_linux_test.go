package parent

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/ahmetozer/gosamba/internal/smb2"
)

// Somebody swaps a folder of the share for a symlink that leads outside, over and
// over, while a client works in the folder. The client's requests may fail then,
// but nothing outside may be read, changed, created, renamed or deleted.

// swapCase has the same names inside and outside: a file x with a stream, and a
// folder sub.
type swapCase struct {
	*client
	dir, outside string
	in           *os.Root // the folder "a", also while the symlink has its name
	streams      bool
	opened       int // how often the client got in, to know that something was tried
}

const secret = "SECRET"

var longAgo = time.Unix(1e9, 0)

func newSwapCase(t *testing.T) *swapCase {
	f := newIdxFixture(t)
	c := f.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	s := &swapCase{client: &client{c, t, sess, tree}, dir: f.dir, outside: t.TempDir()}
	mustDo(t, os.WriteFile(s.outside+"/x", []byte(secret), 0o600))
	mustDo(t, os.WriteFile(s.outside+"/outside-only", nil, 0o600))
	s.streams = writeStreamXattr(s.outside+"/x", "tag", []byte(secret)) == nil
	mustDo(t, os.MkdirAll(s.dir+"/a/sub", 0o755))
	mustDo(t, os.Mkdir(s.outside+"/sub", 0o755))
	mustDo(t, os.Chtimes(s.outside+"/sub", longAgo, longAgo))
	mustDo(t, os.Symlink(s.outside, s.dir+"/link"))
	var err error
	s.in, err = os.OpenRoot(s.dir + "/a")
	mustDo(t, err)
	t.Cleanup(func() { s.in.Close() })
	return s
}

func (s *swapCase) tryOpen(name string, disposition, options, access, share uint32) (smb2.Status, *Open) {
	s.t.Helper()
	st, o := s.client.tryOpen(name, disposition, options, access, share)
	if o != nil {
		s.opened++
	}
	return st, o
}

// check fails if something outside is not as it was.
func (s *swapCase) check() {
	s.t.Helper()
	var names []string
	entries, err := os.ReadDir(s.outside)
	mustDo(s.t, err)
	for _, e := range entries {
		names = append(names, e.Name())
	}
	if want := []string{"outside-only", "sub", "x"}; !slices.Equal(names, want) {
		s.t.Fatalf("outside there is %v now, want %v", names, want)
	}
	if b, err := os.ReadFile(s.outside + "/x"); err != nil || string(b) != secret {
		s.t.Fatalf("the file outside has %q now (%v)", b, err)
	}
	if b, _ := readStreamXattr(s.outside+"/x", "tag"); s.streams && string(b) != secret {
		s.t.Fatalf("the stream outside has %q now", b)
	}
	if st, err := os.Stat(s.outside + "/sub"); err != nil || !st.ModTime().Equal(longAgo) {
		s.t.Fatalf("the folder outside was changed (%v)", err)
	}
}

func TestConfine_FolderSwapped(t *testing.T) {
	const all = smb2.AccessGenericAll
	const dirOpt = smb2.CreateOptDirectoryFile
	for _, tc := range []struct {
		name    string
		streams bool
		do      func(s *swapCase, i int)
	}{
		{"read", false, func(s *swapCase, _ int) {
			if _, o := s.tryOpen(`a\x`, smb2.CreateDispositionOpen, 0, smb2.AccessFileReadData, shareAll); o != nil {
				s.checkRead(o)
			}
		}},
		{"create", false, func(s *swapCase, i int) {
			s.tryClose(s.tryOpen(fmt.Sprintf(`a\new%d`, i), smb2.CreateDispositionCreate, 0, all, shareAll))
		}},
		{"overwrite", false, func(s *swapCase, i int) {
			how := []uint32{smb2.CreateDispositionOverwrite, smb2.CreateDispositionOverwriteIf, smb2.CreateDispositionSupersede}
			s.tryClose(s.tryOpen(`a\x`, how[i%3], 0, all, shareAll))
		}},
		{"mkdir", false, func(s *swapCase, i int) {
			s.tryClose(s.tryOpen(fmt.Sprintf(`a\dir%d`, i), smb2.CreateDispositionCreate, dirOpt, all, shareAll))
		}},
		{"delete file", false, func(s *swapCase, _ int) {
			s.tryClose(s.tryOpen(`a\x`, smb2.CreateDispositionOpenIf, smb2.CreateOptDeleteOnClose, all, shareAll))
		}},
		{"delete folder", false, func(s *swapCase, _ int) {
			s.tryClose(s.tryOpen(`a\sub`, smb2.CreateDispositionOpenIf, dirOpt|smb2.CreateOptDeleteOnClose, all, shareAll))
		}},
		{"rename from", false, func(s *swapCase, _ int) {
			if _, o := s.tryOpen(`a\x`, smb2.CreateDispositionOpenIf, 0, all, shareAll); o != nil {
				s.c.setInfo(s.t, s.sess, o, smb2.FileRenameInformation, buildRenameBuffer("taken", true))
				s.tryClose(0, o)
			}
		}},
		{"rename to", false, func(s *swapCase, i int) {
			if _, o := s.tryOpen("mine", smb2.CreateDispositionOpenIf, 0, all, shareAll); o != nil {
				to := []string{`a\x`, `a\mine`}[i%2]
				s.c.setInfo(s.t, s.sess, o, smb2.FileRenameInformation, buildRenameBuffer(to, i%4 < 2))
				s.tryClose(0, o)
			}
		}},
		{"times", false, func(s *swapCase, _ int) {
			if _, o := s.tryOpen(`a\sub`, smb2.CreateDispositionOpen, dirOpt, all, shareAll); o != nil {
				s.c.setInfo(s.t, s.sess, o, smb2.FileBasicInformationSet, timesBuf(time.Now()))
				s.tryClose(0, o)
			}
		}},
		{"list", false, func(s *swapCase, _ int) {
			_, o := s.tryOpen("a", smb2.CreateDispositionOpen, dirOpt, smb2.AccessGenericRead, shareAll)
			if o == nil {
				return
			}
			st, body := s.send(smb2.CommandQueryDirectory, buildQueryDirBody(o.FileID, smb2.InfoFileNamesInformation, 0, 4096, "*"))
			if st == smb2.StatusSuccess && slices.Contains(decodeNamesInfo(s.t, body[8:]), "outside-only") {
				s.t.Fatal("listed the folder outside")
			}
			s.tryClose(0, o)
		}},
		{"read stream", true, func(s *swapCase, _ int) {
			if _, o := s.tryOpen(`a\x:tag`, smb2.CreateDispositionOpen, 0, smb2.AccessFileReadData, shareAll); o != nil {
				s.checkRead(o)
			}
		}},
		{"write stream", true, func(s *swapCase, i int) {
			name := []string{"tag", fmt.Sprint("new", i)}[i%2]
			if _, o := s.tryOpen(`a\x:`+name, smb2.CreateDispositionOverwriteIf, 0, all, shareAll); o != nil {
				s.send(smb2.CommandWrite, buildWriteBody(o.FileID, 0, []byte("inside")))
				s.tryClose(0, o)
			}
			if names, _ := listXattrNames(fileRef{path: s.outside + "/x"}); len(names) != 1 {
				s.t.Fatalf("the file outside has the streams %v now", names)
			}
			if i%50 == 0 { // or they take up all the room
				s.in.Remove("x")
				s.fill()
			}
		}},
		{"delete stream", true, func(s *swapCase, _ int) {
			s.tryClose(s.tryOpen(`a\x:tag`, smb2.CreateDispositionOpenIf, smb2.CreateOptDeleteOnClose, all, shareAll))
			if _, o := s.tryOpen(`a\x:tag`, smb2.CreateDispositionOpenIf, 0, all, shareAll); o != nil {
				s.c.setInfo(s.t, s.sess, o, smb2.FileDispositionInformation, []byte{1})
				s.tryClose(0, o)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSwapCase(t)
			if tc.streams && !s.streams {
				t.Skip("filesystem does not support user xattrs")
			}
			s.fill()
			stop := make(chan struct{})
			var wg sync.WaitGroup
			wg.Go(func() {
				for {
					select {
					case <-stop:
						return
					default:
						_ = unix.Renameat2(unix.AT_FDCWD, s.dir+"/a", unix.AT_FDCWD, s.dir+"/link", unix.RENAME_EXCHANGE)
					}
				}
			})
			defer func() { close(stop); wg.Wait() }()
			start := time.Now()
			// A slow machine may need longer until a request gets through.
			for i := 0; time.Since(start) < swapTime || s.opened == 0 && time.Since(start) < 50*swapTime; i++ {
				tc.do(s, i)
				s.check()
				if i%50 == 0 {
					s.fill()
				}
			}
			if s.opened == 0 {
				t.Error("no request got through")
			}
		})
	}
}

// swapTime is how long each kind of request is tried.
var swapTime = 300 * time.Millisecond

// fill puts back what the requests may have deleted inside.
func (s *swapCase) fill() {
	_ = s.in.WriteFile("x", []byte("inside"), 0o600)
	_ = s.in.Mkdir("sub", 0o755)
	if s.streams {
		if f, err := s.in.Open("x"); err == nil {
			_ = unix.Fsetxattr(int(f.Fd()), streamXattrName("tag"), []byte("inside"), 0)
			f.Close()
		}
	}
}

// checkRead reads from o and closes it.
func (s *swapCase) checkRead(o *Open) {
	s.t.Helper()
	if _, body := s.send(smb2.CommandRead, buildReadBody(o.FileID, 0, 100)); len(body) > 16 && string(body[16:]) == secret {
		s.t.Fatal("read a file outside the share")
	}
	s.tryClose(0, o)
}

// tryClose takes what tryOpen returns.
func (s *swapCase) tryClose(_ smb2.Status, o *Open) {
	if o != nil {
		s.send(smb2.CommandClose, buildCloseBody(o.FileID))
	}
}

// TestConfine_SwappedForGood does the same without a race: the handles are open
// already when the symlink takes the folder's place.
func TestConfine_SwappedForGood(t *testing.T) {
	s := newSwapCase(t)
	s.fill()
	const all = smb2.AccessGenericAll
	open := func(name string, options uint32) *Open {
		t.Helper()
		st, o := s.tryOpen(name, smb2.CreateDispositionOpen, options, all, shareAll)
		if o == nil {
			t.Fatalf("open %s = %#x", name, uint32(st))
		}
		return o
	}
	file, folder, listed := open(`a\x`, 0), open(`a\sub`, smb2.CreateOptDirectoryFile), open("a", smb2.CreateOptDirectoryFile)
	mine := open("", smb2.CreateOptDirectoryFile)
	var stream *Open
	if s.streams {
		stream = open(`a\x:tag`, 0)
	}
	mustDo(t, os.Rename(s.dir+"/a", s.dir+"/b"))
	mustDo(t, os.Symlink(s.outside, s.dir+"/a"))

	s.c.setInfo(t, s.sess, folder, smb2.FileBasicInformationSet, timesBuf(time.Now()))
	s.c.setInfo(t, s.sess, folder, smb2.FileRenameInformation, buildRenameBuffer("taken", true))
	if st, _ := s.send(smb2.CommandQueryDirectory, buildQueryDirBody(listed.FileID, smb2.InfoFileNamesInformation, 0, 4096, "*")); st == smb2.StatusSuccess {
		t.Error("listed the folder that took the place of the open one")
	}
	for _, o := range []*Open{file, folder} {
		s.c.setInfo(t, s.sess, o, smb2.FileDispositionInformation, []byte{1})
		s.tryClose(0, o)
	}
	if stream != nil {
		s.send(smb2.CommandWrite, buildWriteBody(stream.FileID, 0, []byte("inside")))
		s.checkRead(stream)
	}
	s.check()
	if got := s.c.list(t, s.sess, mine, 0, 4096); !slices.Contains(got, "b") {
		t.Errorf("the share's own folder lists %v", got)
	}
	if !fileExists(t, filepath.Join(s.dir, "b", "x")) {
		t.Error("the file that was moved away is gone")
	}
}

// Links to a place inside the share keep working for everything, absolute ones
// and with a share whose own folder is a symlink too.
func TestConfine_LinksInside(t *testing.T) {
	for _, viaLink := range []bool{false, true} {
		t.Run(fmt.Sprintf("share is a link %v", viaLink), func(t *testing.T) {
			f := newIdxFixture(t)
			if viaLink {
				f.share.Path = filepath.Join(t.TempDir(), "link")
				mustDo(t, os.Symlink(f.dir, f.share.Path))
			}
			c := f.connect(t)
			sess, tree := c.auth(t, 1, "alice", "test123", 0)
			u := &client{c, t, sess, tree}
			mustDo(t, os.MkdirAll(f.dir+"/dir/sub", 0o755))
			mustDo(t, os.WriteFile(f.dir+"/dir/doc", []byte("text"), 0o644))
			mustDo(t, os.Symlink("dir", f.dir+"/rel"))
			mustDo(t, os.Symlink(f.dir+"/dir", f.dir+"/abs"))
			mustDo(t, os.Symlink(f.dir+"/dir/doc", f.dir+"/toDoc"))
			for _, link := range []string{"rel", "abs"} {
				u.close(u.open(link+`\sub`, smb2.CreateDispositionOpen, smb2.CreateOptDirectoryFile))
				u.close(u.open(link+`\new`, smb2.CreateDispositionCreate, 0))
				u.close(u.open(link+`\newdir`, smb2.CreateDispositionCreate, smb2.CreateOptDirectoryFile))
				if !fileExists(t, f.dir+"/dir/new") || !fileExists(t, f.dir+"/dir/newdir") {
					t.Errorf("creating through %s did not work", link)
				}
				o := u.open(link+`\new`, smb2.CreateDispositionOpen, 0)
				c.mustSet(t, sess, o, smb2.FileRenameInformation, buildRenameBuffer(link+`\moved`, false))
				u.close(o)
				if !fileExists(t, f.dir+"/dir/moved") {
					t.Errorf("renaming through %s did not work", link)
				}
				for name, opts := range map[string]uint32{"moved": 0, "newdir": smb2.CreateOptDirectoryFile} {
					u.close(u.open(link+`\`+name, smb2.CreateDispositionOpen, opts|smb2.CreateOptDeleteOnClose))
					if fileExists(t, f.dir+"/dir/"+name) {
						t.Errorf("deleting %s through %s did not work", name, link)
					}
				}
				folder := u.open(link, smb2.CreateDispositionOpen, smb2.CreateOptDirectoryFile)
				if got := c.list(t, sess, folder, 0, 4096); !slices.Equal(got, []string{".", "..", "doc", "sub"}) {
					t.Errorf("%s lists %v", link, got)
				}
				u.close(folder)
			}
			if xattrSupported(t, f.dir+"/dir/doc") {
				o := u.open("toDoc:tag", smb2.CreateDispositionOpenIf, 0)
				c.writeAt(t, sess, o, "mine")
				u.close(o)
				if got, _ := readStreamXattr(f.dir+"/dir/doc", "tag"); string(got) != "mine" {
					t.Errorf("the stream has %q", got)
				}
			}
			o := u.open("toDoc", smb2.CreateDispositionOverwrite, 0)
			u.close(o)
			if b, err := os.ReadFile(f.dir + "/dir/doc"); err != nil || len(b) != 0 {
				t.Errorf("after overwriting through a link the file has %q (%v)", b, err)
			}
		})
	}
}

// A listing shows the Finder Info of a symlink's target, but only from inside.
func TestConfine_ListedLinks(t *testing.T) {
	s := newSwapCase(t)
	if !s.streams {
		t.Skip("filesystem does not support user xattrs")
	}
	var info [finderInfoSize]byte
	copy(info[:], "TEXTmine")
	mustDo(t, os.WriteFile(s.dir+"/doc", nil, 0o644))
	mustDo(t, writeStreamXattr(s.dir+"/doc", afpInfoStreamName, afpInfoWith(info)))
	mustDo(t, writeStreamXattr(s.outside+"/x", afpInfoStreamName, afpInfoWith(info)))
	mustDo(t, os.Symlink("doc", s.dir+"/in"))
	mustDo(t, os.Symlink(s.outside+"/x", s.dir+"/out"))
	s.c.hs.conn.AAPLReadDirAttr = true
	_, o := s.tryOpen("", smb2.CreateDispositionOpen, smb2.CreateOptDirectoryFile, smb2.AccessGenericRead, shareAll)
	for name, want := range map[string]string{"doc": "TEXTmine", "in": "TEXTmine", "out": "\x00\x00\x00\x00\x00\x00\x00\x00"} {
		st, body := s.send(smb2.CommandQueryDirectory,
			buildQueryDirBody(o.FileID, smb2.InfoFileIdBothDirectoryInformation, smb2.QueryDirRestartScans, 4096, name))
		if st != smb2.StatusSuccess {
			t.Fatalf("list %s = %#x", name, uint32(st))
		}
		if got := string(body[8+78:][:8]); got != want {
			t.Errorf("%s has the Finder Info %q, want %q", name, got, want)
		}
	}
}

// Users pass folders that they may enter but not read, and no others.
func TestConfine_FolderRights(t *testing.T) {
	f := newUsersFixture(t)
	for name, mode := range map[string]os.FileMode{"passable/": 0o711, "closed/": 0o700} {
		f.put(name, 0, 0, 0o755)
		f.put(name+"doc", aliceUID, aliceUID, 0o600)
		f.put(name+"sub/", aliceUID, aliceUID, 0o700)
		mustDo(t, os.Chmod(filepath.Join(f.dir, name), mode))
	}
	alice := f.login("alice")
	const all = smb2.AccessGenericAll
	alice.close(alice.open(`passable\doc`, smb2.CreateDispositionOpen, 0))
	alice.close(alice.open(`passable\doc:tag`, smb2.CreateDispositionOpenIf, 0))
	alice.close(alice.open(`passable\sub\new`, smb2.CreateDispositionCreate, 0))
	sub := alice.open(`passable\sub`, smb2.CreateDispositionOpen, smb2.CreateOptDirectoryFile)
	if got := alice.c.list(t, alice.sess, sub, 0, 4096); !slices.Contains(got, "new") {
		t.Errorf("the folder lists %v", got)
	}
	for _, name := range []string{`closed\doc`, `closed\sub`, `closed\new`, `passable\new`} {
		if st, _ := alice.tryOpen(name, smb2.CreateDispositionOpenIf, 0, all, shareAll); st != smb2.StatusAccessDenied {
			t.Errorf("open %s = %#x, want ACCESS_DENIED", name, uint32(st))
		}
	}
}
