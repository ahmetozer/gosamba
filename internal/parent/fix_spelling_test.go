package parent

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ahmetozer/gosamba/internal/smb2"
)

// spellingFixture is a share with the file dir/sub/file and one connection.
func spellingFixture(t *testing.T) (*idxFixture, *idxConn, *Session, *Tree) {
	t.Helper()
	f := newIdxFixture(t)
	if err := os.MkdirAll(filepath.Join(f.dir, "dir", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeText(t, filepath.Join(f.dir, "dir", "sub", "file"), "mine")
	c := f.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	return f, c, sess, tree
}

func writeText(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (c *idxConn) renameTo(t *testing.T, sess *Session, tree *Tree, from, to string) {
	t.Helper()
	o := c.createWith(t, sess, tree, from, smb2.CreateDispositionOpen, 0)
	c.mustSet(t, sess, o, smb2.FileRenameInformation, buildRenameBuffer(to, true))
	c.mustClose(t, sess, o)
}

func (c *idxConn) deleteThrough(t *testing.T, sess *Session, o *Open) {
	t.Helper()
	c.mustSet(t, sess, o, smb2.FileDispositionInformation, []byte{1})
	c.mustClose(t, sess, o)
}

// foldingDir skips the test unless the filesystem ignores letter case, as that of
// a Mac does. On Linux, point TMPDIR to an ext4 folder with chattr +F.
func foldingDir(t *testing.T, dir string) {
	t.Helper()
	writeText(t, filepath.Join(dir, "probe"), "")
	if _, err := os.Lstat(filepath.Join(dir, "PROBE")); err != nil {
		t.Skip("the filesystem tells letter case apart")
	}
}

func TestSpelling_LinkedParentFolder(t *testing.T) {
	for _, what := range []string{"file", "folder", "link away"} {
		t.Run(what, func(t *testing.T) {
			f, c, sess, tree := spellingFixture(t)
			link := filepath.Join(f.dir, "link")
			if err := os.Symlink("dir", link); err != nil {
				t.Fatal(err)
			}
			file := c.createWith(t, sess, tree, `link\sub\file`, smb2.CreateDispositionOpen, 0)
			sub := c.createWith(t, sess, tree, `link\sub`, smb2.CreateDispositionOpen, 0)
			fresh := c.createWith(t, sess, tree, `link\sub\new`, smb2.CreateDispositionCreate, 0)
			moved := filepath.Join(f.dir, "dir", "sub", "file")
			switch what {
			case "file":
				c.renameTo(t, sess, tree, `dir\sub\file`, `dir\sub\other`)
				moved = filepath.Join(f.dir, "dir", "sub", "other")
				writeText(t, filepath.Join(f.dir, "dir", "sub", "file"), decoyText)
			case "folder":
				c.renameTo(t, sess, tree, "dir", "dir2")
				moved = filepath.Join(f.dir, "dir2", "sub", "file")
				if err := os.MkdirAll(filepath.Join(f.dir, "dir", "sub"), 0o755); err != nil {
					t.Fatal(err)
				}
				writeText(t, filepath.Join(f.dir, "dir", "sub", "file"), decoyText)
			case "link away":
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
			}
			c.mustQuery(t, sess, sub, smb2.FileBasicInformation)
			c.deleteThrough(t, sess, file)
			c.deleteThrough(t, sess, fresh)
			if fileExists(t, moved) || fileExists(t, filepath.Join(filepath.Dir(moved), "new")) {
				t.Error("a file survived its delete")
			}
			if what != "link away" {
				if data, _ := os.ReadFile(filepath.Join(f.dir, "dir", "sub", "file")); string(data) != decoyText {
					t.Errorf("the newer file holds %q", data)
				}
			}
		})
	}
}

// The folder that contains a link must be in the share as well as what the link
// leads to: a delete acts on the link.
func TestSpelling_LinkOutsideThatLeadsBack(t *testing.T) {
	f, c, sess, tree := spellingFixture(t)
	outside := t.TempDir()
	back := filepath.Join(outside, "back")
	if err := os.Symlink(filepath.Join(f.dir, "dir"), back); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(f.dir, "out")); err != nil {
		t.Fatal(err)
	}
	if st := c.tryCreate(t, sess, tree, `out\back`); st != smb2.StatusAccessDenied {
		t.Errorf("CREATE = %#x, want ACCESS_DENIED", uint32(st))
	}
}

func TestSpelling_SharesWithDifferentPaths(t *testing.T) {
	f, c, sess, tree := spellingFixture(t)
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(f.dir, alias); err != nil {
		t.Fatal(err)
	}
	share := f.share
	share.Path = alias
	other := sess.AddTree(share)
	o := c.createWith(t, sess, other, `dir\sub\file`, smb2.CreateDispositionOpen, 0)
	c.renameTo(t, sess, tree, "dir", "dir2")
	c.deleteThrough(t, sess, o)
	if fileExists(t, filepath.Join(f.dir, "dir2", "sub", "file")) {
		t.Error("the file survived its delete")
	}
}

func TestSpelling_OtherLetterCase(t *testing.T) {
	for _, renamed := range []string{`dir\sub\file`, `DIR\SUB\FILE`, `dir`, `Dir\Sub`} {
		t.Run(renamed, func(t *testing.T) {
			f, c, sess, tree := spellingFixture(t)
			foldingDir(t, f.dir)
			file := c.createWith(t, sess, tree, `DIR\Sub\FILE`, smb2.CreateDispositionOpen, 0)
			sub := c.createWith(t, sess, tree, `dir\SUB`, smb2.CreateDispositionOpen, 0)
			to := map[string]string{`dir`: "moved", `Dir\Sub`: `dir\moved`}[renamed]
			if to == "" {
				to = `dir\sub\moved`
			}
			c.renameTo(t, sess, tree, renamed, to)
			if err := os.MkdirAll(filepath.Join(f.dir, "dir", "sub"), 0o755); err != nil {
				t.Fatal(err)
			}
			decoy := filepath.Join(f.dir, "dir", "sub", "file")
			writeText(t, decoy, decoyText)
			if to != `dir\sub\moved` {
				if got := c.list(t, sess, sub, 0, 4096); len(got) != 3 || got[2] != "file" {
					t.Errorf("listing = %q", got)
				}
			}
			c.deleteThrough(t, sess, file)
			if data, _ := os.ReadFile(decoy); string(data) != decoyText {
				t.Errorf("the newer file holds %q", data)
			}
			left := 0
			_ = filepath.WalkDir(f.dir, func(_ string, e os.DirEntry, _ error) error {
				if e.Type().IsRegular() && e.Name() != "probe" {
					left++
				}
				return nil
			})
			if left != 1 {
				t.Errorf("%d files are left, want the newer one", left)
			}
		})
	}
}

func TestSpelling_OtherUnicodeForm(t *testing.T) {
	const nfc, nfd = "\u00e9t\u00e9", "e\u0301te\u0301"
	f, c, sess, tree := spellingFixture(t)
	writeText(t, filepath.Join(f.dir, nfd), "mine")
	o := c.createWith(t, sess, tree, nfc, smb2.CreateDispositionOpen, 0)
	c.renameTo(t, sess, tree, nfd, "moved")
	c.deleteThrough(t, sess, o)
	if fileExists(t, filepath.Join(f.dir, "moved")) {
		t.Error("the file survived its delete")
	}
}

// Changing only the letter case leaves every spelling valid.
func TestSpelling_CaseOnlyRename(t *testing.T) {
	f, c, sess, tree := spellingFixture(t)
	foldingDir(t, f.dir)
	o := c.createWith(t, sess, tree, "DIR", smb2.CreateDispositionOpen, 0)
	c.renameTo(t, sess, tree, "dir", "Dir")
	c.mustQuery(t, sess, o, smb2.FileBasicInformation)
	c.renameTo(t, sess, tree, "diR", "moved")
	c.mustQuery(t, sess, o, smb2.FileBasicInformation)
}

// Names of the same inode that differ in letter case only are different files to
// a rename.
func TestSpelling_HardLinkStays(t *testing.T) {
	f, c, sess, tree := spellingFixture(t)
	one, two := filepath.Join(f.dir, "one"), filepath.Join(f.dir, "ONE")
	writeText(t, one, "mine")
	if err := os.Link(one, two); err != nil {
		t.Skip(err)
	}
	o := c.createWith(t, sess, tree, "ONE", smb2.CreateDispositionOpen, 0)
	c.renameTo(t, sess, tree, "one", "moved")
	if got := o.path(); got != two {
		t.Errorf("path = %q, want %q", got, two)
	}
	c.deleteThrough(t, sess, o)
	if fileExists(t, two) || !fileExists(t, filepath.Join(f.dir, "moved")) {
		t.Error("the delete took the wrong name")
	}
}

func TestSpellingOf(t *testing.T) {
	for _, c := range []struct{ path, name, want string }{
		{"/s/dir", "/s/dir", "/s/dir"},
		{"/s/DIR/x", "/s/dir", "/s/DIR"},
		{"/s/dirt", "/s/dir", ""},
		{"/s/di", "/s/dir", ""},
		{"/s/d[r", "/s/d{r", ""},
		{"/s/e\u0301/x", "/s/\u00e9", "/s/e\u0301"},
		{"/s/\u00e9/x", "/s/e\u0301", "/s/\u00e9"},
		{"/s/\u00e9/x/y", "/s/e\u0301/X", "/s/\u00e9/x"},
		{"/s/f", "/s/\u00e9", "/s/f"}, // possible; the filesystem tells
		{"/s/\u212a", "/s/k", "/s/\u212a"},
		{"/s/e\u0301/x", "/s/e", "/s/e\u0301"},
		{"/s", "/s/\u00e9", ""},
		{"/s/\u00e91", "/s/\u00e92", ""},
		{"/s/\u00e9A", "/s/e\u0301a", "/s/\u00e9A"},
		{"/s/STRASSE", "/s/stra\u00dfe", "/s/STRASSE"},
	} {
		if got := spellingOf(c.path, c.name); got != c.want {
			t.Errorf("spellingOf(%q, %q) = %q, want %q", c.path, c.name, got, c.want)
		}
	}
}

// A rename holds up every other delete and rename on the filesystem.
func BenchmarkRename_ManyHandles(b *testing.B) {
	for _, name := range []string{"band%d", "B\u00e4nd%d"} {
		b.Run(name, func(b *testing.B) {
			dir := b.TempDir()
			for i := range 10_000 {
				o := &Open{Path: filepath.Join(dir, "Backup.sparsebundle", "bands", fmt.Sprintf(name, i))}
				trackName(o)
				defer untrackName(o)
			}
			bands := filepath.Join(dir, "Backup.sparsebundle", "bands")
			if err := os.MkdirAll(bands, 0o755); err != nil {
				b.Fatal(err)
			}
			from, to := filepath.Join(bands, fmt.Sprintf(name, -1)), filepath.Join(bands, "x")
			if err := os.WriteFile(from, nil, 0o644); err != nil {
				b.Fatal(err)
			}
			f, err := os.Open(from)
			if err != nil {
				b.Fatal(err)
			}
			defer f.Close()
			o := &Open{Path: from, File: f}
			for b.Loop() {
				if err := o.rename(to, true); err != nil {
					b.Fatal(err)
				}
				from, to = to, from
			}
		})
	}
}

// The same on a filesystem that tells letter case apart, by pretending that it
// does not where the rename asks.
func TestSpelling_SimulatedFolding(t *testing.T) {
	f, c, sess, tree := spellingFixture(t)
	real := lstatSpelling
	defer func() { lstatSpelling = real }()
	lstatSpelling = func(path string) (os.FileInfo, error) {
		rel, err := filepath.Rel(f.dir, path)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(rel, "OTHER") { // a folder that exists beside the other one
			return os.Lstat(f.dir)
		}
		return os.Lstat(filepath.Join(f.dir, strings.ToLower(rel)))
	}
	track := func(path, link string) *Open {
		o := &Open{Path: filepath.Join(f.dir, path)}
		if link != "" {
			o.LinkPath = filepath.Join(f.dir, link)
		}
		trackName(o)
		t.Cleanup(func() { untrackName(o) })
		return o
	}
	if err := os.Mkdir(filepath.Join(f.dir, "other"), 0o755); err != nil {
		t.Fatal(err)
	}
	same, below, link := track("DIR", ""), track("Dir/Sub/FILE", ""), track("x", "DIR/Link")
	longer, beside := track("DIRT", ""), track("OTHER/file", "")
	c.renameTo(t, sess, tree, "dir", "moved")
	c.renameTo(t, sess, tree, "other", "gone")
	for _, w := range []struct{ got, want string }{
		{same.Path, "moved"}, {below.Path, "moved/Sub/FILE"}, {link.LinkPath, "moved/Link"}, {link.Path, "x"},
		{longer.Path, "DIRT"}, {beside.Path, "OTHER/file"},
	} {
		if w.got != filepath.Join(f.dir, w.want) {
			t.Errorf("path = %q, want %q", w.got, w.want)
		}
	}
}

func (c *idxConn) tryCreate(t *testing.T, sess *Session, tree *Tree, name string) smb2.Status {
	t.Helper()
	var out bytes.Buffer
	c.hs.disp.handleCreate(&out, smb2.Header{Command: smb2.CommandCreate, SessionID: sess.ID, TreeID: tree.ID},
		buildCreateBodyShare(name, smb2.CreateDispositionOpen, 0, smb2.AccessGenericAll, shareAll, nil), sess)
	return frameStatus(t, &out)
}
