package vfs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// eachWay runs a test with the kernel's help and without.
func eachWay(t *testing.T, run func(t *testing.T)) {
	real := refusesLinks
	defer func() { refusesLinks = real }()
	for name, on := range map[string]bool{"kernel": true, "stepwise": false} {
		t.Run(name, func(t *testing.T) {
			if on && !real {
				t.Skip("the kernel cannot refuse symlinks in a whole path")
			}
			refusesLinks = on
			run(t)
		})
	}
}

// entryTree is a share with links of all kinds and a folder outside.
func entryTree(t *testing.T) (root, outside string) {
	t.Helper()
	top, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root, outside = filepath.Join(top, "share"), filepath.Join(top, "outside")
	for _, dir := range []string{root + "/dir/sub", outside} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for path, text := range map[string]string{root + "/file": "top", root + "/dir/file": "inner", outside + "/file": "outside"} {
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		"rel": "dir", "abs": root + "/dir", "relfile": "dir/file", "absfile": root + "/dir/file",
		"dir/up": "../file", "chain": "abs/file", "toroot": root,
		"out": outside, "outfile": "../outside/file", "gone": "nothing", "loop": "loop",
	} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(root, filepath.Join(top, "link")); err != nil {
		t.Fatal(err)
	}
	return root, outside
}

func TestOpenEntry_RefusesSymlinksOnTheWay(t *testing.T) {
	eachWay(t, func(t *testing.T) {
		root, outside := entryTree(t)
		for path, want := range map[string]error{
			"file": nil, "dir/file": nil, "dir/new": nil, "": nil, "out": nil, // the link itself
			"out/file": unix.ELOOP, "rel/file": unix.ELOOP, "rel/sub/x": unix.ELOOP,
			"nothing/x": unix.ENOENT, "file/x": unix.ENOTDIR,
		} {
			e, err := OpenEntry(root, filepath.Join(root, path))
			if !errors.Is(err, want) {
				t.Errorf("OpenEntry(%q) = %v, want %v", path, err, want)
			}
			e.Close()
		}
		for path, want := range map[string]error{
			"file": nil, "dir/file": nil, "out/file": unix.ELOOP, "outfile": unix.ELOOP, "relfile": unix.ELOOP,
			"rel/file": unix.ELOOP, "nothing": unix.ENOENT,
		} {
			f, err := OpenFile(root, filepath.Join(root, path), os.O_RDWR)
			if !errors.Is(err, want) {
				t.Errorf("OpenFile(%q) = %v, want %v", path, err, want)
			}
			f.Close()
		}
		for _, path := range []string{outside + "/file", root + "2", "file", ""} {
			if e, err := OpenEntry(root, path); err == nil {
				e.Close()
				t.Errorf("OpenEntry(%q) works outside the share", path)
			}
			if f, err := OpenFile(root, path, os.O_RDONLY); err == nil {
				f.Close()
				t.Errorf("OpenFile(%q) works outside the share", path)
			}
		}
	})
}

// The operations on an entry act on a symlink with its name, never on the target.
func TestEntry_DoesNotFollow(t *testing.T) {
	eachWay(t, func(t *testing.T) {
		root, outside := entryTree(t)
		e, err := OpenEntry(root, filepath.Join(root, "outfile"))
		if err != nil {
			t.Fatal(err)
		}
		defer e.Close()
		if info, err := e.Lstat(); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Errorf("Lstat = %v, %v", info, err)
		}
		for _, flags := range []int{os.O_RDONLY, os.O_RDWR, os.O_RDWR | os.O_CREATE} {
			if f, err := e.Open(flags, 0o644); !errors.Is(err, unix.ELOOP) {
				f.Close()
				t.Errorf("Open(%#x) = %v", flags, err)
			}
		}
		if err := e.Truncate(); !errors.Is(err, unix.ELOOP) {
			t.Errorf("Truncate = %v", err)
		}
		if err := e.Mkdir(0o755); !errors.Is(err, fs.ErrExist) {
			t.Errorf("Mkdir = %v", err)
		}
		if err := e.Remove(false); err != nil {
			t.Errorf("Remove = %v", err)
		}
		if b, _ := os.ReadFile(outside + "/file"); string(b) != "outside" {
			t.Errorf("the target has %q now", b)
		}
	})
}

// Lookup finds what ResolveSecureNorm says, also if the share's folder is a
// symlink.
func TestLookup_AgreesWithResolve(t *testing.T) {
	eachWay(t, func(t *testing.T) {
		real, _ := entryTree(t)
		for _, root := range []string{real, filepath.Join(filepath.Dir(real), "link")} {
			for _, name := range []string{
				"", "file", `dir\file`, `dir\new`, "new", `nothing\new`, `dir\..\file`, `..\outside\file`, `rel\file`, `abs\sub`,
				`abs\new`, "relfile", "absfile", `dir\up`, "chain", `toroot\dir\file`, "out", `out\file`, `out\new`, "outfile",
				"gone", `gone\x`, "loop",
			} {
				path, wantErr := ResolveSecureNorm(root, name, false)
				e, info, err := Lookup(root, name, false)
				if wantErr != nil {
					if !errors.Is(err, wantErr) {
						t.Errorf("%s: Lookup(%q) = %v, want %v", root, name, err, wantErr)
					}
					continue
				}
				stat := os.Lstat
				if name == "" {
					stat = os.Stat
				}
				want, statErr := stat(path)
				if err != nil || e.Path != path || (info == nil) != (statErr != nil) || statErr == nil && !SameFile(info, want) {
					t.Errorf("%s: Lookup(%q) = %q, %v, %v; want %q, %v", root, name, e.Path, info, err, path, want)
				}
				e.Close()
			}
			for name, want := range map[string]string{
				"rel": "dir", "abs": "dir", "relfile": "dir/file", "absfile": "dir/file", "chain": "dir/file", "toroot": "",
			} {
				e, info, err := FollowLink(root, filepath.Join(root, name))
				if there, _ := os.Stat(filepath.Join(root, want)); err != nil || !SameFile(info, there) || e.Path != filepath.Join(root, want) {
					t.Errorf("%s: FollowLink(%q) = %q, %v", root, name, e.Path, err)
				}
				e.Close()
			}
			for name, want := range map[string]error{"out": ErrTraversal, "outfile": ErrTraversal, "gone": ErrDanglingLink} {
				if _, _, err := FollowLink(root, filepath.Join(root, name)); !errors.Is(err, want) {
					t.Errorf("%s: FollowLink(%q) = %v, want %v", root, name, err, want)
				}
			}
		}
	})
}

// A folder that is missing on the way is found out when the entry is used.
func TestLookup_MissingFolder(t *testing.T) {
	root, _ := entryTree(t)
	e, info, err := Lookup(root, `nothing\new`, false)
	if info != nil || err != nil {
		t.Fatalf("Lookup = %v, %v", info, err)
	}
	defer e.Close()
	_, openErr := e.Open(os.O_RDWR|os.O_CREATE, 0o644)
	for what, err := range map[string]error{"Open": openErr, "Mkdir": e.Mkdir(0o755), "Truncate": e.Truncate()} {
		if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s = %v, want ENOENT", what, err)
		}
	}
}

func TestEntryInfo_IsWhatPackageOSSays(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"file", "dir"} {
		path := filepath.Join(dir, name)
		if name == "dir" {
			if err := os.Mkdir(path, 0o755); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(path, []byte("text"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o750|os.ModeSetgid|os.ModeSticky); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("file", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(dir, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir + "/file", dir + "/dir", dir + "/link", dir + "/fifo", os.DevNull} {
		want, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		got, err := LstatAt(unix.AT_FDCWD, path)
		if err != nil {
			t.Fatal(err)
		}
		if got.Mode() != want.Mode() || got.Size() != want.Size() || !got.ModTime().Equal(want.ModTime()) ||
			got.IsDir() != want.IsDir() || !SameFile(got, want) {
			t.Errorf("%s: %v %v %v, want %v %v %v", path, got.Mode(), got.Size(), got.ModTime(), want.Mode(), want.Size(), want.ModTime())
		}
	}
}
