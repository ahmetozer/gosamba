package vfs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Checking a path and using it are two steps, and somebody can put a symlink in
// place of a folder between them. So nothing uses a path from ResolveSecure or
// ResolveLink by name. Such a path has no symlinks left, except for its last name
// if that is what the caller wants to act on. That makes it easy to use safely:
// the system opens it and refuses every symlink on the way. What it opens then is
// where the path says, below the share's folder, and nowhere else.
//
// Only opening files and folders can be done that way. Everything else goes
// through an Entry: a folder opened like this and a name in it, for the system
// calls whose names end in "at".

// Entry is a name in an open folder. The folder stays the same one, whatever
// happens to its path. System calls must not follow Name if it is a symlink.
type Entry struct {
	Dir  int    // descriptor of the folder, good for nothing but finding names in it
	Name string // "." for the share's own folder
	Path string // as given to OpenEntry
}

// closed stands for a folder that is not there. Every use of it fails with ENOENT.
const closed = -1

// OpenEntry opens the folder that holds path. path must come from ResolveSecure or
// ResolveLink for the share at root. It fails with ELOOP if a folder has been
// replaced by a symlink since.
//
// It opens the folder again for each use instead of keeping one descriptor for the
// share. So the kernel checks every time that the calling thread may pass all
// folders on the way, and nothing keeps a disk from being unmounted.
func OpenEntry(root, path string) (Entry, error) {
	root = filepath.Clean(root)
	if !filepath.IsAbs(path) || !below(root, path) {
		return Entry{Dir: closed}, &os.PathError{Op: "open", Path: path, Err: unix.ENOENT}
	}
	dir, name := filepath.Split(path)
	if path == root {
		dir, name = root, "."
	}
	fd, err := withoutLinks(root, filepath.Clean(dir), openFolder)
	if err != nil {
		return Entry{Dir: closed}, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return Entry{Dir: fd, Name: name, Path: path}, nil
}

// OpenFile opens path, which must come from ResolveSecure or ResolveLink for the
// share at root, and fails with ELOOP if any part of it is a symlink. It does not
// create files.
func OpenFile(root, path string, flags int) (*os.File, error) {
	root = filepath.Clean(root)
	if !filepath.IsAbs(path) || !below(root, path) {
		return nil, &os.PathError{Op: "open", Path: path, Err: unix.ENOENT}
	}
	fd, err := withoutLinks(root, path, func(path string) (int, error) { return openNoLinks(path, flags) })
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// withoutLinks calls open with path, and if that meets a symlink again with the
// real path of root, which the administrator may have made a symlink.
func withoutLinks(root, path string, open func(string) (int, error)) (int, error) {
	fd, err := open(path)
	if err == unix.ELOOP {
		if real := RealPath(root, path); real != path {
			return open(real)
		}
	}
	return fd, err
}

// below reports whether path is root or lies beneath it. Both must be cleaned.
func below(root, path string) bool {
	return path == root || strings.HasPrefix(path, strings.TrimSuffix(root, "/")+"/")
}

// Close closes the folder.
func (e Entry) Close() {
	if e.Dir != closed {
		unix.Close(e.Dir)
	}
}

// do runs a system call on the entry and makes a proper error of its errno.
func (e Entry) do(op string, call func() error) error {
	err := error(unix.ENOENT)
	if e.Dir != closed {
		err = uninterrupted(call)
	}
	if err != nil {
		return &os.PathError{Op: op, Path: e.Path, Err: err}
	}
	return nil
}

// Lstat describes the entry, also if it is a symlink.
func (e Entry) Lstat() (os.FileInfo, error) {
	var info os.FileInfo
	err := e.do("lstat", func() (err error) {
		info, err = LstatAt(e.Dir, e.Name)
		return err
	})
	return info, err
}

// LstatAt describes a name in an open folder.
func LstatAt(dir int, name string) (os.FileInfo, error) {
	var st unix.Stat_t
	err := uninterrupted(func() error { return unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW) })
	if err != nil {
		return nil, err
	}
	return newEntryInfo(name, &st), nil
}

// Open opens the entry like os.OpenFile, but fails with ELOOP for a symlink.
func (e Entry) Open(flags int, perm os.FileMode) (*os.File, error) {
	var fd int
	err := e.do("open", func() (err error) {
		fd, err = openAt(e.Dir, e.Name, flags|unix.O_NOFOLLOW, uint32(perm.Perm()))
		return err
	})
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), e.Path), nil
}

// Truncate empties the file.
func (e Entry) Truncate() error {
	// O_NONBLOCK is for a FIFO that has taken the file's place.
	f, err := e.Open(os.O_WRONLY|os.O_TRUNC|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	return f.Close()
}

// Mkdir creates a folder.
func (e Entry) Mkdir(perm os.FileMode) error {
	return e.do("mkdir", func() error { return unix.Mkdirat(e.Dir, e.Name, uint32(perm.Perm())) })
}

// Remove deletes the file, the symlink or the empty folder.
func (e Entry) Remove(isDir bool) error {
	flags := 0
	if isDir {
		flags = unix.AT_REMOVEDIR
	}
	return e.do("remove", func() error { return unix.Unlinkat(e.Dir, e.Name, flags) })
}

// Rename moves the entry to another one, which it replaces.
func (e Entry) Rename(to Entry) error {
	return e.do("rename", func() error { return unix.Renameat(e.Dir, e.Name, to.Dir, to.Name) })
}

func openAt(dir int, name string, flags int, perm uint32) (fd int, err error) {
	err = uninterrupted(func() error {
		fd, err = unix.Openat(dir, name, flags|unix.O_CLOEXEC, perm)
		return err
	})
	if err != nil {
		return closed, err
	}
	return fd, nil
}

// openStepwise opens an absolute path one folder after the other, each from the
// descriptor of the one before, for systems that cannot refuse symlinks in the
// whole path. The last part is opened with flags.
func openStepwise(path string, flags int) (int, error) {
	dir, err := openAt(unix.AT_FDCWD, "/", folderFlags, 0)
	if err != nil {
		return closed, err
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for i, part := range parts {
		if part == "" { // path is "/"
			part = "."
		}
		how := folderFlags
		if i == len(parts)-1 {
			how = flags
		}
		fd, err := openAt(dir, part, how|unix.O_NOFOLLOW, 0)
		if err == unix.ENOTDIR {
			// With O_DIRECTORY that is also the error for a symlink.
			if info, serr := LstatAt(dir, part); serr == nil && info.Mode()&os.ModeSymlink != 0 {
				err = unix.ELOOP
			}
		}
		unix.Close(dir)
		if err != nil {
			return closed, err
		}
		dir = fd
	}
	return dir, nil
}

// uninterrupted repeats a system call that a signal interrupted, as package os
// does.
func uninterrupted(call func() error) error {
	for {
		if err := call(); err != unix.EINTR {
			return err
		}
	}
}

// SameFile is os.SameFile, which knows only what package os returned.
func SameFile(a, b os.FileInfo) bool {
	if a == nil || b == nil {
		return false
	}
	x, ok := a.Sys().(*syscall.Stat_t)
	y, ok2 := b.Sys().(*syscall.Stat_t)
	return ok && ok2 && x.Dev == y.Dev && x.Ino == y.Ino
}

// entryInfo is the os.FileInfo of an entry. Package os makes one only for a path
// or an open file.
type entryInfo struct {
	name string
	mode fs.FileMode
	sys  syscall.Stat_t
}

func newEntryInfo(name string, st *unix.Stat_t) *entryInfo {
	e := &entryInfo{name: name, mode: fs.FileMode(st.Mode & 0o777), sys: sysStat(st)}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		e.mode |= fs.ModeDir
	case unix.S_IFLNK:
		e.mode |= fs.ModeSymlink
	case unix.S_IFIFO:
		e.mode |= fs.ModeNamedPipe
	case unix.S_IFSOCK:
		e.mode |= fs.ModeSocket
	case unix.S_IFBLK:
		e.mode |= fs.ModeDevice
	case unix.S_IFCHR:
		e.mode |= fs.ModeDevice | fs.ModeCharDevice
	}
	if st.Mode&unix.S_ISUID != 0 {
		e.mode |= fs.ModeSetuid
	}
	if st.Mode&unix.S_ISGID != 0 {
		e.mode |= fs.ModeSetgid
	}
	if st.Mode&unix.S_ISVTX != 0 {
		e.mode |= fs.ModeSticky
	}
	return e
}

func (e *entryInfo) Name() string       { return e.name }
func (e *entryInfo) Size() int64        { return e.sys.Size }
func (e *entryInfo) Mode() fs.FileMode  { return e.mode }
func (e *entryInfo) ModTime() time.Time { return modTime(&e.sys) }
func (e *entryInfo) IsDir() bool        { return e.mode.IsDir() }
func (e *entryInfo) Sys() any           { return &e.sys }

// Lookup finds what a client-chosen name leads to, and opens the folder that holds
// it. The path of the entry is the one ResolveSecureNorm gives. info is nil if
// nothing has the name; the entry is still good for creating it, or if a folder on
// the way is missing too, fails with ENOENT. The caller closes the entry.
//
// Usually no symlink is involved, and then opening the folder has proven that
// already. Only otherwise the parts of the path are looked at one by one.
func Lookup(root, smbPath string, foldCase bool) (e Entry, info os.FileInfo, err error) {
	lexical, err := Resolve(root, smbPath)
	if err != nil {
		return Entry{Dir: closed}, nil, err
	}
	if e, err = OpenEntry(root, lexical); err == nil {
		info, err = e.Lstat()
		if errors.Is(err, fs.ErrNotExist) && e.Name != "." {
			name, ok := ResolveNorm(filepath.Dir(lexical), e.Name, foldCase)
			if !ok {
				return e, nil, nil
			}
			e.Name, e.Path = name, filepath.Join(filepath.Dir(lexical), name)
			info, err = e.Lstat()
		}
		if err == nil && info.Mode()&os.ModeSymlink == 0 {
			return e, info, nil
		}
		e.Close()
	}

	path, err := ResolveSecureNorm(root, smbPath, foldCase)
	if err != nil {
		return Entry{Dir: closed}, nil, err
	}
	if e, err = OpenEntry(root, path); err == nil {
		if info, err = e.Lstat(); err == nil {
			return e, info, nil
		}
	}
	if errors.Is(err, fs.ErrNotExist) {
		e.Path = path
		return e, nil, nil
	}
	e.Close()
	return Entry{Dir: closed}, nil, err
}

// FollowLink finds what a symlink from Lookup leads to. It fails like ResolveLink,
// and the caller closes the entry.
func FollowLink(root, path string) (Entry, os.FileInfo, error) {
	root = filepath.Clean(root)
	target, err := ResolveLink(root, path)
	if err != nil {
		return Entry{Dir: closed}, nil, err
	}
	if !below(root, target) { // root is a symlink itself
		if real, err := filepath.EvalSymlinks(root); err == nil && below(real, target) {
			target = filepath.Join(root, target[len(real):])
		}
	}
	e, err := OpenEntry(root, target)
	if err != nil {
		return e, nil, err
	}
	info, err := e.Lstat()
	if err != nil {
		e.Close()
		return Entry{Dir: closed}, nil, err
	}
	return e, info, nil
}

// RealPath returns path, which is below root, without symlinks in root.
func RealPath(root, path string) string {
	root = filepath.Clean(root)
	if real, err := filepath.EvalSymlinks(root); err == nil && real != root && below(root, path) {
		return filepath.Join(real, path[len(root):])
	}
	return path
}
