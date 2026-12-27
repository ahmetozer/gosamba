package vfs

import (
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// folderFlags open a folder to find names in it.
const folderFlags = unix.O_RDONLY | unix.O_DIRECTORY

// oSearch is O_SEARCH, which needs the right to pass the folder, but not to read
// it. Package unix does not have it.
const oSearch = 0x40000000 | unix.O_DIRECTORY

// refusesLinks reports whether the kernel knows O_NOFOLLOW_ANY. One that does not
// ignores it. /etc is a symlink on every macOS.
var refusesLinks = func() bool {
	fd, err := openAt(unix.AT_FDCWD, "/etc/.", folderFlags|unix.O_NOFOLLOW_ANY, 0)
	if err == nil {
		unix.Close(fd)
	}
	return err == unix.ELOOP
}()

func openFolder(path string) (int, error) {
	fd, err := openNoLinks(path, folderFlags)
	if err == unix.EACCES {
		// A folder that the user may pass but not read.
		fd, err = openNoLinks(path, oSearch)
	}
	return fd, err
}

func openNoLinks(path string, flags int) (int, error) {
	if refusesLinks {
		return openAt(unix.AT_FDCWD, path, flags|unix.O_NOFOLLOW_ANY, 0)
	}
	return openStepwise(path, flags)
}

// FolderPath would return a path to an open folder. macOS has none.
func FolderPath(int) (path string, ok bool) { return "", false }

func sysStat(st *unix.Stat_t) syscall.Stat_t {
	return syscall.Stat_t{
		Dev: st.Dev, Ino: st.Ino, Mode: st.Mode, Nlink: st.Nlink, Uid: st.Uid, Gid: st.Gid, Rdev: st.Rdev,
		Size: st.Size, Blksize: st.Blksize, Blocks: st.Blocks, Flags: st.Flags, Gen: st.Gen,
		Atimespec: syscall.Timespec(st.Atim), Mtimespec: syscall.Timespec(st.Mtim),
		Ctimespec: syscall.Timespec(st.Ctim), Birthtimespec: syscall.Timespec(st.Btim),
	}
}

func modTime(st *syscall.Stat_t) time.Time { return time.Unix(st.Mtimespec.Unix()) }
