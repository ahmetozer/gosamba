package vfs

import (
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// folderFlags open a folder to find names in it. That needs no right to read it.
const folderFlags = unix.O_PATH | unix.O_DIRECTORY

// refusesLinks reports whether the kernel can open a path and refuse symlinks in
// all of it. Kernels before 5.6 cannot, and container runtimes may forbid it with
// all kinds of errors.
var refusesLinks = func() bool {
	fd, err := openNoSymlinks("/", folderFlags)
	if err == nil {
		unix.Close(fd)
	}
	return err == nil
}()

func openFolder(path string) (int, error) { return openNoLinks(path, folderFlags) }

func openNoLinks(path string, flags int) (int, error) {
	if refusesLinks {
		return openNoSymlinks(path, flags)
	}
	return openStepwise(path, flags)
}

func openNoSymlinks(path string, flags int) (fd int, err error) {
	how := unix.OpenHow{Flags: uint64(flags | unix.O_CLOEXEC), Resolve: unix.RESOLVE_NO_SYMLINKS}
	if flags&unix.O_PATH == 0 {
		how.Flags |= unix.O_LARGEFILE // for 32-bit systems; openat adds it by itself
	}
	err = uninterrupted(func() error {
		fd, err = unix.Openat2(unix.AT_FDCWD, path, &how)
		return err
	})
	if err != nil {
		return closed, err
	}
	return fd, nil
}

// hasProc reports whether /proc leads to the descriptors of this process.
var hasProc = func() bool {
	fd, err := openAt(unix.AT_FDCWD, "/", folderFlags, 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	here, err := LstatAt(fd, ".")
	if err != nil {
		return false
	}
	there, err := LstatAt(unix.AT_FDCWD, procFolder(fd)+".")
	return err == nil && SameFile(here, there)
}()

func procFolder(dir int) string { return "/proc/self/fd/" + strconv.Itoa(dir) + "/" }

// FolderPath returns a path with a slash at the end that leads to the open folder
// itself, for system calls that take no descriptor of a folder. ok is false if
// there is none.
func FolderPath(dir int) (path string, ok bool) {
	if dir == closed || !hasProc {
		return "", false
	}
	return procFolder(dir), true
}

func sysStat(st *unix.Stat_t) syscall.Stat_t {
	return syscall.Stat_t{
		Dev: st.Dev, Ino: st.Ino, Mode: st.Mode, Nlink: st.Nlink, Uid: st.Uid, Gid: st.Gid, Rdev: st.Rdev,
		Size: st.Size, Blksize: st.Blksize, Blocks: st.Blocks,
		Atim: syscall.Timespec(st.Atim), Mtim: syscall.Timespec(st.Mtim), Ctim: syscall.Timespec(st.Ctim),
	}
}

func modTime(st *syscall.Stat_t) time.Time { return time.Unix(st.Mtim.Unix()) }
