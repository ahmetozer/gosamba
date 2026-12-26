//go:build linux

package parent

import "golang.org/x/sys/unix"

// renameNoReplace renames from to to and fails with EEXIST if to exists. The
// kernel does both in one step where the filesystem can. Not every filesystem
// and kernel can, and some container runtimes answer EPERM for it.
func renameNoReplace(from, to string) error {
	err := unix.Renameat2(unix.AT_FDCWD, from, unix.AT_FDCWD, to, unix.RENAME_NOREPLACE)
	switch err {
	case unix.EINVAL, unix.ENOSYS, unix.EPERM:
		return checkedRename(from, to)
	}
	return err
}
