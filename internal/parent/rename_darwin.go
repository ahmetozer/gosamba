//go:build darwin

package parent

import "golang.org/x/sys/unix"

// renameNoReplace renames from to to and fails with EEXIST if to exists. The
// kernel does both in one step where the filesystem can, as APFS and HFS+ do.
func renameNoReplace(from, to string) error {
	err := unix.RenamexNp(from, to, unix.RENAME_EXCL)
	switch err {
	case unix.EINVAL, unix.ENOTSUP:
		return checkedRename(from, to)
	}
	return err
}
