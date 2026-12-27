//go:build linux

package parent

import (
	"golang.org/x/sys/unix"

	"github.com/ahmetozer/gosamba/internal/vfs"
)

// renameNoReplace renames from to to and fails with EEXIST if to exists. The
// kernel does both in one step where the filesystem can. Not every filesystem
// and kernel can, and some container runtimes answer EPERM for it.
func renameNoReplace(from, to vfs.Entry) error {
	err := unix.Renameat2(from.Dir, from.Name, to.Dir, to.Name, unix.RENAME_NOREPLACE)
	switch err {
	case unix.EINVAL, unix.ENOSYS, unix.EPERM:
		return checkedRename(from, to)
	}
	return err
}
