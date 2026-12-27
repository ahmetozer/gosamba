//go:build linux

package parent

import (
	"errors"

	"golang.org/x/sys/unix"
)

// isXattrNotFound reports whether err means "attribute does not exist".
// Linux uses ENODATA (ENOATTR is an alias for it and not exported by x/sys/unix).
func isXattrNotFound(err error) bool { return errors.Is(err, unix.ENODATA) }

// maxStreamSize is the most that Linux stores in one extended attribute
// (XATTR_SIZE_MAX). Many filesystems take less, ext4 about 4 KiB for all
// attributes of a file together, and refuse the WRITE that goes beyond.
const maxStreamSize = 64 << 10

const streamLockCount = 64
