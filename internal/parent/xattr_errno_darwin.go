//go:build darwin

package parent

import (
	"errors"

	"golang.org/x/sys/unix"
)

// isXattrNotFound reports whether err means "attribute does not exist".
// macOS uses ENOATTR; ENODATA is accepted too for safety.
func isXattrNotFound(err error) bool {
	return errors.Is(err, unix.ENOATTR) || errors.Is(err, unix.ENODATA)
}

// maxStreamSize bounds a named stream. macOS stores attributes of many megabytes,
// such as large resource forks.
const maxStreamSize = 64 << 20

// streamLockCount is one because streams can be that large.
const streamLockCount = 1
