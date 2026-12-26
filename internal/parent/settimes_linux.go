//go:build linux

package parent

import (
	"unsafe"

	"golang.org/x/sys/unix"
)

// setTimes sets the access and modification times, in that order. utimensat(2)
// without a path works on the descriptor itself, which is what futimens(3) does.
func setTimes(open *Open, ts []unix.Timespec) error {
	if open.File == nil {
		return setTimesByPath(open, ts)
	}
	_, _, errno := unix.Syscall6(unix.SYS_UTIMENSAT, open.File.Fd(), 0, uintptr(unsafe.Pointer(&ts[0])), 0, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
