//go:build linux

package parent

import (
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// readBirthTime returns the birth time (btime) of name in the folder dir, or of the
// symlink itself like the lstat it is used next to, using statx(2)
// with STATX_BTIME. It returns (btime, true) when the filesystem reports a
// valid birth time, and (zero, false) when btime is unavailable (older kernels,
// tmpfs, or filesystems that don't populate stx_btime).
func readBirthTime(dir int, name string) (time.Time, bool) {
	return statxBirth(dir, name, unix.AT_SYMLINK_NOFOLLOW)
}

// birthTimeOf is readBirthTime for an open file.
func birthTimeOf(f *os.File) (time.Time, bool) {
	return statxBirth(int(f.Fd()), "", unix.AT_EMPTY_PATH)
}

func statxBirth(dirfd int, path string, flags int) (time.Time, bool) {
	var stx unix.Statx_t
	err := unix.Statx(dirfd, path, unix.AT_STATX_SYNC_AS_STAT|flags, unix.STATX_BTIME, &stx)
	if err != nil {
		return time.Time{}, false
	}
	// Check that the kernel actually returned a valid btime (mask bit set).
	if stx.Mask&unix.STATX_BTIME == 0 {
		return time.Time{}, false
	}
	// stx.Btime.Sec == 0 means the FS didn't fill it in (tmpfs, etc.)
	if stx.Btime.Sec == 0 && stx.Btime.Nsec == 0 {
		return time.Time{}, false
	}
	t := time.Unix(stx.Btime.Sec, int64(stx.Btime.Nsec)).UTC()
	return t, true
}

// birthMovesBack says that the system moves the birth time back to a modification
// time before it. Here it never changes.
var birthMovesBack = false
