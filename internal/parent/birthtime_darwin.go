//go:build darwin

package parent

import (
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// readBirthTime returns the creation time of name in the folder dir via st_birthtimespec,
// which APFS and HFS+ populate natively. golang.org/x/sys/unix exposes the
// field as Stat_t.Btim (a unix.Timespec) on darwin.
func readBirthTime(dir int, name string) (time.Time, bool) {
	var st unix.Stat_t
	if err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return time.Time{}, false
	}
	return statBirth(&st)
}

// birthTimeOf is readBirthTime for an open file.
func birthTimeOf(f *os.File) (time.Time, bool) {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return time.Time{}, false
	}
	return statBirth(&st)
}

func statBirth(st *unix.Stat_t) (time.Time, bool) {
	bt := st.Btim
	if bt.Sec == 0 && bt.Nsec == 0 {
		return time.Time{}, false
	}
	return time.Unix(bt.Sec, bt.Nsec).UTC(), true
}

// birthMovesBack says that the system moves the birth time back to a modification
// time before it, so that nothing was changed before it was created.
var birthMovesBack = true
