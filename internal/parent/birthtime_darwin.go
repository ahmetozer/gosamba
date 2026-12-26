//go:build darwin

package parent

import (
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// birthTime returns the file's creation time via lstat(2) st_birthtimespec,
// which APFS and HFS+ populate natively. golang.org/x/sys/unix exposes the
// field as Stat_t.Btim (a unix.Timespec) on darwin.
func birthTime(path string) (time.Time, bool) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return time.Time{}, false
	}
	return statBirth(&st)
}

// birthTimeOf is birthTime for an open file.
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
