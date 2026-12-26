//go:build darwin

package parent

import "golang.org/x/sys/unix"

// setTimes sets the access and modification times, in that order. The call for a
// descriptor that x/sys/unix has here, futimes(2), rounds to microseconds.
func setTimes(open *Open, ts []unix.Timespec) error {
	return setTimesByPath(open, ts)
}
