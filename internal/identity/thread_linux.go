package identity

import (
	"errors"
	"fmt"
	"slices"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The functions of the syscall and unix packages change all threads, so the
// calls are made directly. Only the effective ids change. The kernel then takes
// all of root's capabilities out of effect, not only those for files, and gives
// them back on the return to root. The real and saved ids stay root's, which
// allows that return and keeps the user from sending signals to the server.

const unchanged = ^uintptr(0)

func setUID(uid uint32) error {
	return errnoErr(unix.RawSyscall(sysSetresuid, unchanged, uintptr(uid), unchanged))
}

func setGID(gid uint32) error {
	return errnoErr(unix.RawSyscall(sysSetresgid, unchanged, uintptr(gid), unchanged))
}

func setGroups(groups []uint32) error {
	return errnoErr(unix.RawSyscall(sysSetgroups, uintptr(len(groups)), uintptr(unsafe.Pointer(unsafe.SliceData(groups))), 0))
}

func errnoErr(_, _ uintptr, errno unix.Errno) error {
	if errno != 0 {
		return errno
	}
	return nil
}

// effective returns the ids that the calling thread acts with.
func effective() (uid, gid uint32) { return uint32(unix.Geteuid()), uint32(unix.Getegid()) }

// current reads the identity of the calling thread.
func current() Identity {
	var id Identity
	id.uid, id.gid = effective()
	groups, _ := unix.Getgroups()
	for _, g := range groups {
		id.groups = append(id.groups, uint32(g))
	}
	return id
}

// verify checks that the calling thread has become id.
func (id *Identity) verify() error {
	got := current()
	want := slices.Clone(id.groups)
	slices.Sort(want)
	slices.Sort(got.groups)
	if got.uid != id.uid || got.gid != id.gid || !slices.Equal(got.groups, want) {
		return fmt.Errorf("the kernel switched to %+v instead of %+v", got, *id)
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var caps [2]unix.CapUserData
	if err := unix.Capget(&hdr, &caps[0]); err != nil {
		return fmt.Errorf("read capabilities: %w", err)
	}
	if caps[0].Effective|caps[1].Effective != 0 {
		return errors.New("the process is set up to keep root's capabilities after a change of user")
	}
	return nil
}
