//go:build 386 || arm

package identity

import "golang.org/x/sys/unix"

// The calls without the suffix take 16-bit ids here.
const (
	sysSetresuid = unix.SYS_SETRESUID32
	sysSetresgid = unix.SYS_SETRESGID32
	sysSetgroups = unix.SYS_SETGROUPS32
)
