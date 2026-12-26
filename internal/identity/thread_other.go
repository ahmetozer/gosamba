//go:build !linux

package identity

import (
	"errors"
	"os"
)

// Without credentials per thread, the server can act as itself only.
var errUnsupported = errors.New("acting as another system user is supported on Linux only")

func setUID(uint32) error      { return errUnsupported }
func setGID(uint32) error      { return errUnsupported }
func setGroups([]uint32) error { return errUnsupported }

func effective() (uid, gid uint32) { return uint32(os.Geteuid()), uint32(os.Getegid()) }

func current() Identity {
	uid, gid := effective()
	return Identity{uid: uid, gid: gid}
}

func (id *Identity) verify() error { return errUnsupported }
