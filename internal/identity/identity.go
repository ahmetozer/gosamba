// Package identity runs file access with the rights of a system user, while the
// rest of the server keeps its own.
//
// Linux keeps credentials per thread, so Do ties the calling goroutine to its
// thread and changes that thread only. Forking a process per user instead is not
// possible: Go programs cannot fork without exec, and all connections share one
// table of open files.
package identity

import (
	"errors"
	"fmt"
	"log/slog"
	"math"
	"runtime"
	"sync"
)

var (
	ErrNotSet = errors.New("no system user is set")
	// ErrNotRoot means that the server cannot act as anybody but itself.
	ErrNotRoot = errors.New("only a server that runs as root can act as another system user")
	// ErrNested means that the calling goroutine acts as another user already.
	ErrNested = errors.New("the thread already acts as another system user")
)

// Within Do, a goroutine keeps its thread also while it waits, for a lock or for
// the disk, and Go ends the process at 10000 threads. So only this many calls run
// at a time, and the rest waits. One user cannot use up what the others need.
const (
	maxPerUser = 64
	maxTotal   = 4096
)

var (
	total   = make(chan struct{}, maxTotal)
	perUser sync.Map // uid to chan struct{}
)

// Identity is a system user with its groups. It is immutable.
type Identity struct {
	uid, gid uint32
	groups   []uint32
}

// server is the identity of every thread outside Do.
var server = current()

// New returns the identity with the given user, primary group and supplementary
// groups.
func New(uid, gid int, groups []int) (*Identity, error) {
	id := &Identity{groups: make([]uint32, len(groups))}
	var err error
	if id.uid, err = systemID(uid); err != nil {
		return nil, fmt.Errorf("uid: %w", err)
	}
	if id.gid, err = systemID(gid); err != nil {
		return nil, fmt.Errorf("gid: %w", err)
	}
	for i, g := range groups {
		if id.groups[i], err = systemID(g); err != nil {
			return nil, fmt.Errorf("group: %w", err)
		}
	}
	return id, nil
}

// systemID rejects the largest value too. The kernel takes it for "do not
// change", which would leave the server's own rights in place.
func systemID(n int) (uint32, error) {
	if n < 0 || uint64(n) >= math.MaxUint32 {
		return 0, fmt.Errorf("%d is not a valid id", n)
	}
	return uint32(n), nil
}

// Equal reports whether both are the same user with the same primary group.
func (id *Identity) Equal(other *Identity) bool {
	return id != nil && other != nil && id.uid == other.uid && id.gid == other.gid
}

// Do runs f as the system user. If it returns an error, f did not run.
//
// f must do its work in the calling goroutine: goroutines that it starts run as
// the server. Within f, a call for the same user changes nothing, and one for
// another user fails.
//
// Do can wait for other calls to end; see maxPerUser. So the caller must not hold
// a lock that some f waits for.
func (id *Identity) Do(f func()) error {
	switch {
	case id == nil:
		return ErrNotSet
	case id.uid == server.uid:
		f()
		return nil
	case server.uid != 0:
		return ErrNotRoot
	}
	// Outside Do every thread is the server's, so it does not matter which one
	// answers.
	if uid, gid := effective(); uid != server.uid {
		if uid != id.uid || gid != id.gid {
			return ErrNested
		}
		f()
		return nil
	}

	mine, ok := perUser.Load(id.uid)
	if !ok {
		mine, _ = perUser.LoadOrStore(id.uid, make(chan struct{}, maxPerUser))
	}
	for _, slots := range []chan struct{}{mine.(chan struct{}), total} {
		slots <- struct{}{}
		defer func() { <-slots }()
	}

	runtime.LockOSThread()
	// The groups come first, because the right to change them goes away with the
	// uid.
	if err := setGroups(id.groups); err != nil {
		runtime.UnlockOSThread()
		return fmt.Errorf("set groups: %w", err)
	}
	defer release()
	if err := setGID(id.gid); err != nil {
		return fmt.Errorf("set gid %d: %w", id.gid, err)
	}
	if err := setUID(id.uid); err != nil {
		return fmt.Errorf("set uid %d: %w", id.uid, err)
	}
	f()
	return nil
}

// release gives the thread back to the scheduler as the server's. If that is not
// possible, the goroutine ends here, after its deferred calls. It is still tied
// to the thread then, which makes the runtime destroy the thread.
func release() {
	if err := restore(); err != nil {
		slog.Error("cannot give up a system user's identity, ending the thread", "err", err)
		runtime.Goexit()
	}
	runtime.UnlockOSThread()
}

// restore is a variable for the tests.
var restore = func() error {
	if err := setUID(server.uid); err != nil {
		return fmt.Errorf("restore uid: %w", err)
	}
	if err := setGID(server.gid); err != nil {
		return fmt.Errorf("restore gid: %w", err)
	}
	if err := setGroups(server.groups); err != nil {
		return fmt.Errorf("restore groups: %w", err)
	}
	return nil
}

// Check reports whether Do works for id in this process: a container or a
// seccomp filter can forbid it even to root.
func (id *Identity) Check() error {
	var problem error
	err := id.Do(func() {
		if id.uid != server.uid {
			problem = id.verify()
		}
	})
	return errors.Join(err, problem)
}
