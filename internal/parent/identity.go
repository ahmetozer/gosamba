package parent

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"

	"github.com/ahmetozer/gosamba/internal/config"
	"github.com/ahmetozer/gosamba/internal/identity"
	"github.com/ahmetozer/gosamba/internal/smb2"
)

// A server that runs as root on Linux serves all users from one process, so that
// they share the tables of open files, locks and durable handles. While a request
// works on paths, its thread acts as the session's system user, and the kernel
// decides what that user may do. See package identity.
//
// Dispatch switches for every request except those in asServer. So a new request
// or a new path in an old one runs as the user unless somebody decides otherwise.
// Everything outside a request that touches a path switches by the handle's tree:
// see Open.asUser.
//
// These run as the server on purpose, because they say nothing about a user's
// files or because they only use a descriptor that the user has opened:
//   - the real path of a share, its free space, the scan for its size limit and
//     the probe for its handling of letter case, all of which use only what the
//     configuration names
//   - reading from, syncing and asking for the attributes of an open file, and its
//     byte-range locks
//   - the end of a handle, except for the file it deletes
//
// The switch waits if the user has too many requests running, so a lock that a
// switched request takes must not be held while switching. A handle's own lock is
// taken before the switch, and the name lock, the stream locks and the lock of the
// durable table after it.

// userIdentity returns whom a session of u acts as. It is nil if that is the
// server itself.
func userIdentity(u config.UserConfig, log *slog.Logger) (*identity.Identity, error) {
	if os.Geteuid() != 0 || u.SystemUID == 0 {
		return nil, nil
	}
	return identity.New(u.SystemUID, u.SystemGID, privDropGroups(u.SystemUID, u.SystemGID, log))
}

// guestIdentity is userIdentity for a guest. Only Linux has it: elsewhere guests
// act as the server.
func guestIdentity(log *slog.Logger) (*identity.Identity, error) {
	if runtime.GOOS != "linux" {
		return nil, nil
	}
	return userIdentity(guestSystemUser(), log)
}

// CheckIdentities reports whether this process can act as every user in opts.
// Without the right to, each login or each access to a file would fail.
func CheckIdentities(opts ConnOptions, log *slog.Logger) error {
	check := func(who string, id *identity.Identity, err error) error {
		if err == nil && id != nil {
			err = id.Check()
		}
		if err != nil {
			return fmt.Errorf("%s cannot be served with the rights of a system user: %w "+
				"(as root, gosamba needs the capabilities CAP_SETUID and CAP_SETGID; "+
				"or run it as the account that owns the files, without system_user)", who, err)
		}
		return nil
	}
	for _, u := range opts.Users {
		id, err := userIdentity(u, log)
		if err = check(fmt.Sprintf("user %q", u.Name), id, err); err != nil {
			return err
		}
	}
	if h := (&SessionSetupHandler{Shares: opts.Shares, RequireEncryption: opts.RequireEncryption}); h.hasGuestShare() {
		id, err := guestIdentity(log)
		return check("a share with guest_ok", id, err)
	}
	return nil
}

// asServer reports whether a request runs as the server. These touch no path, or
// switch to the user themselves for the part that does.
func asServer(cmd smb2.Command) bool {
	switch cmd {
	case smb2.CommandTreeConnect, smb2.CommandEcho, smb2.CommandCancel, smb2.CommandOplockBreak,
		smb2.CommandLock: // no path of a user
		return true
	case smb2.CommandTreeDisconnect, smb2.CommandLogoff: // deleteOnRelease
		return true
	case smb2.CommandCreate, // createFile, and the end of other handles before it
		smb2.CommandRead, smb2.CommandFlush, // streams
		smb2.CommandQueryInfo: // all but the filesystem's
		return true
	}
	return false
}

// asUser runs a request's work on paths as the session's user. If that is not
// possible, f does not run and the client gets an error.
func (d *Dispatcher) asUser(rw io.Writer, hdr smb2.Header, sess *Session, f func() bool) (keep bool) {
	if sess.runAs == nil {
		return f()
	}
	if err := sess.runAs.Do(func() { keep = f() }); err != nil {
		d.Log.Error("cannot act as the session's user", "smb_user", sess.User.Name, "err", err)
		d.respondError(rw, hdr, smb2.StatusAccessDenied, sess)
		return true
	}
	return keep
}

// asUser runs f as the user whose session has or had the handle.
func (o *Open) asUser(f func() error) (err error) {
	if o.Tree == nil || o.Tree.runAs == nil {
		return f()
	}
	if doErr := o.Tree.runAs.Do(func() { err = f() }); doErr != nil {
		return errors.Join(errors.New("cannot act as the handle's user"), doErr)
	}
	return err
}

// account names who a session belongs to. A durable handle goes back only to the
// account that opened it. A guest is nobody that a configured user is, also if
// that user is called guest.
func (s *Session) account() string {
	if s.IsGuest {
		return "\x00guest"
	}
	return s.User.Name
}
