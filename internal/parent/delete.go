package parent

import (
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// Deleting and renaming by name.
//
// POSIX has no way to unlink or rename an open file: both take a path, and by
// the time they run another client may have moved the file away and put a newer
// one under its name. So both first check that the name still leads to what the
// handle was opened on, and hold a lock that keeps every other delete and rename
// of this server away until they are done. CREATE does not need the lock: it
// never takes a name away from an existing file, so a name that passed the check
// stays. What remains is a process outside this server that swaps the file in
// the few microseconds between the check and the call.

// nameLocks holds one *sync.Mutex per filesystem, by device number. A rename
// never crosses filesystems, and a slow disk must not hold up the others.
var nameLocks sync.Map

// lockName takes the lock for the object that o's name leads to and reports
// whether the name still leads to what CREATE opened. The caller unlocks either
// way. fs.ErrNotExist means the name is gone or belongs to something newer.
func (o *Open) lockName() (unlock func(), err error) {
	// The descriptor keeps the inode number from being used again, so for a file
	// that is all there is to compare. A directory or a symlink has none, and its
	// number can come back with the next object; see nameBirth.
	want := o.nameInfo
	if want == nil && o.File != nil {
		if want, err = o.File.Stat(); err != nil {
			return func() {}, err
		}
	}
	_, dev := unixInodeAndDev(want)
	l, _ := nameLocks.LoadOrStore(dev, new(sync.Mutex))
	mu := l.(*sync.Mutex)
	mu.Lock()

	now, err := os.Lstat(o.namePath())
	if err != nil {
		return mu.Unlock, err
	}
	if !os.SameFile(want, now) {
		return mu.Unlock, fs.ErrNotExist
	}
	if o.nameInfo != nil {
		if birth, _ := birthTime(o.namePath()); !birth.Equal(o.nameBirth) {
			return mu.Unlock, fs.ErrNotExist
		}
	}
	return mu.Unlock, nil
}

// deleteOnClose removes what the client marked for deletion. Every way a handle
// can end calls it: CLOSE, TREE_DISCONNECT, LOGOFF, a superseded session, the
// loss of the connection and the expiry of a durable handle (MS-SMB2 §3.3.4.17).
// It must run before the descriptor is closed; see lockName.
//
// A durable handle that waits for its client is still open, so its file stays
// until the client closes the handle or the time is up. Deleting at the
// disconnect would break the reconnect, and macOS gives up a Time Machine backup
// if one of its handles does not come back.
func (o *Open) deleteOnClose() error {
	if !o.DeleteOnClose || o.IsPipe {
		return nil
	}
	// Delete the NAME this handle was opened under, which for a handle that
	// reached its file through an in-share symlink is the link and not the
	// target (see Open.LinkPath). Unlinking open.Path here is what made
	// deleting a symlink over SMB delete the file it pointed at — and, for a
	// link to a directory, delete the directory and everything in it.
	victim := o.namePath()
	// Never let DELETE_ON_CLOSE on the tree root remove the shared
	// directory itself — that would take the whole share offline. The
	// refusal has to be visible: a SUCCESS here would tell the client the
	// share directory is gone when it is not.
	//
	// Testing the name rather than open.Path is what keeps a symlink
	// pointing AT the share root deletable: removing that link does not
	// touch the shared directory, so there is nothing to refuse. A stream of
	// the root is no danger either: only its xattr goes.
	if !o.IsStream && o.Tree != nil && o.Tree.Share.Path != "" &&
		filepath.Clean(victim) == filepath.Clean(o.Tree.Share.Path) {
		return &os.PathError{Op: "refusing to delete the share root", Path: victim, Err: syscall.EACCES}
	}
	unlock, err := o.lockName()
	defer unlock()
	if err == nil {
		if o.IsStream {
			err = removeStreamXattr(o.Path, o.StreamName)
		} else {
			err = os.Remove(victim)
		}
	}
	// An already-vanished path is not an error: the client's intent (the
	// name is gone) holds either way.
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// hasEntries reports whether there is something in the directory. One that cannot
// be read counts as empty: only the delete itself can tell.
func hasEntries(dir string) bool {
	f, err := os.Open(dir)
	if err != nil {
		return false
	}
	defer f.Close()
	names, _ := f.Readdirnames(1)
	return len(names) > 0
}

// deleteOnRelease is deleteOnClose for a handle that ends without a CLOSE, where
// no client is left to hear about a failure.
func (o *Open) deleteOnRelease() {
	if err := o.deleteOnClose(); err != nil {
		slog.Warn("delete-on-close failed", "path", o.namePath(), "err", err)
	}
}

// rename moves the handle's name to newPath, and only replaces what is there if
// the client said so.
//
// Rename moves the NAME, so for a handle opened through an in-share
// symlink it moves the link and leaves the target where it is (see
// Open.LinkPath). Renaming o.Path here renamed the target instead,
// so `mv link.txt other.txt` over SMB silently renamed the real file
// and left the link dangling.
//
// The destination side needs no special handling and gets none:
// ResolveSecureNorm returns the LEXICAL path of a symlink destination
// and rename(2) does not follow a symlink at the destination, so
// renaming ONTO a link replaces the link and leaves the file that link
// pointed at untouched. That is the only answer consistent with the
// source side above.
func (o *Open) rename(newPath string, replace bool) error {
	unlock, err := o.lockName()
	defer unlock()
	if err != nil {
		return err
	}
	if replace {
		err = os.Rename(o.namePath(), newPath)
	} else {
		err = renameNoReplace(o.namePath(), newPath)
	}
	if err != nil {
		return err
	}
	// Only the name moved. A link handle keeps reading and writing the same
	// target, so Path must not be touched — the new name is the link's.
	if o.LinkPath != "" {
		o.LinkPath = newPath
	} else {
		o.Path = newPath
	}
	if o.nameInfo != nil {
		// Some FUSE filesystems derive the inode number from the path.
		if now, err := os.Lstat(newPath); err == nil {
			o.nameInfo = now
		}
	}
	return nil
}

// checkedRename is renameNoReplace for where the kernel has nothing like it. The
// caller holds the name lock, so no other rename of this server can take the
// name in between, only a CREATE.
//
// Lstat, not Stat, so an existing symlink at the destination is judged
// as an object in its own right rather than by whatever it points at.
// That is the same rule the rename itself follows.
func checkedRename(from, to string) error {
	if _, err := os.Lstat(to); err == nil {
		return syscall.EEXIST
	}
	return os.Rename(from, to)
}
