package parent

import (
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
)

// Deleting and renaming by name, and what a rename means for other handles.
//
// POSIX has no way to unlink or rename an open file: both take a path, and by
// the time they run another client may have moved the file away and put a newer
// one under its name. So both first check that the name still leads to what the
// handle was opened on, and hold a lock that keeps every other delete and rename
// of this server away until they are done. CREATE does not need the lock: it
// never takes a name away from an existing file, so a name that passed the check
// stays. What remains is a process outside this server that swaps the file in
// the few microseconds between the check and the call.
//
// A rename also moves the file for every other handle on it, and a renamed
// directory moves everything below it. Files follow by themselves as long as the
// descriptor is used. The paths of all handles are kept up to date for the rest:
// deletes and renames, names in answers, and directories and streams, which have
// no descriptor. Those act on their path only while no rename can run and after
// the same check; see withPath.

// nameLocks holds one *sync.RWMutex per filesystem, by device number. A rename
// never crosses filesystems, and a slow disk must not hold up the others. Deletes
// and renames take it exclusively.
var nameLocks sync.Map

func nameLock(of os.FileInfo) *sync.RWMutex {
	_, dev := unixInodeAndDev(of)
	l, _ := nameLocks.LoadOrStore(dev, new(sync.RWMutex))
	return l.(*sync.RWMutex)
}

// openNames has every handle on a disk share, and its lock guards their Path and
// LinkPath. It is held for work in memory only, and no other lock is taken under
// it.
var openNames = struct {
	sync.RWMutex
	opens map[*Open]struct{}
}{opens: make(map[*Open]struct{})}

// trackName lets renames through other handles reach o. CREATE calls it before it
// opens the file, so that no rename is missed, and every end of a handle calls
// untrackName.
func trackName(o *Open) {
	openNames.Lock()
	defer openNames.Unlock()
	openNames.opens[o] = struct{}{}
}

func untrackName(o *Open) {
	openNames.Lock()
	defer openNames.Unlock()
	delete(openNames.opens, o)
}

// moveNames gives o and every other handle on from, or on something below it, its
// new path. The caller holds the name lock, so nobody acts on the old one.
func (o *Open) moveNames(from, to string) {
	move := func(path *string) {
		rest, ok := strings.CutPrefix(*path, from)
		if ok && (rest == "" || rest[0] == filepath.Separator) {
			*path = to + rest
		}
	}
	openNames.Lock()
	defer openNames.Unlock()
	move(&o.Path)
	move(&o.LinkPath)
	for other := range openNames.opens {
		if other != o {
			move(&other.Path)
			move(&other.LinkPath)
		}
	}
}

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
	mu := nameLock(want)
	mu.Lock()
	_, err = o.checkName(o.namePath(), want)
	return mu.Unlock, err
}

// checkName fails with fs.ErrNotExist unless path leads to want, which is
// o.nameInfo or comes from o's descriptor.
func (o *Open) checkName(path string, want os.FileInfo) (os.FileInfo, error) {
	now, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !os.SameFile(want, now) {
		return nil, fs.ErrNotExist
	}
	if want == o.nameInfo {
		if birth, _ := birthTime(path); !birth.Equal(o.nameBirth) {
			return nil, fs.ErrNotExist
		}
	}
	return now, nil
}

// withPath runs fn on the path of the object that the handle reads and writes,
// and on what Lstat says about it. No delete or rename of this server runs
// meanwhile, so fn should be quick and must not use withPath or lockName itself.
// It fails with fs.ErrNotExist if the object is gone.
func (o *Open) withPath(fn func(path string, info os.FileInfo) error) error {
	var want os.FileInfo
	switch {
	case o.File != nil:
		var err error
		if want, err = o.File.Stat(); err != nil {
			return err
		}
	case !o.viaLink():
		want = o.nameInfo
	}
	mu := nameLock(want)
	mu.RLock()
	defer mu.RUnlock()

	path := o.path()
	var info os.FileInfo
	var err error
	if want != nil {
		info, err = o.checkName(path, want)
	} else {
		// Behind a link to a directory: nameInfo describes the link.
		info, err = os.Lstat(path)
	}
	if err != nil {
		return err
	}
	return fn(path, info)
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
	//
	// Another handle can rename it until the lock is held.
	unlock, err := o.lockName()
	defer unlock()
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
	if err == nil {
		if o.IsStream {
			err = removeStreamXattr(victim, o.StreamName)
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
	from := o.namePath()
	if replace {
		err = os.Rename(from, newPath)
	} else {
		err = renameNoReplace(from, newPath)
	}
	if err != nil {
		return err
	}
	// Only the name moved. A link handle keeps reading and writing the same
	// target, and its Path stays, because that is not the name that moved.
	o.moveNames(from, newPath)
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
