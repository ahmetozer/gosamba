package parent

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ahmetozer/gosamba/internal/config"
	"github.com/ahmetozer/gosamba/internal/identity"
	"github.com/ahmetozer/gosamba/internal/smb2"
)

// The server runs as root and serves alice and bob, who are different system
// users. Requests go through Dispatch here, because that is what switches.

const (
	aliceUID  = 40001
	bobUID    = 40002
	teamGID   = 40010 // alice's supplementary group, where a test sets it
	readWrite = smb2.AccessGenericRead | smb2.AccessGenericWrite
)

type usersFixture struct {
	*idxFixture
	t *testing.T
}

// client is one logged-in session.
type client struct {
	c    *idxConn
	t    *testing.T
	sess *Session
	tree *Tree
}

func newUsersFixture(t *testing.T) *usersFixture {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("acting as other system users needs root")
	}
	f := &usersFixture{newIdxFixture(t), t}
	// t.TempDir is closed to other users.
	dir, err := os.MkdirTemp("", "gosamba-users")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	mustDo(t, os.Chmod(dir, 0o777|os.ModeSticky))
	f.dir, f.share.Path = dir, dir
	for i, uid := range []int{aliceUID, bobUID} {
		f.users[i].SystemUID, f.users[i].SystemGID = uid, uid
	}
	id, err := identity.New(aliceUID, aliceUID, nil)
	mustDo(t, err)
	reachable := false
	mustDo(t, id.Do(func() { _, err = os.ReadDir(dir); reachable = err == nil }))
	if !reachable {
		t.Skip("other users cannot enter the temporary directory")
	}
	return f
}

func mustDo(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (f *usersFixture) login(name string) *client { return f.loginOn(f.connect(f.t), 1, name) }

func (f *usersFixture) loginOn(c *idxConn, msgID uint64, name string) *client {
	f.t.Helper()
	sess, tree := c.auth(f.t, msgID, name, map[string]string{"alice": "test123", "bob": "hunter2"}[name], 0)
	return &client{c, f.t, sess, tree}
}

// put creates a file or, for a name that ends in a slash, a folder.
func (f *usersFixture) put(name string, uid, gid int, mode os.FileMode) string {
	f.t.Helper()
	path := filepath.Join(f.dir, name)
	if strings.HasSuffix(name, "/") {
		mustDo(f.t, os.Mkdir(path, 0o700))
	} else {
		mustDo(f.t, os.WriteFile(path, []byte("content"), 0o600))
	}
	mustDo(f.t, os.Chown(path, uid, gid))
	mustDo(f.t, os.Chmod(path, mode))
	return path
}

func owner(t *testing.T, path string) (uid, gid int) {
	t.Helper()
	info, err := os.Lstat(path)
	mustDo(t, err)
	st := info.Sys().(*syscall.Stat_t)
	return int(st.Uid), int(st.Gid)
}

// send runs one request like a connection does and returns the answer.
func (u *client) send(cmd smb2.Command, body []byte) (smb2.Status, []byte) {
	u.t.Helper()
	var out bytes.Buffer
	d := *u.c.hs.disp
	server := os.Geteuid()
	d.Dispatch(&out, smb2.Header{Command: cmd, SessionID: u.sess.ID, TreeID: u.tree.ID}, body, nil)
	if os.Geteuid() != server {
		u.t.Fatal("the thread kept the user's identity")
	}
	resp := frameBody(u.t, bytes.NewBuffer(slices.Clone(out.Bytes())))
	return frameStatus(u.t, &out), resp
}

func (u *client) tryOpen(name string, disposition, options, access, share uint32, ctxs ...smb2.CreateContext) (smb2.Status, *Open) {
	u.t.Helper()
	st, body := u.send(smb2.CommandCreate,
		buildCreateBodyShare(name, disposition, options, access, share, smb2.EncodeCreateContexts(ctxs)))
	if st != smb2.StatusSuccess {
		return st, nil
	}
	return st, u.sess.GetOpen([16]byte(body[64:80]))
}

func (u *client) open(name string, disposition, options uint32, ctxs ...smb2.CreateContext) *Open {
	u.t.Helper()
	st, o := u.tryOpen(name, disposition, options, smb2.AccessGenericAll, shareAll, ctxs...)
	if o == nil {
		u.t.Fatalf("open %s = %#x", name, uint32(st))
	}
	return o
}

func (u *client) want(want smb2.Status, cmd smb2.Command, body []byte) []byte {
	u.t.Helper()
	st, resp := u.send(cmd, body)
	if st != want {
		u.t.Fatalf("command %d = %#x, want %#x", cmd, uint32(st), uint32(want))
	}
	return resp
}

func (u *client) close(o *Open) {
	u.t.Helper()
	u.want(smb2.StatusSuccess, smb2.CommandClose, buildCloseBody(o.FileID))
}

func TestSystemUsers_NewFilesBelongToTheUser(t *testing.T) {
	f := newUsersFixture(t)
	// Both on one connection.
	c := f.connect(t)
	for i, u := range []*client{f.loginOn(c, 1, "alice"), f.loginOn(c, 10, "bob")} {
		uid := aliceUID + i
		for name, o := range map[string]*Open{
			"file":   u.open(fmt.Sprint(uid), smb2.CreateDispositionCreate, 0),
			"folder": u.open(fmt.Sprint(uid, "d"), smb2.CreateDispositionCreate, smb2.CreateOptDirectoryFile),
		} {
			if gotUID, gotGID := owner(t, o.path()); gotUID != uid || gotGID != uid {
				t.Errorf("a new %s belongs to %d:%d, want %d", name, gotUID, gotGID, uid)
			}
			u.close(o)
		}
	}
}

func TestSystemUsers_AccessOfTheUser(t *testing.T) {
	f := newUsersFixture(t)
	secret := f.put("secret", bobUID, bobUID, 0o600)
	f.put("readable", bobUID, bobUID, 0o644)
	f.put("team", bobUID, teamGID, 0o660)
	f.put("closed/", bobUID, bobUID, 0o700)
	f.put("closed/inside", bobUID, bobUID, 0o666)
	f.put("listed/", bobUID, bobUID, 0o755)
	f.put("listed/file", bobUID, bobUID, 0o666)
	streams := writeStreamXattr(secret, "tag", []byte("bob's")) == nil

	alice := f.login("alice")
	id, err := identity.New(aliceUID, aliceUID, []int{teamGID})
	mustDo(t, err)
	alice.sess.runAs = id
	alice.tree = alice.sess.AddTree(f.share)

	denied := func(name string, disposition, options, access uint32) {
		t.Helper()
		if st, o := alice.tryOpen(name, disposition, options, access, shareAll); o != nil || st != smb2.StatusAccessDenied {
			t.Errorf("open %s (disposition %d, access %#x) = %#x", name, disposition, access, uint32(st))
		}
	}
	denied("secret", smb2.CreateDispositionOpen, 0, smb2.AccessGenericRead)
	denied("secret", smb2.CreateDispositionOverwrite, 0, smb2.AccessGenericWrite)
	denied("readable", smb2.CreateDispositionOpen, 0, readWrite)
	denied("closed\\inside", smb2.CreateDispositionOpen, 0, smb2.AccessGenericRead)
	denied("closed\\new", smb2.CreateDispositionCreate, 0, readWrite)
	denied("listed\\new", smb2.CreateDispositionCreate, 0, readWrite)
	denied("listed\\new", smb2.CreateDispositionCreate, smb2.CreateOptDirectoryFile, readWrite)

	alice.want(smb2.StatusSuccess, smb2.CommandWrite,
		buildWriteBody(alice.open("team", smb2.CreateDispositionOpen, 0).FileID, 0, []byte("alice's")))

	// A folder can be opened without the right to list it.
	closed := alice.open("closed", smb2.CreateDispositionOpen, smb2.CreateOptDirectoryFile)
	alice.want(smb2.StatusAccessDenied, smb2.CommandQueryDirectory,
		buildQueryDirBody(closed.FileID, smb2.InfoFileDirectoryInformation, 0, 64<<10, "*"))
	alice.want(smb2.StatusNotSupported, smb2.CommandChangeNotify, buildChangeNotifyBody(closed.FileID, 0, 64<<10, 0))

	// The handle does not say yet that the name cannot go.
	if st, o := alice.tryOpen("listed\\file", smb2.CreateDispositionOpen, 0, smb2.AccessGenericAll, shareAll); o == nil {
		t.Errorf("open listed\\file = %#x", uint32(st))
	} else {
		alice.want(smb2.StatusAccessDenied, smb2.CommandSetInfo, buildSetInfoBody(smb2.InfoTypeFile,
			smb2.FileRenameInformation, o.FileID, buildRenameBuffer("stolen", false)))
		alice.want(smb2.StatusSuccess, smb2.CommandSetInfo,
			buildSetInfoBody(smb2.InfoTypeFile, smb2.FileDispositionInformation, o.FileID, []byte{1}))
		alice.want(smb2.StatusAccessDenied, smb2.CommandClose, buildCloseBody(o.FileID))
		if !fileExists(t, filepath.Join(f.dir, "listed/file")) {
			t.Error("the file was deleted in a folder that the user may not change")
		}
	}

	if streams {
		if st, o := alice.tryOpen("secret:tag", smb2.CreateDispositionOpen, 0, smb2.AccessGenericRead, shareAll); o != nil {
			t.Errorf("open of somebody else's stream = %#x", uint32(st))
		}
		// Rights are checked at each access to a stream, not only in CREATE.
		mustDo(t, os.Chmod(secret, 0o666))
		o := alice.open("secret:tag", smb2.CreateDispositionOpen, 0)
		read := alice.want(smb2.StatusSuccess, smb2.CommandRead, buildReadBody(o.FileID, 0, 100))
		if !bytes.Contains(read, []byte("bob's")) {
			t.Errorf("the stream reads %q", read)
		}
		mustDo(t, os.Chmod(secret, 0o600))
		alice.want(smb2.StatusAccessDenied, smb2.CommandRead, buildReadBody(o.FileID, 0, 100))
		alice.want(smb2.StatusAccessDenied, smb2.CommandWrite, buildWriteBody(o.FileID, 0, []byte("x")))
		alice.want(smb2.StatusAccessDenied, smb2.CommandFlush, buildFlushBody(o.FileID))
		alice.want(smb2.StatusAccessDenied, smb2.CommandQueryInfo,
			buildQueryInfoBody(o.FileID, smb2.InfoTypeFile, smb2.FileStandardInformation, 100))
	}
}

// Root may keep these bits when it writes to a file, others may not.
func TestSystemUsers_WriteDropsSetuid(t *testing.T) {
	f := newUsersFixture(t)
	path := f.put("tool", bobUID, bobUID, 0o666|os.ModeSetuid)
	alice := f.login("alice")
	alice.want(smb2.StatusSuccess, smb2.CommandWrite,
		buildWriteBody(alice.open("tool", smb2.CreateDispositionOpen, 0).FileID, 0, []byte("mine")))
	if info, err := os.Stat(path); err != nil || info.Mode()&os.ModeSetuid != 0 {
		t.Errorf("mode %v after somebody else's write, %v", info.Mode(), err)
	}
}

func TestSystemUsers_Guest(t *testing.T) {
	f := newUsersFixture(t)
	f.share.GuestOK = true
	f.put("private", bobUID, bobUID, 0o600)
	c := f.connect(t)
	leg := c.hs.leg1(t, 1)
	hdr, body, frame := sessionSetupFrame(buildAuthenticate(t, leg, "", "", "", false, nil).secBuf, 2, leg.sessionID)
	sess, err := c.hs.h.HandleSessionSetup(c.hs.pipe, hdr, body, frame)
	mustDo(t, err)
	guest := &client{c, t, sess, sess.AddTree(f.share)}
	want := guestSystemUser().SystemUID
	if uid, _ := owner(t, guest.open("new", smb2.CreateDispositionCreate, 0).path()); uid != want {
		t.Errorf("a guest's file belongs to %d, want %d", uid, want)
	}
	if st, o := guest.tryOpen("private", smb2.CreateDispositionOpen, 0, smb2.AccessGenericRead, shareAll); o != nil {
		t.Errorf("a guest opened a private file: %#x", uint32(st))
	}
}

// A user that is called guest is not the guest that anybody can be.
func TestSystemUsers_GuestIsNotTheUserGuest(t *testing.T) {
	named := &Session{User: config.UserConfig{Name: "guest"}}
	anybody := &Session{User: guestSystemUser(), IsGuest: true}
	if named.account() == anybody.account() {
		t.Error("a guest could take over the durable handles of a user")
	}
}

func TestSystemUsers_DurableReconnect(t *testing.T) {
	f := newUsersFixture(t)
	alice := f.login("alice")
	o := alice.open("band", smb2.CreateDispositionCreate, 0, buildDH2Q(0))
	if !o.IsDurable {
		t.Fatal("the handle is not durable")
	}
	releaseConnOpens(alice.c.hs.h.Sessions, f.dur)

	bob := f.login("bob")
	if st, got := bob.tryOpen("band", smb2.CreateDispositionOpen, 0, 0, 0, buildDH2C(o.FileID)); got != nil {
		t.Fatalf("another user took the handle over: %#x", uint32(st))
	}
	alice = f.login("alice")
	if st, got := alice.tryOpen("band", smb2.CreateDispositionOpen, 0, 0, 0, buildDH2C(o.FileID)); got != o {
		t.Fatalf("the reconnect = %#x", uint32(st))
	}
	alice.want(smb2.StatusSuccess, smb2.CommandWrite, buildWriteBody(o.FileID, 0, []byte("more")))
	alice.close(o)
}

func TestSystemUsers_ShareModesAndLocks(t *testing.T) {
	f := newUsersFixture(t)
	f.put("file", aliceUID, aliceUID, 0o666)
	alice, bob := f.login("alice"), f.login("bob")

	_, only := alice.tryOpen("file", smb2.CreateDispositionOpen, 0, readWrite, shareNone)
	if st, _ := bob.tryOpen("file", smb2.CreateDispositionOpen, 0, readWrite, shareAll); st != smb2.StatusSharingViolation {
		t.Errorf("open of a file that another user has exclusively = %#x", uint32(st))
	}
	alice.close(only)

	mine, theirs := alice.open("file", smb2.CreateDispositionOpen, 0), bob.open("file", smb2.CreateDispositionOpen, 0)
	alice.want(smb2.StatusSuccess, smb2.CommandLock, encodeLockBody(mine.FileID, []lockElemSpec{
		{offset: 0, length: 4, flags: smb2.LockFlagExclusiveLock | smb2.LockFlagFailImmediately}}))
	bob.want(smb2.StatusFileLockConflict, smb2.CommandWrite, buildWriteBody(theirs.FileID, 0, []byte("x")))
	bob.want(smb2.StatusSuccess, smb2.CommandWrite, buildWriteBody(theirs.FileID, 4, []byte("x")))
}

func TestSystemUsers_Notify(t *testing.T) {
	f := newUsersFixture(t)
	f.put("a closed/", bobUID, bobUID, 0o700)
	f.put("open/", bobUID, bobUID, 0o755)
	alice := f.login("alice")
	watch := func(change func()) []string {
		t.Helper()
		root := alice.open("", smb2.CreateDispositionOpen, smb2.CreateOptDirectoryFile)
		d := *alice.c.hs.disp
		w := &syncWriter{}
		d.Dispatch(w, smb2.Header{Command: smb2.CommandChangeNotify, SessionID: alice.sess.ID, MessageID: 5},
			buildChangeNotifyBody(root.FileID, smb2.NotifyWatchTree, 64<<10, 0), nil)
		if h := awaitFrame(t, w, 1, 5*time.Second); smb2.Status(h.Status) != smb2.StatusPending {
			t.Fatalf("CHANGE_NOTIFY = %#x", h.Status)
		}
		change()
		if h := awaitFrame(t, w, 2, 5*time.Second); smb2.Status(h.Status) != smb2.StatusSuccess {
			t.Fatalf("the notification = %#x", h.Status)
		}
		alice.close(root)
		// The second frame, without its headers.
		buf := w.snapshot()
		buf = buf[4+binary.BigEndian.Uint32(buf):]
		return notifyNames(buf[4+smb2.HeaderSize+8:])
	}

	names := watch(func() {
		f.put("a closed/hidden", bobUID, bobUID, 0o666)
		f.put("open/seen", bobUID, bobUID, 0o666)
	})
	if !slices.Contains(names, `open\seen`) || slices.ContainsFunc(names, func(n string) bool { return strings.Contains(n, "hidden") }) {
		t.Errorf("notified of %q", names)
	}

	// A folder that comes later is watched with the user's rights as well.
	names = watch(func() {
		mustDo(t, os.Mkdir(filepath.Join(f.dir, "later"), 0o700)) // root's
		time.Sleep(10 * time.Millisecond)                         // changes are collected for longer
		mustDo(t, os.WriteFile(filepath.Join(f.dir, "later", "hidden"), nil, 0o600))
	})
	if !slices.Equal(names, []string{"later"}) {
		t.Errorf("notified of %q, want only the new folder", names)
	}
}

// notifyNames returns the names in a list of FILE_NOTIFY_INFORMATION.
func notifyNames(b []byte) (names []string) {
	for {
		next, n := binary.LittleEndian.Uint32(b), binary.LittleEndian.Uint32(b[8:])
		names = append(names, decodeUTF16LE(b[12:12+n]))
		if next == 0 {
			return names
		}
		b = b[next:]
	}
}

// What a client marked for deletion goes with the rights of the user who had the
// handle, whoever ends it.
func TestSystemUsers_DeleteWhenTheHandleEnds(t *testing.T) {
	ends := map[string]func(f *usersFixture, u *client){
		"tree disconnect": func(f *usersFixture, u *client) {
			u.want(smb2.StatusSuccess, smb2.CommandTreeDisconnect, []byte{4, 0, 0, 0})
		},
		"logoff": func(f *usersFixture, u *client) {
			u.want(smb2.StatusSuccess, smb2.CommandLogoff, []byte{4, 0, 0, 0})
		},
		"disconnect": func(f *usersFixture, u *client) { releaseConnOpens(u.c.hs.h.Sessions, nil) },
		"expiry": func(f *usersFixture, u *client) {
			releaseConnOpens(u.c.hs.h.Sessions, f.dur)
			f.dur.Expire(time.Now().Add(time.Hour))
		},
		// Here another request of the same user ends it.
		"new handle with the same id": func(f *usersFixture, u *client) {
			releaseConnOpens(u.c.hs.h.Sessions, f.dur)
			f.login("alice").open("other", smb2.CreateDispositionCreate, 0, buildDH2Q(0))
		},
	}
	for name, end := range ends {
		t.Run(name, func(t *testing.T) {
			for _, allowed := range []bool{true, false} {
				f := newUsersFixture(t)
				dir := f.put("dir/", aliceUID, aliceUID, 0o755)
				path := f.put("dir/file", aliceUID, aliceUID, 0o666)
				u := f.login("alice")
				o := u.open("dir\\file", smb2.CreateDispositionOpen, smb2.CreateOptDeleteOnClose, buildDH2Q(0))
				if !allowed {
					mustDo(t, os.Chown(dir, bobUID, bobUID))
				}
				end(f, u)
				if fileExists(t, path) == allowed {
					t.Errorf("allowed to delete: %v, file exists: %v", allowed, !allowed)
				}
				if shareModeHeld(o) {
					t.Error("the handle still keeps others from the file")
				}
			}
		})
	}
}

func TestSystemUsers_Simultaneous(t *testing.T) {
	f := newUsersFixture(t)
	stop := time.Now().Add(300 * time.Millisecond)
	var wg sync.WaitGroup
	for i, name := range []string{"alice", "bob", "alice", "bob"} {
		c := f.connect(t)
		for j := range 4 {
			u := f.loginOn(c, uint64(1+10*j), name)
			uid := aliceUID + i%2
			wg.Go(func() {
				for n := 0; time.Now().Before(stop); n++ {
					o := u.open(fmt.Sprintf("%d-%d-%d", i, j, n), smb2.CreateDispositionCreate, 0)
					if o == nil {
						return
					}
					if got, _ := owner(t, o.path()); got != uid {
						t.Errorf("%s's file belongs to %d", name, got)
					}
					o.DeleteOnClose = n%2 == 0
					u.close(o)
				}
			})
		}
	}
	wg.Wait()
}

// More requests than one user may have running, which take the same locks and end
// each other's handles. None may wait for another that waits for it.
func TestSystemUsers_NoDeadlock(t *testing.T) {
	f := newUsersFixture(t)
	var clients []*client
	for range 150 {
		clients = append(clients, f.login("alice"))
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		for i, u := range clients {
			wg.Go(func() {
				for n := range 10 {
					// All with the same id for a reconnect.
					o := u.open(fmt.Sprintf("%d-%d", i, n), smb2.CreateDispositionCreate, smb2.CreateOptDeleteOnClose, buildDH2Q(0))
					if o == nil {
						return
					}
					u.send(smb2.CommandSetInfo, buildSetInfoBody(smb2.InfoTypeFile, smb2.FileRenameInformation,
						o.FileID, buildRenameBuffer(fmt.Sprintf("%d-%d moved", i, n), false)))
					if n%2 == 0 {
						u.close(o)
						continue
					}
					u.c.hs.disp.detachDurableOpens([]*Open{o})
					if n%4 == 1 {
						f.dur.Expire(time.Now().Add(time.Hour))
					}
				}
			})
		}
		wg.Wait()
	}()
	select {
	case <-done:
	case <-time.After(time.Minute):
		panic("deadlock") // shows what each goroutine waits for
	}
}

// If the thread cannot change its identity, nothing may run as root instead.
func TestSystemUsers_FailsClosed(t *testing.T) {
	f := newUsersFixture(t)
	alice := f.login("alice")
	file := alice.open("file", smb2.CreateDispositionCreate, 0)
	marked := alice.open("marked", smb2.CreateDispositionCreate, smb2.CreateOptDeleteOnClose)
	// The kernel refuses so many groups.
	broken, err := identity.New(aliceUID, aliceUID, make([]int, 1<<17))
	mustDo(t, err)
	alice.sess.runAs, alice.tree.runAs = broken, broken

	before, err := os.ReadDir(f.dir)
	mustDo(t, err)
	for cmd, body := range map[smb2.Command][]byte{
		smb2.CommandCreate:       buildCreateBodyShare("new", smb2.CreateDispositionCreate, 0, readWrite, shareAll, nil),
		smb2.CommandWrite:        buildWriteBody(file.FileID, 0, []byte("x")),
		smb2.CommandSetInfo:      buildSetInfoBody(smb2.InfoTypeFile, smb2.FileRenameInformation, file.FileID, buildRenameBuffer("moved", false)),
		smb2.CommandChangeNotify: buildChangeNotifyBody(file.FileID, 0, 64<<10, 0),
	} {
		alice.want(smb2.StatusAccessDenied, cmd, body)
	}
	alice.want(smb2.StatusSuccess, smb2.CommandTreeDisconnect, []byte{4, 0, 0, 0})
	if marked.File != nil || shareModeHeld(marked) {
		t.Error("the handle was not released")
	}
	after, err := os.ReadDir(f.dir)
	mustDo(t, err)
	if len(after) != len(before) {
		t.Errorf("the share has %v, had %v", after, before)
	}
}

func TestSystemUsers_LoginNeedsAnIdentity(t *testing.T) {
	f := newUsersFixture(t)
	f.users[0].SystemUID = -5
	c := f.connect(t)
	leg := c.hs.leg1(t, 1)
	hdr, body, frame := sessionSetupFrame(buildAuthenticate(t, leg, "alice", "", "test123", true, nil).secBuf, 2, leg.sessionID)
	if _, err := c.hs.h.HandleSessionSetup(c.hs.pipe, hdr, body, frame); err == nil {
		t.Error("a user without a valid system user logged in")
	}
	if err := CheckIdentities(ConnOptions{Users: f.users}, quiet); err == nil || !strings.Contains(err.Error(), "alice") {
		t.Errorf("CheckIdentities: %v", err)
	}
	f.users[0].SystemUID = aliceUID
	if err := CheckIdentities(ConnOptions{Users: f.users, Shares: []config.ShareConfig{{GuestOK: true}}}, quiet); err != nil {
		t.Errorf("CheckIdentities: %v", err)
	}
}
