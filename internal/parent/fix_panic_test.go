package parent

import (
	"context"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ahmetozer/gosamba/internal/config"
	"github.com/ahmetozer/gosamba/internal/smb2"
)

// All connections share one process, so a panic must end only the connection
// that ran into it, and must leave nothing behind that keeps others from the
// same files. Without that, each of these tests ends the test binary.

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// quietly keeps what the server logs without a logger of its own, such as the
// panics of these tests, out of the output until the test ends.
func quietly(t *testing.T) {
	t.Helper()
	old, out, flags := slog.Default(), log.Writer(), log.Flags()
	slog.SetDefault(quiet)
	t.Cleanup(func() {
		slog.SetDefault(old)
		log.SetOutput(out) // SetDefault changes these two and does not put them back
		log.SetFlags(flags)
	})
}

// brokenInfo stands for a bug: whoever asks which file it describes panics.
type brokenInfo struct{ os.FileInfo }

func (brokenInfo) Sys() any { panic("a bug") }

func TestPanic_EndsOneConnection(t *testing.T) {
	quietly(t)
	dir := t.TempDir()
	for _, name := range []string{"file", "FILE"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 2 {
		t.Skip("this filesystem has one file under both names")
	}
	real := lstatSpelling
	defer func() { lstatSpelling = real }()

	opts := ConnOptions{
		Users:    fixSessionUsers(),
		Shares:   []config.ShareConfig{{Name: "share", Path: dir}},
		Sessions: NewSessionIndex(), Durable: NewDurableTable(), DurableTimeout: time.Minute,
	}
	login := func() (rc *rawClient, sess uint64, tree uint32, done <-chan struct{}) {
		c, done := serveConnPair(t, context.Background(), opts)
		rc = newRawClient(t, c)
		rc.negotiate()
		sess = rc.sessionSetup("alice", "test123", 0)
		return rc, sess, rc.treeConnect(sess, `\\srv\share`), done
	}
	rename := func(rc *rawClient, sess uint64, tree uint32, file [16]byte, to string) {
		rc.send(smb2.Header{Command: smb2.CommandSetInfo, MessageID: rc.nextID(), SessionID: sess, TreeID: tree},
			buildSetInfoBody(smb2.InfoTypeFile, smb2.FileRenameInformation, file, buildRenameBuffer(to, false)))
	}

	a, aSess, aTree, aDone := login()
	b, bSess, bTree, _ := login()
	file := a.create(aSess, aTree, "file") // denies all others
	other := b.create(bSess, bTree, "FILE")

	// With another spelling open, a rename asks for it under the name lock.
	lstatSpelling = func(string) (os.FileInfo, error) { panic("a bug") }
	rename(a, aSess, aTree, file, "moved")
	select {
	case <-aDone:
	case <-time.After(10 * time.Second):
		t.Fatal("the connection did not end")
	}
	lstatSpelling = real

	file = b.create(bSess, bTree, "file")
	rename(b, bSess, bTree, file, "moved")
	if st := b.recvStatus(); st != smb2.StatusSuccess {
		t.Errorf("rename on another connection = %#x", uint32(st))
	}
	rename(b, bSess, bTree, other, "moved too")
	if st := b.recvStatus(); st != smb2.StatusSuccess {
		t.Errorf("rename of the other file = %#x", uint32(st))
	}
}

// A CREATE can fail between opening the file and handing it to the session, a
// CLOSE after taking it from there.
func TestPanic_HalfOpenHandle(t *testing.T) {
	f := newIdxFixture(t)
	c := f.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	panics := func(run func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Error("nothing panicked")
			}
		}()
		run()
	}
	o := c.createWith(t, sess, tree, "file", smb2.CreateDispositionOpenIf, smb2.CreateOptDeleteOnClose)
	o.nameInfo = brokenInfo{}
	panics(func() { c.closeOpen(t, sess, o) })
	if !fdClosed(o) || shareModeHeld(o) {
		t.Error("the panic in CLOSE left the handle open")
	}

	o = newTempOpen(t, "file")
	key := lockKeyOf(t, o)
	sharedShareModes.acquireOrWait(key, o, smb2.AccessGenericAll, 0)
	trackName(o)
	panics(func() {
		added := false
		defer giveBack(o, &added)
		panic("a bug")
	})
	if !fdClosed(o) || shareModeHeld(o) {
		t.Error("the panic in CREATE left the handle open")
	}
}

func TestPanic_OtherHandlesAreReleased(t *testing.T) {
	quietly(t)
	broken := func() *Open {
		o := newTempOpen(t, "broken")
		o.DeleteOnClose, o.nameInfo = true, brokenInfo{}
		return o
	}
	both := func() []*Open { return []*Open{broken(), newTempOpen(t, "good")} }
	check := func(what string, opens []*Open) {
		t.Helper()
		for _, o := range opens {
			if o.File != nil && !fdClosed(o) {
				t.Errorf("%s: %s is still open", what, filepath.Base(o.Path))
			}
			if !o.mu.TryLock() {
				t.Errorf("%s: %s is still locked", what, filepath.Base(o.Path))
			}
		}
	}

	opens := both()
	(&Dispatcher{Log: quiet, locks: sharedLockManager}).releaseOpens(opens)
	check("logoff", opens)

	opens = both()
	sessions := NewSessionTable()
	sess := sessions.New()
	for i, o := range opens {
		o.FileID[0] = byte(i)
		sess.AddOpen(o)
	}
	releaseConnOpens(sessions, nil)
	check("lost connection", opens)

	opens = both()
	table := NewDurableTable()
	for i, o := range opens {
		guid := [16]byte{byte(i)}
		table.Register(guid, guid, o, time.Minute, "share", "alice")
		table.Detach(guid, guid)
	}
	table.Close()
	check("expiry", opens)
}

type brokenWriter struct{ io.Reader }

func (brokenWriter) Write([]byte) (int, error) { panic("a bug") }

func TestPanic_Writer(t *testing.T) {
	killed := make(chan struct{})
	w := newConnWriter(brokenWriter{}, quiet, func() { close(killed) })
	if err := w.send([]byte("frame")); err != nil {
		t.Fatal(err)
	}
	<-killed
	w.Close()
}

// The goroutines that wait for something have no request to end with, so they
// end the connection themselves.
func TestPanic_WaitingRequests(t *testing.T) {
	dispatcher := func() (*Dispatcher, <-chan struct{}) {
		dropped := make(chan struct{}, 2)
		return &Dispatcher{Log: quiet, async: &asyncTable{},
			out: &connWriter{kill: func() { dropped <- struct{}{} }}}, dropped
	}

	d, dropped := dispatcher() // without a lock manager
	before := pendingLockWaits.Load()
	pendingLockWaits.Add(1)
	d.awaitLock(nil, smb2.Header{}, nil, newTempOpen(t, "file"), nil, 1, &notifyReg{})
	<-dropped
	if n := pendingLockWaits.Load(); n != before {
		t.Errorf("%d lock waits are counted, want %d", n, before)
	}

	d, dropped = dispatcher()
	d.runWatch(nil)
	select {
	case <-dropped:
	case <-time.After(10 * time.Second):
		t.Error("the connection of a failed watch goes on")
	}
}

func TestPanic_UsageScan(t *testing.T) {
	quietly(t)
	real := scanDisk
	defer func() { scanDisk = real }()
	scanDisk = func(string, func(string, os.FileInfo)) error { panic("a bug") }
	m := &usageMeter{path: t.TempDir(), limit: 1 << 30}
	select {
	case <-m.refresh().done:
	case <-time.After(10 * time.Second):
		t.Fatal("requests wait for a scan that has failed")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.failed || m.measured {
		t.Errorf("failed = %v, measured = %v", m.failed, m.measured)
	}
}
