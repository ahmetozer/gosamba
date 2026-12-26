package parent

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ahmetozer/gosamba/internal/smb2"
)

// cancel sends a CANCEL through Dispatch, as a frame that came from the client.
func cancel(t *testing.T, d *Dispatcher, sess *Session, h smb2.Header) {
	t.Helper()
	frame := make([]byte, smb2.HeaderSize)
	h.Command, h.SessionID = smb2.CommandCancel, sess.ID
	var err error
	if h.AsyncID != 0 {
		err = smb2.EncodeAsyncHeader(frame, h, h.AsyncID)
	} else {
		err = smb2.EncodeHeader(frame, h)
	}
	if err != nil {
		t.Fatal(err)
	}
	if h, err = smb2.DecodeHeader(frame); err != nil {
		t.Fatal(err)
	}
	d.forFrame(false).Dispatch(&syncWriter{}, h, []byte{4, 0, 0, 0}, frame)
}

// TestFixCancel_ByAsyncId: a client names a pending request by the AsyncId it was
// given (MS-SMB2 §3.3.5.16). The server only looked at the MessageId, and a
// CANCEL that carried another one was lost.
func TestFixCancel_ByAsyncId(t *testing.T) {
	dir := t.TempDir()
	d, sess, tree := newWaitDispatcher(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("content"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, a := waitCreate(t, d, sess, tree, "f", smb2.AccessGenericAll, shareAll)
	_, b := waitCreate(t, d, sess, tree, "f", smb2.AccessGenericAll, shareAll)
	defer waitClose(t, d, sess, tree, a)
	defer waitClose(t, d, sess, tree, b)
	lock := func(w *syncWriter, id [16]byte, flags uint32, msgID uint64) {
		d.handleLock(w, smb2.Header{Command: smb2.CommandLock, MessageID: msgID},
			encodeLockBody(id, []lockElemSpec{{offset: 0, length: 10, flags: flags}}), sess)
	}
	lock(&syncWriter{}, a, smb2.LockFlagExclusiveLock, 1)
	watched := notifyDirHandle(t, sess, tree, dir, "watched")

	for name, start := range map[string]func(w *syncWriter){
		"blocking lock": func(w *syncWriter) { lock(w, b, smb2.LockFlagExclusiveLock, 40) },
		"change notify": func(w *syncWriter) {
			d.handleChangeNotify(w, smb2.Header{Command: smb2.CommandChangeNotify, MessageID: 40},
				buildChangeNotifyBody(watched.FileID, 0, 4096, 0), sess)
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := &syncWriter{}
			start(w)
			pending := awaitFrame(t, w, 1, 2*time.Second)
			if smb2.Status(pending.Status) != smb2.StatusPending || pending.AsyncID == 0 {
				t.Fatalf("interim response: %+v", pending)
			}
			// Neither the wrong id nor the MessageId counts now.
			cancel(t, d, sess, smb2.Header{MessageID: 40, AsyncID: pending.AsyncID + 100})
			time.Sleep(20 * time.Millisecond)
			if notifyRegCount(d) != 1 {
				t.Fatal("a CANCEL for another request ended this one")
			}
			cancel(t, d, sess, smb2.Header{MessageID: 0, AsyncID: pending.AsyncID})
			final := awaitFrame(t, w, 2, 2*time.Second)
			if smb2.Status(final.Status) != smb2.StatusCancelled || final.MessageID != 40 {
				t.Errorf("final response: %+v, want CANCELLED for message 40", final)
			}
			waitFor(t, "the request to go", func() bool { return notifyRegCount(d) == 0 })
		})
	}
}

// TestFixCancel_WaitingCreate: a CREATE that waits out a sharing conflict could
// not be cancelled.
func TestFixCancel_WaitingCreate(t *testing.T) {
	dir := t.TempDir()
	d, sess, tree := newWaitDispatcher(t, dir)
	if err := os.WriteFile(filepath.Join(dir, "f"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	_, holder := waitCreate(t, d, sess, tree, "f", smb2.AccessGenericAll, shareNone)

	done := make(chan smb2.Status, 1)
	go func() {
		st, _ := waitCreate(t, d, sess, tree, "f", smb2.AccessGenericAll, shareNone) // MessageId 0
		done <- st
	}()
	waitFor(t, "the CREATE to wait", func() bool { return notifyRegCount(d) == 1 })
	cancel(t, d, sess, smb2.Header{})
	if st := <-done; st != smb2.StatusCancelled {
		t.Errorf("CREATE = %#x, want CANCELLED", uint32(st))
	}
	waitClose(t, d, sess, tree, holder)
	if sess.OpenCount() != 0 || notifyRegCount(d) != 0 {
		t.Error("the cancelled CREATE left something behind")
	}
}
