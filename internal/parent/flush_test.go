package parent

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/ahmetozer/gosamba/internal/smb2"
	"github.com/ahmetozer/gosamba/internal/transport"
)

type flushRig struct {
	d    *Dispatcher
	sess *Session
	tree *Tree
	dir  string
}

func newFlushRig(t *testing.T) *flushRig {
	dir := t.TempDir()
	d, sess, tree := newChainDispatcher(t, dir)
	return &flushRig{d, sess, tree, dir}
}

// do runs one request in a frame of its own and returns its status and body.
func (r *flushRig) do(cmd smb2.Command, body []byte) (smb2.Status, []byte) {
	fd := r.d.forFrame(false)
	var buf bytes.Buffer
	fd.Dispatch(&buf, smb2.Header{Command: cmd, SessionID: r.sess.ID, TreeID: r.tree.ID}, body, nil)
	fd.flush(&buf)
	msg := buf.Bytes()[transport.FrameHeaderSize:]
	return smb2.Status(binary.LittleEndian.Uint32(msg[8:])), msg[smb2.HeaderSize:]
}

func (r *flushRig) create(t *testing.T, name string) [16]byte {
	t.Helper()
	st, body := r.do(smb2.CommandCreate, buildCreateBody(name, smb2.CreateDispositionOpenIf, 0,
		smb2.AccessGenericRead|smb2.AccessGenericWrite, nil))
	if st != smb2.StatusSuccess {
		t.Fatalf("create %s: %#x", name, uint32(st))
	}
	return [16]byte(body[64:80])
}

func buildFlushBody(id [16]byte) []byte {
	body := make([]byte, 24)
	body[0] = 24
	copy(body[8:], id[:])
	return body
}

// stopSync makes every sync report on started and wait for release.
func stopSync(t *testing.T) (started chan struct{}, release chan struct{}) {
	started, release = make(chan struct{}, 16), make(chan struct{})
	old := syncFile
	syncFile = func(f *os.File) error {
		started <- struct{}{}
		<-release
		return old(f)
	}
	t.Cleanup(func() { syncFile = old })
	return started, release
}

func inBackground(f func() smb2.Status) chan smb2.Status {
	done := make(chan smb2.Status, 1)
	go func() { done <- f() }()
	return done
}

func wantDone(t *testing.T, what string, done chan smb2.Status) {
	t.Helper()
	select {
	case st := <-done:
		if st != smb2.StatusSuccess {
			t.Errorf("%s: %#x", what, uint32(st))
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("%s is held up", what)
	}
}

func wantWaiting(t *testing.T, what string, done chan smb2.Status) {
	t.Helper()
	select {
	case st := <-done:
		t.Fatalf("%s did not wait, status %#x", what, uint32(st))
	case <-time.After(100 * time.Millisecond):
	}
}

func TestFlush_ReadsAndWritesGoOnButCloseWaits(t *testing.T) {
	r := newFlushRig(t)
	id := r.create(t, "band")
	started, release := stopSync(t)
	flush := func() smb2.Status { st, _ := r.do(smb2.CommandFlush, buildFlushBody(id)); return st }

	first := inBackground(flush)
	<-started
	second := inBackground(flush) // must not hold up the rest while it waits
	wantWaiting(t, "second FLUSH", second)
	wantDone(t, "WRITE during FLUSH", inBackground(func() smb2.Status {
		st, _ := r.do(smb2.CommandWrite, buildWriteBody(id, 0, []byte("data")))
		return st
	}))
	wantDone(t, "READ during FLUSH", inBackground(func() smb2.Status {
		st, body := r.do(smb2.CommandRead, buildReadBody(id, 0, 4))
		if !bytes.HasSuffix(body, []byte("data")) {
			t.Errorf("READ during FLUSH returned %q", body)
		}
		return st
	}))
	closed := inBackground(func() smb2.Status { st, _ := r.do(smb2.CommandClose, buildCloseBody(id)); return st })
	wantWaiting(t, "CLOSE", closed)
	wantWaiting(t, "FLUSH", first)
	close(release)
	wantDone(t, "FLUSH", first)
	wantDone(t, "CLOSE", closed)
	// CLOSE and the second FLUSH race; it may find the handle gone.
	if st := <-second; st != smb2.StatusSuccess && st != smb2.StatusInvalidParameter {
		t.Errorf("second FLUSH: %#x", uint32(st))
	}
}

func TestFlush_CoversWritesAlreadyRunning(t *testing.T) {
	r := newFlushRig(t)
	id := r.create(t, "band")
	started, release := stopSync(t)
	close(release)
	unlock := lockOpenForMessage(r.sess, smb2.CommandWrite, buildWriteBody(id, 0, []byte("x"))) // a WRITE in the middle of its pwrite
	flushed := inBackground(func() smb2.Status { st, _ := r.do(smb2.CommandFlush, buildFlushBody(id)); return st })
	wantWaiting(t, "FLUSH", flushed)
	if len(started) != 0 {
		t.Error("the sync began before the WRITE was done")
	}
	unlock()
	wantDone(t, "FLUSH", flushed)
}

// FLUSH, WRITE and CLOSE of one handle at once: whatever the order, a FLUSH or
// WRITE that succeeds had an open file, and what was acknowledged is in it.
func TestFlush_WithWriteAndCloseAtOnce(t *testing.T) {
	r := newFlushRig(t)
	for round := range 100 {
		name := fmt.Sprintf("f%d", round)
		id := r.create(t, name)
		const writers = 8
		var wg sync.WaitGroup
		var acknowledged [writers]bool
		for i := range writers {
			wg.Go(func() {
				st, _ := r.do(smb2.CommandWrite, buildWriteBody(id, uint64(i)*4096, bytes.Repeat([]byte{byte(i + 1)}, 4096)))
				acknowledged[i] = st == smb2.StatusSuccess
				if st != smb2.StatusSuccess && st != smb2.StatusInvalidParameter {
					t.Errorf("WRITE: %#x", uint32(st))
				}
			})
		}
		for range 3 {
			wg.Go(func() {
				if st, _ := r.do(smb2.CommandFlush, buildFlushBody(id)); st != smb2.StatusSuccess && st != smb2.StatusInvalidParameter {
					t.Errorf("FLUSH: %#x", uint32(st))
				}
			})
		}
		wg.Go(func() {
			time.Sleep(time.Duration(round) * 3 * time.Microsecond)
			if st, _ := r.do(smb2.CommandClose, buildCloseBody(id)); st != smb2.StatusSuccess {
				t.Errorf("CLOSE: %#x", uint32(st))
			}
		})
		wg.Wait()
		got, err := os.ReadFile(filepath.Join(r.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		for i, ok := range acknowledged {
			if ok && (len(got) < (i+1)*4096 || !bytes.Equal(got[i*4096:(i+1)*4096], bytes.Repeat([]byte{byte(i + 1)}, 4096))) {
				t.Fatalf("round %d: acknowledged write %d is not in the file", round, i)
			}
		}
	}
}
