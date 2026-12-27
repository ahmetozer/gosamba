package parent

import (
	"bytes"
	"testing"
	"time"

	"github.com/ahmetozer/gosamba/internal/smb2"
)

// replay sends the CREATE of a new deny-all durable file, marked as a replay.
func (c *idxConn) replay(t *testing.T, sess *Session, tree *Tree) (smb2.Status, *Open, []byte) {
	t.Helper()
	var buf bytes.Buffer
	c.hs.disp.handleCreate(&buf, smb2.Header{Command: smb2.CommandCreate, Flags: smb2.FlagReplayOperation,
		SessionID: sess.ID, TreeID: tree.ID}, replayedCreate(), sess)
	hdr, resp, ctxs := readCreateResponse(t, &buf)
	return smb2.Status(hdr.Status), sess.GetOpen(resp.FileID), ctxs
}

func replayedCreate() []byte {
	return buildCreateBodyShare("f", smb2.CreateDispositionCreate, 0, smb2.AccessGenericAll, shareNone,
		smb2.EncodeCreateContexts([]smb2.CreateContext{buildDH2Q(20 * time.Second), {Name: []byte("MxAc")}}))
}

func (c *idxConn) firstCreate(t *testing.T, sess *Session, tree *Tree) *Open {
	t.Helper()
	var buf bytes.Buffer
	c.hs.disp.handleCreate(&buf, smb2.Header{Command: smb2.CommandCreate, SessionID: sess.ID, TreeID: tree.ID},
		replayedCreate(), sess)
	hdr, resp, _ := readCreateResponse(t, &buf)
	if smb2.Status(hdr.Status) != smb2.StatusSuccess {
		t.Fatalf("CREATE = %#x", hdr.Status)
	}
	return sess.GetOpen(resp.FileID)
}

// TestFixReplay_CreateGetsItsHandleBack: a client that lost the response to a
// CREATE sends it again. It was run a second time and refused, because the first
// one had created the file and still held it.
func TestFixReplay_CreateGetsItsHandleBack(t *testing.T) {
	for _, drop := range []bool{false, true} {
		name := map[bool]string{false: "same connection", true: "after a drop"}[drop]
		t.Run(name, func(t *testing.T) {
			f := newIdxFixture(t)
			c := f.connect(t)
			sess, tree := c.auth(t, 1, "alice", "test123", 0)
			first := c.firstCreate(t, sess, tree)
			if drop {
				releaseConnOpens(c.hs.h.Sessions, f.dur)
				c = f.connect(t)
				sess, tree = c.auth(t, 1, "alice", "test123", 0)
			}
			st, o, ctxs := c.replay(t, sess, tree)
			if st != smb2.StatusSuccess || o != first {
				t.Fatalf("replay = %#x with handle %p, want the first one, %p", uint32(st), o, first)
			}
			if !hasContext(ctxs, tagDH2Q) || !hasContext(ctxs, []byte("MxAc")) {
				t.Error("the response lacks contexts that the first one had")
			}
			if o.File == nil || o.Tree != tree || !o.IsDurable || o.DurableTimeout != 20*time.Second || f.dur.len() != 1 {
				t.Errorf("the handle did not come back whole: %+v", o)
			}
			if sess.OpenCount() != 1 {
				t.Errorf("the session has %d handles, want 1", sess.OpenCount())
			}
			if st := c.closeOpen(t, sess, o); st != smb2.StatusSuccess || shareModeHeld(o) || f.dur.len() != 0 {
				t.Errorf("CLOSE = %#x, or it left something behind", uint32(st))
			}
		})
	}
}

// TestFixReplay_NothingToGetBack: if the first CREATE never arrived, the replay
// is the first.
func TestFixReplay_NothingToGetBack(t *testing.T) {
	f := newIdxFixture(t)
	c := f.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	st, o, _ := c.replay(t, sess, tree)
	if st != smb2.StatusSuccess || o == nil {
		t.Fatalf("CREATE = %#x", uint32(st))
	}
	c.closeOpen(t, sess, o)
}

// TestFixReplay_OnlyTheOwner: a CreateGuid must not lead into the handles of
// another session, still connected or not.
func TestFixReplay_OnlyTheOwner(t *testing.T) {
	f := newIdxFixture(t)
	c := f.connect(t)
	sess, tree := c.auth(t, 1, "alice", "test123", 0)
	first := c.firstCreate(t, sess, tree)

	bob := f.connect(t)
	bobSess, bobTree := bob.auth(t, 1, "bob", "hunter2", 0)
	refused := func(what string) {
		t.Helper()
		if st, _, _ := bob.replay(t, bobSess, bobTree); st != smb2.StatusDuplicateObjectID {
			t.Errorf("%s: replay by another user = %#x, want DUPLICATE_OBJECTID", what, uint32(st))
		}
		if first.File == nil || bobSess.OpenCount() != 0 {
			t.Errorf("%s: the handle moved", what)
		}
	}
	refused("connected")
	releaseConnOpens(c.hs.h.Sessions, f.dur)
	refused("waiting for its client")
	f.dur.Close()
}
