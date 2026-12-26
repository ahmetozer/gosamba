package parent

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/ahmetozer/gosamba/internal/smb2"
	"github.com/ahmetozer/gosamba/internal/smb3"
	"github.com/ahmetozer/gosamba/internal/transport"
)

func TestMessageWindow(t *testing.T) {
	type take struct {
		first uint64
		count uint16
		want  error
	}
	used, outside := errMessageIDUsed, errMessageIDOutside
	for _, tc := range []struct {
		name  string
		start uint64
		grant uint16
		takes []take
	}{
		{"in order", 0, 3, []take{{1, 1, nil}, {2, 1, nil}, {3, 1, nil}, {4, 1, outside}}},
		{"out of order", 0, 3, []take{{3, 1, nil}, {1, 1, nil}, {2, 1, nil}}},
		{"replayed", 0, 3, []take{{1, 1, nil}, {1, 1, used}, {2, 1, nil}, {1, 1, used}}},
		{"NEGOTIATE replayed", 0, 3, []take{{0, 1, used}}},
		{"after an SMB1 NEGOTIATE", 1, 3, []take{{0, 1, used}, {1, 1, used}, {4, 1, nil}, {5, 1, outside}}},
		{"nothing granted", 0, 0, []take{{1, 1, outside}}},
		{"several credits", 0, 8, []take{{1, 4, nil}, {4, 1, used}, {5, 4, nil}, {8, 1, used}}},
		{"several credits, all of the window", 0, 128, []take{{1, 128, nil}, {128, 1, used}}},
		{"overlaps a used id", 0, 8, []take{{3, 1, nil}, {1, 3, used}, {3, 2, used}, {1, 2, nil}, {4, 5, nil}}},
		{"runs past the end", 0, 8, []take{{8, 2, outside}, {1, 9, outside}, {8, 1, nil}}},
		{"a refusal takes nothing", 0, 4, []take{{2, 1, nil}, {1, 2, used}, {1, 1, nil}}},
		{"far away", 0, 8, []take{{1 << 40, 1, outside}, {1<<64 - 1, 1, used}, {1 << 63, 1, outside}, {1, 65535, outside}}},
		{"ids wrap around", 1<<64 - 3, 4, []take{{1<<64 - 2, 4, nil}, {0, 1, used}, {2, 1, outside}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var w messageWindow
			w.start(tc.start)
			if got := w.grant(tc.grant); got != tc.grant {
				t.Fatalf("granted %d, want %d", got, tc.grant)
			}
			for i, k := range tc.takes {
				if err := w.take(k.first, k.count); !errors.Is(err, k.want) || (k.want == nil) != (err == nil) {
					t.Fatalf("request %d, ids %d+%d: %v, want %v", i, k.first, k.count, err, k.want)
				}
			}
		})
	}
}

// A client that keeps to the protocol is never refused, however it orders its
// requests and whatever they cost, and no id works twice.
func TestMessageWindow_ConformingClient(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	var w messageWindow
	w.start(0)
	credits, next := int(w.grant(1)), uint64(1)
	type request struct {
		first uint64
		count uint16
	}
	var delayed, answered []request
	most := 0
	for range 200_000 {
		// Give out ids in order, as clients do, but send up to 50 requests late,
		// by at most as many ids as the window allows.
		if credits > 0 {
			r := request{next, uint16(1 + rng.IntN(min(credits, 128)))}
			next, credits = next+uint64(r.count), credits-int(r.count)
			delayed = append(delayed, r)
		}
		if len(delayed) > 0 && (len(delayed) > 50 || credits == 0 || rng.IntN(2) == 0) {
			i := rng.IntN(len(delayed))
			if next-delayed[0].first > messageWindowSize-maxCredits-256 {
				i = 0
			}
			r := delayed[i]
			delayed = slices.Delete(delayed, i, i+1)
			if err := w.take(r.first, r.count); err != nil {
				t.Fatalf("ids %d+%d refused: %v", r.first, r.count, err)
			}
			if w.take(r.first+uint64(rng.IntN(int(r.count))), 1) == nil {
				t.Fatalf("an id of %d+%d worked twice", r.first, r.count)
			}
			answered = append(answered, r)
		}
		for len(answered) > 0 && rng.IntN(3) > 0 {
			credits += int(w.grant(grantCredits(answered[0].count, uint16(rng.IntN(600)))))
			answered = answered[1:]
		}
		most = max(most, credits)
		if credits == 0 && len(delayed) == 0 && len(answered) == 0 {
			t.Fatal("the client has no credits left")
		}
	}
	if most > maxCredits || most < maxCredits/2 {
		t.Errorf("the client held up to %d credits, want nearly %d", most, maxCredits)
	}
	if w.take(next+uint64(credits), 1) == nil {
		t.Error("an id beyond the credits was accepted")
	}
}

// A client that leaves out ids loses only those.
func TestMessageWindow_SkippedIDs(t *testing.T) {
	var w messageWindow
	w.start(0)
	w.grant(8)
	for id := uint64(2); id < 10*messageWindowSize; id++ {
		if id%100 == 0 {
			continue
		}
		if err := w.take(id, 1); err != nil {
			t.Fatalf("id %d: %v", id, err)
		}
		if w.grant(2) == 0 && w.free < maxCredits {
			t.Fatalf("no credit granted at id %d", id)
		}
	}
	if err := w.take(1, 1); err == nil {
		t.Error("an id far below the window was accepted")
	}
}

func TestMessageWindow_Concurrent(t *testing.T) {
	var w messageWindow
	w.start(0)
	w.grant(64)
	var wg sync.WaitGroup
	for g := range 64 {
		wg.Go(func() {
			if err := w.take(uint64(g+1), 1); err != nil {
				t.Error(err)
			}
			w.grant(1)
		})
	}
	wg.Wait()
	if w.free != 64 || w.top != 129 {
		t.Errorf("free %d, top %d; want 64 and 129", w.free, w.top)
	}
}

// windowClient is a rawClient on a connection that is logged in, with a file.
type windowClient struct {
	*rawClient
	path string
	conn *Connection // the server's side
	sess *Session
	tree uint32
	file [16]byte
	done <-chan struct{}
}

func newWindowClient(t *testing.T) *windowClient {
	t.Helper()
	dir := t.TempDir()
	opts := loginTestOptions(dir)
	opts.Sessions = NewSessionIndex()
	c, done := serveConnPair(t, context.Background(), opts)
	rc := newRawClient(t, c)
	rc.negotiate()
	id := rc.sessionSetup("alice", "test123", 0)
	opts.Sessions.mu.Lock()
	entry := opts.Sessions.byID[id]
	opts.Sessions.mu.Unlock()
	w := &windowClient{rawClient: rc, path: filepath.Join(dir, "f"), conn: entry.host.conn, sess: entry.sess, done: done}
	w.tree = rc.treeConnect(id, `\\srv\share`)
	w.file = rc.create(id, w.tree, "f")
	return w
}

// free returns how many credits the server thinks that the client holds.
func (w *windowClient) free() int {
	w.conn.window.mu.Lock()
	defer w.conn.window.mu.Unlock()
	return w.conn.window.free
}

// request builds one encrypted frame out of one or more messages.
func (w *windowClient) request(msgs ...[]byte) []byte {
	w.t.Helper()
	var chain []byte
	for i, m := range msgs {
		if i < len(msgs)-1 {
			m = append(m, make([]byte, padTo8(len(m))-len(m))...)
			binary.LittleEndian.PutUint32(m[smb2.NextCommandOffset:], uint32(len(m)))
		}
		chain = append(chain, m...)
	}
	sealed, err := smb3.EncryptTransform(uint16(smb2.CipherAES256GCM), w.sess.C2SCipherKey, w.sess.ID, chain)
	if err != nil {
		w.t.Fatal(err)
	}
	return sealed
}

func (w *windowClient) message(cmd smb2.Command, id uint64, charge, ask uint16, body []byte) []byte {
	msg := make([]byte, smb2.HeaderSize, smb2.HeaderSize+len(body))
	_ = smb2.EncodeHeader(msg, smb2.Header{Command: cmd, MessageID: id, CreditCharge: charge, CreditResponse: ask,
		SessionID: w.sess.ID, TreeID: w.tree})
	return append(msg, body...)
}

func (w *windowClient) write(id uint64, charge uint16, data string) []byte {
	return w.message(smb2.CommandWrite, id, charge, charge, buildWriteBody(w.file, 0, []byte(data)))
}

// recvEncrypted returns the headers of the next frame, or none once the
// server has ended the connection.
func (w *windowClient) recvEncrypted() (hdrs []smb2.Header) {
	w.t.Helper()
	_ = w.c.SetReadDeadline(time.Now().Add(10 * time.Second))
	frame, err := transport.ReadFrame(w.br, transport.MaxFrameSize)
	if err != nil {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			w.t.Fatal("the server neither answered nor ended the connection")
		}
		return nil
	}
	plain, _, err := smb3.DecryptTransform(uint16(smb2.CipherAES256GCM), w.sess.S2CCipherKey, frame)
	if err != nil {
		w.t.Fatal(err)
	}
	for {
		hdr, err := smb2.DecodeHeader(plain[:smb2.HeaderSize])
		if err != nil {
			w.t.Fatal(err)
		}
		hdrs = append(hdrs, hdr)
		if hdr.NextCommand == 0 {
			return hdrs
		}
		plain = plain[hdr.NextCommand:]
	}
}

// credits asks for n more credits and waits until they are granted.
func (w *windowClient) credits(n uint16) {
	w.t.Helper()
	w.sendFrame(w.request(w.message(smb2.CommandEcho, w.nextID(), 1, n+1, []byte{4, 0, 0, 0})))
	if hdrs := w.recvEncrypted(); len(hdrs) != 1 || hdrs[0].CreditResponse != n+1 {
		w.t.Fatalf("got %+v, want %d credits", hdrs, n+1)
	}
}

// Somebody who recorded an encrypted request sends it again.
func TestReplay_EncryptedRequest(t *testing.T) {
	for _, tc := range []struct {
		name   string
		record func(w *windowClient) []byte
	}{
		{"one request", func(w *windowClient) []byte { return w.request(w.write(w.nextID(), 1, "old")) }},
		{"several credits", func(w *windowClient) []byte {
			id := w.nextID()
			w.id += 3
			return w.request(w.write(id, 4, "old"))
		}},
		{"compound", func(w *windowClient) []byte {
			return w.request(w.message(smb2.CommandEcho, w.nextID(), 1, 1, []byte{4, 0, 0, 0}), w.write(w.nextID(), 1, "old"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWindowClient(t)
			w.credits(20)
			recorded := tc.record(w)
			w.sendFrame(slices.Clone(recorded))
			w.recvEncrypted()
			w.sendFrame(w.request(w.write(w.nextID(), 1, "new")))
			w.recvEncrypted()

			_ = transport.WriteFrame(w.c, recorded)
			if hdrs := w.recvEncrypted(); hdrs != nil {
				t.Errorf("the replayed request was answered: %+v", hdrs)
			}
			w.c.Close()
			<-w.done
			if got, _ := os.ReadFile(w.path); string(got) != "new" {
				t.Errorf("the file contains %q, so the replayed write was executed", got)
			}
		})
	}
}

func TestServeConn_MessageIDOutsideCredits(t *testing.T) {
	for _, tc := range []struct {
		name string
		send func(w *windowClient)
	}{
		{"one too far", func(w *windowClient) { w.sendFrame(w.request(w.write(w.id+22, 1, "x"))) }},
		{"charge runs too far", func(w *windowClient) { w.sendFrame(w.request(w.write(w.id+20, 3, "x"))) }},
		{"later in a chain", func(w *windowClient) {
			w.sendFrame(w.request(w.write(w.id+1, 1, "x"), w.write(w.id+22, 1, "x")))
		}},
		{"the same id twice in a chain", func(w *windowClient) {
			w.sendFrame(w.request(w.write(w.id+1, 1, "x"), w.write(w.id+1, 1, "x")))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWindowClient(t)
			w.credits(17)
			if n := w.free(); n != 21 { // TREE_CONNECT got 4
				t.Fatalf("the client holds %d credits, the test expects 21", n)
			}
			tc.send(w)
			if hdrs := w.recvEncrypted(); hdrs != nil {
				t.Errorf("the request was answered: %+v", hdrs)
			}
			w.c.Close()
			<-w.done
			if got, _ := os.ReadFile(w.path); len(got) != 0 {
				t.Errorf("the request was executed")
			}
		})
	}
}

// Real clients send many requests at once and not always in the order of their
// ids. CANCEL repeats the id of the request it is for.
func TestServeConn_AllCreditsInAnyOrder(t *testing.T) {
	w := newWindowClient(t)
	w.credits(17) // 21 in total, since TREE_CONNECT got 4
	first := w.id + 1
	order := rand.New(rand.NewPCG(3, 4)).Perm(17)
	for _, i := range order {
		w.sendFrame(w.request(w.message(smb2.CommandEcho, first+uint64(i), 1, 1, []byte{4, 0, 0, 0})))
	}
	w.sendFrame(w.request(w.write(first+17, 4, "all"))) // the last four
	for _, id := range []uint64{first, first + 17, 0, 1 << 60} {
		w.sendFrame(w.request(w.message(smb2.CommandCancel, id, 1, 0, []byte{4, 0, 0, 0})))
	}
	got := map[uint64]bool{}
	for range 18 {
		hdrs := w.recvEncrypted()
		if len(hdrs) != 1 || smb2.Status(hdrs[0].Status) != smb2.StatusSuccess {
			t.Fatalf("after %d responses: %+v", len(got), hdrs)
		}
		got[hdrs[0].MessageID] = true
	}
	if len(got) != 18 {
		t.Errorf("%d different requests answered, want 18", len(got))
	}
	// Everything was returned, so the next id is good as well.
	w.id = first + 20
	w.sendFrame(w.request(w.write(w.nextID(), 1, "end")))
	if w.recvEncrypted() == nil {
		t.Error("the connection ended")
	}
}

// Every member of a compounded response grants credits. macOS sends most of its
// requests as chains, so losing count here would end its connection.
func TestServeConn_CompoundResponsesGrantCredits(t *testing.T) {
	w := newWindowClient(t)
	before := w.free()
	echo := []byte{4, 0, 0, 0}
	for i := range 100 {
		w.sendFrame(w.request(w.message(smb2.CommandEcho, w.nextID(), 1, 1, echo), w.write(w.nextID(), 1, "x"),
			w.message(smb2.CommandEcho, w.nextID(), 1, 1, echo)))
		if hdrs := w.recvEncrypted(); len(hdrs) != 3 {
			t.Fatalf("chain %d: %d responses, want 3", i, len(hdrs))
		}
	}
	if got := w.free(); got != before {
		t.Errorf("the client holds %d credits after 100 chains, want %d as before", got, before)
	}
}

// The interim response and the final one of an async request both grant
// credits, and a client counts both.
func TestServeConn_AsyncResponsesGrantCredits(t *testing.T) {
	w := newWindowClient(t)
	w.credits(1)
	other := w.message(smb2.CommandCreate, w.nextID(), 1, 1, buildCreateBodyShare("", smb2.CreateDispositionOpen,
		smb2.CreateOptDirectoryFile, smb2.AccessGenericRead, 7, nil))
	w.sendFrame(w.request(other))
	w.recvEncrypted()
	var dir [16]byte
	w.sess.RangeOpens(func(o *Open) {
		if o.IsDir {
			dir = o.FileID
		}
	})
	const notifyID = 7
	if w.nextID() != notifyID {
		t.Fatalf("CHANGE_NOTIFY has id %d", w.id)
	}
	before := w.free()
	body := make([]byte, 32)
	body[0] = 32
	binary.LittleEndian.PutUint32(body[4:], 1024)
	copy(body[8:], dir[:])
	w.sendFrame(w.request(w.message(smb2.CommandChangeNotify, notifyID, 1, 1, body)))
	granted := 0
	for i := range 2 {
		if i == 1 {
			w.sendFrame(w.request(w.message(smb2.CommandCancel, notifyID, 0, 0, []byte{4, 0, 0, 0})))
		}
		hdrs := w.recvEncrypted()
		if len(hdrs) != 1 || hdrs[0].MessageID != notifyID {
			t.Fatalf("response %d: %+v", i, hdrs)
		}
		granted += int(hdrs[0].CreditResponse)
	}
	if got := w.free(); got != before-1+granted {
		t.Errorf("the window has %d ids, want %d", got, before-1+granted)
	}
}

// Some clients start with an SMB1 NEGOTIATE. The SMB2 one that follows normally
// has id 1, because the first response granted it.
func TestNegotiate_WindowAfterSMB1(t *testing.T) {
	for _, tc := range []struct {
		name  string
		smb1  bool
		id    uint64
		first uint64 // lowest id that must work, and
		last  uint64 // the highest, given one credit for NEGOTIATE
	}{
		{"SMB2 only", false, 0, 1, 1},
		{"SMB1 first", true, 1, 2, 2},
		{"SMB1 first, starting at 0", true, 0, 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			go func() {
				if tc.smb1 {
					_ = transport.WriteFrame(client, []byte("\xffSMBr"))
					_, _ = transport.ReadFrame(client, transport.MaxFrameSize)
				}
				frame := buildClientNegotiate311()
				binary.LittleEndian.PutUint64(frame[24:], tc.id)
				_ = transport.WriteFrame(client, frame)
				_, _ = transport.ReadFrame(client, transport.MaxFrameSize)
			}()
			conn, err := Negotiate(server, NegotiatorOptions{}, testLog())
			if err != nil {
				t.Fatal(err)
			}
			if conn.window.take(tc.id, 1) == nil {
				t.Error("the id of NEGOTIATE works again")
			}
			if conn.window.take(tc.last+1, 1) == nil {
				t.Error("an id beyond the credits works")
			}
			for id := tc.first; id <= tc.last; id++ {
				if err := conn.window.take(id, 1); err != nil {
					t.Errorf("id %d: %v", id, err)
				}
			}
		})
	}
}

func BenchmarkMessageWindow(b *testing.B) {
	var w messageWindow
	w.start(0)
	w.grant(512)
	id := uint64(1)
	for b.Loop() {
		if w.take(id, 16) != nil { // a transfer of 1 MiB
			b.Fatal("refused")
		}
		w.grant(16)
		id += 16
	}
}
