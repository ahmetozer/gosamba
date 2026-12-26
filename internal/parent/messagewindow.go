package parent

import (
	"encoding/binary"
	"errors"
	"sync"

	"github.com/ahmetozer/gosamba/internal/smb2"
)

const (
	// maxCredits is how many credits a client may hold at once. grantCredits
	// bounds only what one response grants, which adds up when a client asks
	// for more than it spends on every request. 8192 is 512 MiB of requests in
	// flight, far more than a connection can use.
	maxCredits = 8192

	// messageWindowSize is how many message ids below the highest granted one
	// are remembered, in 8 KiB per connection. An unused id expires when it
	// falls out. The highest maxCredits ids can all be unused ones, so a
	// request may still come after the client has used 57344 later ids, which
	// is 3.5 GiB of transfers. No client is that late: it hands out ids and
	// writes to its one socket in nearly the same order. Expiring is for ids
	// that never come, because Linux before 5.1 leaves out those of a request
	// it could not send. MS-SMB2 §3.3.4.1.2 lets a server stop granting
	// credits instead, which would slow down such a client for good.
	messageWindowSize = 8 * maxCredits
)

var (
	errMessageIDUsed    = errors.New("message id was used before, possibly a replayed request")
	errMessageIDOutside = errors.New("message id is outside the credits granted")
)

// messageWindow is a connection's CommandSequenceWindow (MS-SMB2 §3.3.1.1): the
// message ids the client was granted and has not used yet. Every credit is one
// id, so the window grows by exactly the credits the responses grant, and every
// id works once. That is what makes a recorded request useless: neither the
// signature nor the encryption of a message stops it from being sent again, but
// both protect its id.
//
// Requests may use the ids in any order. The connection's read goroutine takes
// ids and its workers grant them, each before the response is queued, so a
// client can never use an id before the window knows it. mu is a leaf: nothing
// else is locked while it is held.
//
// The zero value is a window that is not in use, which is what a Connection has
// that did not come from Negotiate. It grants and accepts everything.
type messageWindow struct {
	mu      sync.Mutex
	started bool
	top     uint64 // one past the highest id granted
	free    int    // number of unused ids, which are the credits the client holds
	// unused has bit id%messageWindowSize set for every unused id among the
	// messageWindowSize ones below top.
	unused [messageWindowSize / 64]uint64
}

func messageBit(id uint64) (word int, bit uint64) {
	return int(id % messageWindowSize / 64), 1 << (id % 64)
}

// start begins the window right after the id of the NEGOTIATE request.
func (w *messageWindow) start(negotiateID uint64) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.started = true
	w.top = negotiateID + 1
}

// grant adds up to n ids and returns how many. It is fewer only when the client
// then holds maxCredits, so it can never leave a client without credits.
func (w *messageWindow) grant(n uint16) uint16 {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.started {
		return n
	}
	n = uint16(min(int(n), maxCredits-w.free))
	for range n {
		word, bit := messageBit(w.top)
		if w.unused[word]&bit == 0 { // otherwise it takes the place of an id that expires
			w.unused[word] |= bit
			w.free++
		}
		w.top++
	}
	return n
}

// take uses up count ids from first on, or none of them if any is not free.
func (w *messageWindow) take(first uint64, count uint16) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.started {
		return nil
	}
	// The subtractions wrap for an id at or above top, giving a huge number.
	if below := w.top - 1 - first; below >= messageWindowSize || uint64(count) > below+1 {
		return errMessageIDOutside
	}
	for id := first; id != first+uint64(count); id++ {
		if word, bit := messageBit(id); w.unused[word]&bit == 0 {
			return errMessageIDUsed
		}
	}
	for id := first; id != first+uint64(count); id++ {
		word, bit := messageBit(id)
		w.unused[word] &^= bit
	}
	w.free -= int(count)
	return nil
}

// grantFor returns the credits to put into the response to a request.
func (c *Connection) grantFor(req smb2.Header) uint16 {
	return c.window.grant(grantCredits(req.CreditCharge, req.CreditResponse))
}

// settleCredits enters the credits that a finished response grants into the
// window, and lowers them in msg if the client holds too many. It has to run
// before msg is signed or encrypted.
func (d *Dispatcher) settleCredits(msg []byte) {
	if d.Conn == nil {
		return
	}
	credits := msg[creditResponseOffset:]
	binary.LittleEndian.PutUint16(credits, d.Conn.window.grant(binary.LittleEndian.Uint16(credits)))
}

// creditResponseOffset is where an SMB2 header has its CreditResponse.
const creditResponseOffset = 14

// takeMessageIDs uses up the message ids of all requests in a frame. An error
// means that the connection has to end without executing any of them (MS-SMB2
// §3.3.5.2.3); bad is the header of the request at fault.
//
// A malformed chain is not an error here. Its good requests count; the caller
// then finds the bad one itself.
func (c *Connection) takeMessageIDs(frame []byte) (bad smb2.Header, err error) {
	for len(frame) >= smb2.HeaderSize {
		hdr, err := smb2.DecodeHeader(frame[:smb2.HeaderSize])
		if err != nil {
			return bad, nil
		}
		// CANCEL carries the id of the request it cancels and costs nothing.
		if hdr.Command != smb2.CommandCancel {
			charge := uint16(1)
			if c.Selection.Dialect != smb2.Dialect202 { // which has no multi-credit requests
				charge = max(charge, hdr.CreditCharge)
			}
			if err := c.window.take(hdr.MessageID, charge); err != nil {
				return hdr, err
			}
		}
		if hdr.NextCommand < smb2.HeaderSize || uint64(hdr.NextCommand) > uint64(len(frame)) {
			return bad, nil
		}
		frame = frame[hdr.NextCommand:]
	}
	return bad, nil
}
