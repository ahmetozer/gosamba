package parent

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"
)

// Limits on connections that have not logged in.
//
// Opening a connection costs a peer nothing, so everything the server spends on
// one before SESSION_SETUP succeeds has to be small and has to end on its own.
// None of these limits applies once a connection has logged in.
const (
	// loginTimeout is how long a connection may take from being accepted to
	// being logged in. The login itself is three round trips and well under
	// 10 KiB, which a very poor link still completes in seconds; the rest is
	// for a client that connects first and then asks the user for a password.
	loginTimeout = 60 * time.Second

	// maxLoginFrame bounds one message before the login. The largest a client
	// can need is a SESSION_SETUP, whose security buffer has a 16-bit length.
	maxLoginFrame = 66 << 10

	// maxLoginBytes bounds all messages before the login together, because
	// some of them are kept: the NEGOTIATE request, and the first NTLM message
	// of every login that was begun (up to maxHalfOpenSessions).
	maxLoginBytes = 256 << 10

	// loginReadBuffer is the size of the read buffer until the login; after it
	// the connection gets connReadBuffer.
	loginReadBuffer = 4 << 10
	connReadBuffer  = 64 << 10

	// maxPendingLogins is how many connections may be logging in at once. It
	// is far more than clients that all come back at once need, since each
	// stays only for a few round trips, and it bounds what strangers can make
	// the server hold to a few MiB.
	maxPendingLogins = 64

	// maxPendingWorkers takes its place when every connection is a process.
	// It leaves most of maxConcurrentWorkers to clients that are logged in.
	maxPendingWorkers = 32
)

// pendingLoginLimit is maxPendingLogins, or a quarter of the process's file
// descriptors where that is less, so that connections without a login cannot
// take the descriptors that clients need for their files.
func pendingLoginLimit() int {
	var lim syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
		return maxPendingLogins
	}
	return int(max(1, min(maxPendingLogins, uint64(lim.Cur)/4)))
}

// admission decides which connections a Listener keeps.
//
// Refusing new connections at a limit would let anybody lock everybody out by
// filling it. Instead a connection that has not logged in makes room for the
// new one: the oldest of the network that has the most of them (see victim). A
// peer that opens many connections pushes out its own, and to push out others
// it needs about as many addresses as the limit has places. A connection that
// has logged in is never closed for another one.
type admission struct {
	maxPending int
	maxTotal   int // of all connections; 0 means no limit

	mu      sync.Mutex
	total   int
	pending []*admitted // not logged in, oldest first
}

// admitted is one connection's place in an admission.
type admitted struct {
	adm     *admission
	network string

	// evict ends the connection. Only the accept loop sets and calls it.
	evict func()

	gone     bool // guarded by adm.mu: evicted or released
	loggedIn bool // guarded by adm.mu
}

// loginNetwork is what counts as one peer before the login. An IPv6 host can
// use any address of its /64, so that is the whole of it.
func loginNetwork(addr net.Addr) string {
	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return addr.String()
	}
	ip := ap.Addr().Unmap().WithZone("")
	if ip.Is4() {
		return ip.String()
	}
	p, _ := ip.Prefix(64)
	return p.String()
}

// admit takes a place for a new connection from addr. When that exceeds a
// limit, victim is the connection that has to go, which is no longer counted;
// it is the new one itself if nobody else can make room.
func (a *admission) admit(addr net.Addr) (p, victim *admitted) {
	p = &admitted{adm: a, network: loginNetwork(addr)}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.total++
	a.pending = append(a.pending, p)
	if len(a.pending) > a.maxPending || a.maxTotal > 0 && a.total > a.maxTotal {
		victim = a.victim()
		victim.leave()
	}
	return p, victim
}

// victim returns the oldest pending connection of the network that has the
// most of them. The caller holds a.mu and there is at least one.
func (a *admission) victim() *admitted {
	count := make(map[string]int)
	for _, p := range a.pending {
		count[p.network]++
	}
	v := a.pending[0]
	for _, p := range a.pending {
		if count[p.network] > count[v.network] {
			v = p
		}
	}
	return v
}

// login marks the connection as logged in. It reports false if the connection
// was already chosen to make room for another one. A nil receiver, which is a
// connection that no Listener accepted, is always fine.
func (p *admitted) login() bool {
	if p == nil {
		return true
	}
	p.adm.mu.Lock()
	defer p.adm.mu.Unlock()
	if p.gone {
		return false
	}
	p.stopPending()
	return true
}

// release gives the place back when the connection has ended.
func (p *admitted) release() {
	if p == nil {
		return
	}
	p.adm.mu.Lock()
	defer p.adm.mu.Unlock()
	p.leave()
}

func (p *admitted) leave() {
	if p.gone {
		return
	}
	p.stopPending()
	p.gone = true
	p.adm.total--
}

func (p *admitted) stopPending() {
	if p.loggedIn {
		return
	}
	p.loggedIn = true
	if i := slices.Index(p.adm.pending, p); i >= 0 {
		p.adm.pending = slices.Delete(p.adm.pending, i, i+1)
	}
}

// admittedKey is the context key under which the Listener hands a connection's
// place to its handler.
type admittedKey struct{}

func admittedFrom(ctx context.Context) *admitted {
	p, _ := ctx.Value(admittedKey{}).(*admitted)
	return p
}
