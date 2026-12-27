package parent

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"testing"
	"time"

	"github.com/ahmetozer/gosamba/internal/config"
	"github.com/ahmetozer/gosamba/internal/ntlm"
	"github.com/ahmetozer/gosamba/internal/smb2"
	"github.com/ahmetozer/gosamba/internal/transport"
)

// testWorkerShare names the share directory for a worker process that a test
// starts: reExecWorker runs the current executable, which is the test binary.
const testWorkerShare = "GOSAMBA_TEST_WORKER_SHARE"

// runTestWorker is the body of such a worker process; see TestMain.
func runTestWorker(dir string) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := RunWorker(context.Background(), log, transport.MaxFrameSize, loginTestOptions(dir)); err != nil {
		os.Exit(1)
	}
	os.Exit(0)
}

func loginTestOptions(dir string) ConnOptions {
	users := fixSessionUsers()
	for i := range users {
		users[i].SystemUID, users[i].SystemGID = os.Getuid(), os.Getgid()
	}
	return ConnOptions{
		MaxIOSize: 1 << 20,
		Users:     users,
		Shares:    []config.ShareConfig{{Name: "share", Path: dir}},
	}
}

func testAddr(ip string) net.Addr { return &net.TCPAddr{IP: net.ParseIP(ip), Port: 1234} }

func TestAdmission_Victim(t *testing.T) {
	for _, tc := range []struct {
		name  string
		addrs []string
		want  int // index of the one that has to go when the last one arrives
	}{
		{"the oldest of the address with the most", []string{"10.0.0.1", "10.0.0.2", "10.0.0.2", "10.0.0.3"}, 1},
		{"the oldest if all have the same number", []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4"}, 0},
		{"an address pushes out its own", []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.2"}, 1},
		{"an IPv6 host has a whole /64", []string{"2001:db8::1", "2001:db8:0:1::1", "10.0.0.1", "2001:db8:0:1::2"}, 1},
		{"IPv4 in IPv6 is one address each", []string{"::ffff:10.0.0.1", "::ffff:10.0.0.2", "10.0.0.2", "::ffff:10.0.0.3"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := &admission{maxPending: len(tc.addrs) - 1}
			var all []*admitted
			for i, addr := range tc.addrs {
				p, victim := a.admit(testAddr(addr))
				all = append(all, p)
				if last := i == len(tc.addrs)-1; !last && victim != nil {
					t.Fatalf("connection %d reached the limit", i)
				} else if last && victim != all[tc.want] {
					t.Fatalf("the wrong connection has to go, want number %d", tc.want)
				}
			}
		})
	}
}

func TestAdmission_LoggedInStays(t *testing.T) {
	a := &admission{maxPending: 2, maxTotal: 3}
	var in []*admitted
	for range 3 {
		p, victim := a.admit(testAddr("10.0.0.1"))
		if victim != nil || !p.login() {
			t.Fatal("no place although there is room")
		}
		in = append(in, p)
	}
	p, victim := a.admit(testAddr("10.0.0.2"))
	if victim != p {
		t.Fatal("a connection that is logged in was picked, or the total was exceeded")
	}
	if p.login() {
		t.Error("a refused connection could log in")
	}
	p.release() // counted only once
	in[0].release()
	in[0].release()
	if p, victim = a.admit(testAddr("10.0.0.2")); victim != nil {
		t.Error("the place of an ended connection was not given back")
	}
	p.release()
	if a.total != 2 || len(a.pending) != 0 {
		t.Errorf("total %d, pending %d; want 2 and 0", a.total, len(a.pending))
	}
}

// readUntilClosed reports whether the server ends the connection in time.
func readUntilClosed(c net.Conn, within time.Duration) bool {
	_ = c.SetReadDeadline(time.Now().Add(within))
	_, err := io.Copy(io.Discard, c)
	return err == nil || !os.IsTimeout(err)
}

func TestServeConn_LoginTimeout(t *testing.T) {
	opts := loginTestOptions(t.TempDir())
	opts.LoginTimeout = 300 * time.Millisecond
	for name, start := range map[string]func(*rawClient){
		"silent":              func(*rawClient) {},
		"half a message":      func(rc *rawClient) { _, _ = rc.c.Write([]byte{0, 0, 1, 0, 1, 2, 3}) },
		"only NEGOTIATE sent": func(rc *rawClient) { rc.negotiate() },
		"keeps sending": func(rc *rawClient) {
			go func() {
				_, _ = rc.c.Write([]byte{0, 0, 255, 0})
				for {
					if _, err := rc.c.Write([]byte{0}); err != nil {
						return
					}
					time.Sleep(20 * time.Millisecond)
				}
			}()
		},
	} {
		t.Run(name, func(t *testing.T) {
			client, done := serveConnPair(t, context.Background(), opts)
			start(newRawClient(t, client))
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("a connection without a login was kept")
			}
		})
	}
	t.Run("logged in", func(t *testing.T) {
		opts.LoginTimeout = 2 * time.Second // enough for a login on a slow machine
		client, done := serveConnPair(t, context.Background(), opts)
		rc := newRawClient(t, client)
		rc.negotiate()
		id := rc.sessionSetup("alice", "test123", 0)
		time.Sleep(opts.LoginTimeout + time.Second/2)
		rc.treeConnect(id, `\\srv\share`)
		client.Close()
		<-done
	})
}

func TestServeConn_MessageSizeBeforeLogin(t *testing.T) {
	big := []byte{0, 0xFF, 0xFF, 0xFF}
	t.Run("first message", func(t *testing.T) {
		client, _ := serveConnPair(t, context.Background(), loginTestOptions(t.TempDir()))
		_, _ = client.Write(big)
		if !readUntilClosed(client, 5*time.Second) {
			t.Error("a message of 16 MiB was accepted before NEGOTIATE")
		}
	})
	t.Run("after NEGOTIATE", func(t *testing.T) {
		client, _ := serveConnPair(t, context.Background(), loginTestOptions(t.TempDir()))
		newRawClient(t, client).negotiate()
		_, _ = client.Write(big)
		if !readUntilClosed(client, 5*time.Second) {
			t.Error("a message of 16 MiB was accepted before the login")
		}
	})
	t.Run("after the login", func(t *testing.T) {
		client, _ := serveConnPair(t, context.Background(), loginTestOptions(t.TempDir()))
		rc := newRawClient(t, client)
		rc.negotiate()
		id := rc.sessionSetup("alice", "test123", 0)
		tree := rc.treeConnect(id, `\\srv\share`)
		file := rc.create(id, tree, "f")
		rc.send(smb2.Header{Command: smb2.CommandWrite, MessageID: 5, SessionID: id, TreeID: tree},
			buildWriteBody(file, 0, make([]byte, 1<<20)))
		if st := rc.recvStatus(); st != smb2.StatusSuccess {
			t.Errorf("a write of 1 MiB failed: 0x%08X", uint32(st))
		}
	})
}

// The first message of every login that was begun is kept, so their number
// and size have to be limited together.
func TestServeConn_DataBeforeLogin(t *testing.T) {
	client, _ := serveConnPair(t, context.Background(), loginTestOptions(t.TempDir()))
	rc := newRawClient(t, client)
	rc.negotiate()
	token := make([]byte, 60<<10)
	copy(token, ntlm.Signature[:])
	token[8] = byte(ntlm.MessageTypeNegotiate)
	for i := range maxHalfOpenSessions {
		_, _, frame := sessionSetupFrame(token, uint64(i+1), 0)
		if transport.WriteFrame(client, frame) != nil {
			return
		}
		_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := transport.ReadFrame(rc.br, transport.MaxFrameSize); err != nil {
			return
		}
	}
	t.Error("the server accepted 3.8 MiB from a client that never logged in")
}

// loginOnce logs in and connects to the share on a new connection.
func loginOnce(t *testing.T, addr string) (*rawClient, uint64) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	rc := newRawClient(t, c)
	rc.negotiate()
	id := rc.sessionSetup("alice", "test123", 0)
	rc.treeConnect(id, `\\srv\share`)
	return rc, id
}

func TestListener_FloodWithoutLogin(t *testing.T) {
	for _, reExec := range []bool{false, true} {
		t.Run(fmt.Sprintf("worker processes %v", reExec), func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv(testWorkerShare, dir)
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			srv := &Listener{
				Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
				MaxFrame: transport.MaxFrameSize,
				ReExec:   reExec,
				Handler: func(ctx context.Context, c net.Conn, log *slog.Logger, maxFrame uint32) {
					ServeConn(ctx, c, log, maxFrame, loginTestOptions(dir))
				},
			}
			go srv.Serve(ctx, ln)

			before, id := loginOnce(t, ln.Addr().String())
			limit := pendingLoginLimit()
			if reExec {
				limit = maxPendingWorkers
			}
			var silent []net.Conn
			for range maxConcurrentWorkers + 10 {
				c, err := net.Dial("tcp", ln.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				silent = append(silent, c)
			}
			loginOnce(t, ln.Addr().String())

			for i, c := range silent[:len(silent)-limit] {
				if !readUntilClosed(c, time.Minute) {
					t.Fatalf("silent connection %d of %d is still open; the limit is %d", i, len(silent), limit)
				}
			}
			before.send(smb2.Header{Command: smb2.CommandEcho, MessageID: 4, SessionID: id}, []byte{4, 0, 0, 0})
			if st := before.recvStatus(); st != smb2.StatusSuccess {
				t.Errorf("the client that was logged in got 0x%08X", uint32(st))
			}
		})
	}
}
