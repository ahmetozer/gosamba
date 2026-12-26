package identity

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func needRoot(t testing.TB) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("switching to another system user needs root")
	}
}

func user(t testing.TB, uid, gid int, groups ...int) *Identity {
	t.Helper()
	needRoot(t)
	id, err := New(uid, gid, groups)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// credentials describes the calling thread as the kernel sees it. The file stays
// bound to the thread that opened it, so the goroutine must not move meanwhile.
func credentials() string {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	data, err := os.ReadFile("/proc/thread-self/status")
	if err != nil {
		return err.Error()
	}
	return credentialLines(string(data))
}

func credentialLines(status string) string {
	var lines []string
	for line := range strings.Lines(status) {
		for _, field := range []string{"Uid:", "Gid:", "Groups:", "CapEff:"} {
			if strings.HasPrefix(line, field) {
				lines = append(lines, strings.Join(strings.Fields(line), " "))
			}
		}
	}
	return strings.Join(lines, ", ")
}

func TestDo_ActsAsUser(t *testing.T) {
	id := user(t, 65534, 65533, 4000000000%math.MaxInt32, 20, 4)
	before := credentials()
	if err := id.Check(); err != nil {
		t.Fatal(err)
	}
	var inside string
	if err := id.Do(func() { inside = credentials() }); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("Uid: 0 65534 0 65534, Gid: 0 65533 0 65533, Groups: 4 20 %d, CapEff: 0000000000000000", 4000000000%math.MaxInt32)
	if inside != want {
		t.Errorf("inside Do: %s\nwant       %s", inside, want)
	}
	if after := credentials(); after != before {
		t.Errorf("after Do: %s\nbefore    %s", after, before)
	}
}

// reachableDir is an empty directory that id can enter. t.TempDir is closed to
// other users, and $TMPDIR can be.
func reachableDir(t *testing.T, id *Identity) string {
	t.Helper()
	for _, base := range []string{os.TempDir(), "/tmp"} {
		dir, err := os.MkdirTemp(base, "gosamba-identity")
		if err != nil {
			continue
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		_ = os.Chmod(dir, 0o755)
		_ = id.Do(func() { _, err = os.Stat(dir + "/.") })
		if err == nil {
			return dir
		}
	}
	t.Skip("no temporary directory that other users can enter")
	return ""
}

func TestDo_Files(t *testing.T) {
	id := user(t, 1, 1, 60)
	dir := reachableDir(t, id)
	secret, shared := filepath.Join(dir, "secret"), filepath.Join(dir, "shared")
	for path, mode := range map[string]os.FileMode{secret: 0o600, shared: 0o640} {
		if err := errors.Join(os.WriteFile(path, []byte("x"), mode), os.Chown(path, 2, 60)); err != nil {
			t.Fatal(err)
		}
	}
	err := id.Do(func() {
		if _, err := os.ReadFile(secret); !os.IsPermission(err) {
			t.Errorf("read of somebody else's file: %v", err)
		}
		if _, err := os.ReadFile(shared); err != nil {
			t.Errorf("read through a supplementary group: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, "new"), nil, 0o600); !os.IsPermission(err) {
			t.Errorf("create in root's directory: %v", err)
		}
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestNew_InvalidIDs(t *testing.T) {
	for _, n := range []int64{-1, math.MaxUint32, math.MaxUint32 + 1} {
		if int64(int(n)) != n {
			continue // cannot be expressed on this platform
		}
		for name, ids := range map[string][3]int{"uid": {int(n), 1, 1}, "gid": {1, int(n), 1}, "group": {1, 1, int(n)}} {
			if _, err := New(ids[0], ids[1], ids[2:]); err == nil {
				t.Errorf("%s %d accepted", name, n)
			}
		}
	}
}

func TestDo_FailsClosed(t *testing.T) {
	ran := func() { t.Error("the function ran without the user's identity") }
	if err := (*Identity)(nil).Do(ran); !errors.Is(err, ErrNotSet) {
		t.Errorf("without an identity: %v", err)
	}

	id := user(t, 65534, 65534)
	other := user(t, 1, 1)
	err := id.Do(func() {
		if err := other.Do(ran); !errors.Is(err, ErrNested) {
			t.Errorf("nested call for another user: %v", err)
		}
		nested := -1
		if err := id.Do(func() { nested = os.Geteuid() }); err != nil || nested != 65534 {
			t.Errorf("nested call for the same user: uid %d, %v", nested, err)
		}
		if got := os.Geteuid(); got != 65534 {
			t.Errorf("uid %d after the nested call", got)
		}
	})
	if err != nil {
		t.Fatal(err)
	}

	defer func(was Identity) { server = was }(server)
	server.uid = 1000
	if err := id.Do(ran); !errors.Is(err, ErrNotRoot) {
		t.Errorf("server that is not root: %v", err)
	}
	server.uid = 65534
	did := false
	if err := errors.Join(id.Do(func() { did = true }), id.Check()); err != nil || !did {
		t.Errorf("the server's own user: ran %v, %v", did, err)
	}
}

// A process can be set up so that a thread keeps root's capabilities when its
// user changes. File permissions would mean nothing then.
func TestCheck_CapabilitiesKept(t *testing.T) {
	id := user(t, 65534, 65534)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	before, err := unix.PrctlRetInt(unix.PR_GET_SECUREBITS, 0, 0, 0, 0)
	if err != nil {
		t.Skip(err)
	}
	const noSetuidFixup = 1 << 2 // SECBIT_NO_SETUID_FIXUP
	if err := unix.Prctl(unix.PR_SET_SECUREBITS, uintptr(before|noSetuidFixup), 0, 0, 0); err != nil {
		t.Skip("cannot set up the thread:", err)
	}
	defer func() {
		if err := unix.Prctl(unix.PR_SET_SECUREBITS, uintptr(before), 0, 0, 0); err != nil {
			t.Fatal(err)
		}
	}()
	if err := id.Check(); err == nil || !strings.Contains(err.Error(), "capabilities") {
		t.Errorf("a thread that keeps root's capabilities: %v", err)
	}
}

func TestDo_RestoresAfterPanic(t *testing.T) {
	id := user(t, 65534, 65534)
	before := credentials()
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the panic got lost")
			}
		}()
		_ = id.Do(func() { panic("bug") })
	}()
	if after := credentials(); after != before {
		t.Errorf("after the panic: %s\nbefore           %s", after, before)
	}
}

// mainThreadLost is set once a test has made the runtime give up the main
// thread. It cannot end like the others, so it stays parked with the identity it
// had.
var mainThreadLost bool

// allThreads fails the test if any thread of the process has other credentials
// than the server.
func allThreads(t *testing.T, want string) {
	t.Helper()
	tasks, err := filepath.Glob("/proc/self/task/*/status")
	if err != nil || len(tasks) == 0 {
		t.Fatalf("threads: %v, %v", tasks, err)
	}
	for _, task := range tasks {
		if mainThreadLost && task == fmt.Sprintf("/proc/self/task/%d/status", os.Getpid()) {
			continue
		}
		if data, err := os.ReadFile(task); err == nil {
			if got := credentialLines(string(data)); got != want {
				t.Errorf("%s: %s\nwant %s", task, got, want)
			}
		}
	}
}

// Threads block and start all the time under load. None may pass a user's
// identity on, neither to another goroutine nor to a new thread.
func TestDo_NoLeakUnderLoad(t *testing.T) {
	users := []*Identity{user(t, 65534, 65534, 4), user(t, 1, 1, 20, 60), user(t, 2, 2)}
	before := credentials()
	deadline := time.Now().Add(500 * time.Millisecond)
	var wg sync.WaitGroup
	for i := range 48 {
		wg.Go(func() {
			id := users[i%len(users)]
			for round := 0; time.Now().Before(deadline); round++ {
				if i%4 == 3 { // work of the server between the users
					if uid, gid := os.Geteuid(), os.Getegid(); uid != 0 || gid != int(server.gid) {
						t.Errorf("server work ran as %d:%d", uid, gid)
						return
					}
					if got := credentials(); got != before {
						t.Errorf("server work ran as %s", got)
						return
					}
					continue
				}
				err := id.Do(func() {
					if got := uint32(os.Geteuid()); got != id.uid {
						t.Errorf("uid %d, want %d", got, id.uid)
					}
					switch round % 3 {
					case 0: // a goroutine started here belongs to the server
						done := make(chan string)
						go func() { done <- credentials() }()
						if got := <-done; got != before {
							t.Errorf("new goroutine ran as %s", got)
						}
					case 1: // the thread gets parked
						time.Sleep(time.Microsecond)
					case 2: // a system call that blocks lets the scheduler start threads
						_ = unix.Nanosleep(&unix.Timespec{Nsec: 100_000}, nil)
					}
					if got := uint32(os.Getegid()); got != id.gid {
						t.Errorf("gid %d, want %d", got, id.gid)
					}
				})
				if err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	allThreads(t, before)
}

// A thread that cannot get its identity back must not run anything else.
func TestDo_RestoreFails(t *testing.T) {
	id := user(t, 65534, 65534)
	before := credentials()
	defer func(was func() error) { restore = was }(restore)
	restore = func() error { return errors.New("for the test") }

	for _, f := range []func(){func() {}, func() { panic("bug") }} {
		var tids []int
		for range 3 {
			cleanedUp, tid := false, 0
			done := make(chan struct{})
			go func() {
				defer close(done)
				defer func() { cleanedUp = true }()
				_ = id.Do(func() { tid = unix.Gettid(); f() })
				t.Error("the goroutine went on")
			}()
			<-done
			if !cleanedUp {
				t.Error("deferred calls did not run")
			}
			if tid == os.Getpid() {
				mainThreadLost = true
			} else {
				tids = append(tids, tid)
			}
		}
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			tids = slices.DeleteFunc(tids, func(tid int) bool {
				_, err := os.Stat(fmt.Sprintf("/proc/self/task/%d", tid))
				return os.IsNotExist(err)
			})
			if len(tids) == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("threads %v still exist", tids)
			}
		}
	}
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() {
			if got := credentials(); got != before {
				t.Errorf("goroutine runs as %s", got)
			}
		})
	}
	wg.Wait()
}

// Calls that wait hold a thread each, and too many threads end the process.
func TestDo_LimitsThreads(t *testing.T) {
	id, other := user(t, 65534, 65534), user(t, 1, 1)
	wait, inside := make(chan struct{}), make(chan struct{}, 2*maxPerUser)
	var wg sync.WaitGroup
	for range 2 * maxPerUser {
		wg.Go(func() {
			if err := id.Do(func() { inside <- struct{}{}; <-wait }); err != nil {
				t.Error(err)
			}
		})
	}
	for range maxPerUser {
		<-inside
	}
	time.Sleep(20 * time.Millisecond)
	if n := len(inside); n != 0 {
		t.Errorf("%d calls beyond the limit run", n)
	}
	if err := other.Do(func() {}); err != nil { // must not wait
		t.Error(err)
	}
	close(wait)
	wg.Wait()
	if len(total) != 0 {
		t.Errorf("%d calls are still counted", len(total))
	}
	// A nested call needs no place of its own, or full places would block.
	wait = make(chan struct{})
	for range maxPerUser {
		wg.Go(func() {
			_ = id.Do(func() {
				inside <- struct{}{}
				<-wait
				_ = id.Do(func() {})
			})
		})
	}
	for len(inside) < 2*maxPerUser {
		time.Sleep(time.Millisecond)
	}
	close(wait)
	wg.Wait()
}

func BenchmarkDo(b *testing.B) {
	for _, bm := range []struct {
		name string
		id   *Identity
	}{{"other user", user(b, 65534, 65534, 4, 20, 100)}, {"own user", user(b, 0, 0)}} {
		b.Run(bm.name, func(b *testing.B) {
			for b.Loop() {
				if err := bm.id.Do(func() {}); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
