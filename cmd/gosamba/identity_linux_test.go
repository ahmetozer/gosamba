package main

import (
	"errors"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Root in a container can lack the right to act as others. Every access to a
// file would fail then, so the server says so at once.
func TestRun_NeedsTheRightToChangeUsers(t *testing.T) {
	const child = "GOSAMBA_TEST_NO_SETUID"
	if os.Getenv(child) != "" {
		err := run([]string{"--mdns=false", "-l", "127.0.0.1:99999", "-s", os.TempDir() + "=s", "-u", "u:pw:12345"})
		if err == nil || !strings.Contains(err.Error(), "CAP_SETUID") {
			t.Errorf("run ended with %v", err)
		}
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("only root loses anything here")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runtime.LockOSThread() // for good: the thread must not run anything else
		hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
		var caps [2]unix.CapUserData
		err := errors.Join(unix.Prctl(unix.PR_CAPBSET_DROP, unix.CAP_SETUID, 0, 0, 0), unix.Capget(&hdr, &caps[0]))
		caps[0].Inheritable = 0
		if err = errors.Join(err, unix.Capset(&hdr, &caps[0])); err != nil {
			t.Error(err)
			return
		}
		cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$")
		cmd.Env = append(os.Environ(), child+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%v\n%s", err, out)
		}
	}()
	<-done
}
