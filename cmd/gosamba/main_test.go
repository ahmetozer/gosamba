package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

func TestNTHashFromReader(t *testing.T) {
	// Reference value computed by internal/userdb.NTHash for "s3cret".
	const want = "d4c619cb16d4632b275658316a7e657e"

	cases := map[string]string{
		"trailing newline": "s3cret\n",
		"no newline":       "s3cret",
		"crlf":             "s3cret\r\n",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := nthashFromReader(strings.NewReader(in))
			if err != nil {
				t.Fatal(err)
			}
			if got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

func TestNTHashFromReader_Empty(t *testing.T) {
	if _, err := nthashFromReader(strings.NewReader("\n")); err == nil {
		t.Fatal("expected error for empty password")
	}
}

// The warning names the shares for Time Machine, if there are any.
func TestRun_WarningNamesTimeMachineShare(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("connections only get their own process when running as root")
	}
	config := t.TempDir() + "/gosamba.toml"
	text := fmt.Sprintf("[[share]]\nname = \"backup\"\npath = %q\ntime_machine = true\n", t.TempDir())
	if err := os.WriteFile(config, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	for user, want := range map[string]bool{"u:pw:12345": true, "u:pw": false} {
		out := runUntilListen(t, "-c", config, "-s", t.TempDir()+"=photos", "-u", user)
		if got := strings.Contains(out, "backup"); got != want {
			t.Errorf("%s: share named: %v, want %v:\n%s", user, got, want, out)
		}
		if strings.Contains(out, "photos") {
			t.Errorf("%s: names a share that is not for Time Machine:\n%s", user, out)
		}
	}
}

// runUntilListen returns what the server logs until it tries to listen. The
// unusable port ends it there.
func runUntilListen(t *testing.T, args ...string) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderr := os.Stderr
	os.Stderr = w
	err = run(append([]string{"--mdns=false", "-l", "127.0.0.1:99999"}, args...))
	os.Stderr = stderr
	w.Close()
	out, _ := io.ReadAll(r)
	r.Close()
	if err == nil || !strings.Contains(err.Error(), "listen") {
		t.Fatalf("run ended with %v, want a listen error", err)
	}
	return string(out)
}

// TestRun_WarnsAboutSystemUser proves the start-up log says what a non-root
// system_user costs and what to do instead.
func TestRun_WarnsAboutSystemUser(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("connections only get their own process when running as root")
	}
	for user, want := range map[string]int{"u:pw:12345": 1, "u:pw": 0} {
		out := runUntilListen(t, "-s", t.TempDir()+"=s", "-u", user)
		if got := strings.Count(out, "run gosamba as the account"); got != want {
			t.Errorf("%s: %d warnings, want %d:\n%s", user, got, want, out)
		}
	}
}
