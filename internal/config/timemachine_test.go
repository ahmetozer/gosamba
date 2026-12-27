package config

import (
	"strings"
	"testing"
	"time"
)

func TestParseSize(t *testing.T) {
	for in, want := range map[string]uint64{
		"300G":   300 << 30,
		"2T":     2 << 40,
		"2tb":    2 << 40,
		"2TiB":   2 << 40,
		"1.5 G":  3 << 29,
		"1024K":  1 << 20,
		" 500M ": 500 << 20,
	} {
		if got, err := parseSize(in); err != nil || got != want {
			t.Errorf("parseSize(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	for _, in := range []string{"", "G", "300", "300B", "-1G", "+1G", "0G", "ten", "5X", "NaN", "InfG", "1e3G", "0x1G", "1K", "1..5G", "9999999P"} {
		if got, err := parseSize(in); err == nil {
			t.Errorf("parseSize(%q) = %d, want an error", in, got)
		}
	}
}

func TestTimeMachine_Settings(t *testing.T) {
	for _, tc := range []struct {
		name, server, share string
		want                string      // part of the error; empty if the settings are fine
		result              ShareConfig // the two settings, if they are fine
	}{
		{"on", "", "time_machine = true", "", ShareConfig{TimeMachine: true}},
		{"with a size", "", "time_machine = true\ntime_machine_max_size = \"300G\"", "", ShareConfig{TimeMachine: true, TimeMachineMaxSize: 300 << 30}},
		{"off", `durable_timeout = "0s"`, "time_machine = false\nread_only = true", "", ShareConfig{}},
		{"size without time_machine", "", `time_machine_max_size = "300G"`, "needs time_machine = true", ShareConfig{}},
		{"size with time_machine off", "", "time_machine = false\ntime_machine_max_size = \"300G\"", "needs time_machine = true", ShareConfig{}},
		{"read-only", "", "time_machine = true\nread_only = true", "read_only", ShareConfig{}},
		{"no durable handles", `durable_timeout = "0s"`, "time_machine = true", "durable_timeout", ShareConfig{}},
		{"bad size", "", "time_machine = true\ntime_machine_max_size = \"lots\"", `"lots"`, ShareConfig{}},
		{"empty size", "", "time_machine = true\ntime_machine_max_size = \"\"", "time_machine_max_size", ShareConfig{}},
		{"size without a unit", "", "time_machine = true\ntime_machine_max_size = \"300\"", "unit", ShareConfig{}},
		{"size without quotes", "", "time_machine = true\ntime_machine_max_size = 300", "double-quoted", ShareConfig{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := writeTemp(t, "[server]\n"+tc.server+"\n[[share]]\nname = \"backup\"\npath = \""+t.TempDir()+"\"\n"+tc.share+"\n")
			cfg, err := func() (cfg Config, err error) {
				file, err := ParseFile(p)
				if err != nil {
					return cfg, err
				}
				if cfg, err = Merge(CLI{}, file); err != nil {
					return cfg, err
				}
				return cfg, Validate(&cfg)
			}()
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				if s := cfg.Shares[0]; s.TimeMachine != tc.result.TimeMachine || s.TimeMachineMaxSize != tc.result.TimeMachineMaxSize {
					t.Errorf("share: %+v", s)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want an error with %q", err, tc.want)
			}
			if tc.want != "double-quoted" && !strings.Contains(err.Error(), `"backup"`) {
				t.Errorf("the error does not name the share: %v", err)
			}
		})
	}
	if Defaults().Server.DurableTimeout < time.Second {
		t.Error("the default durable_timeout does not suit time_machine")
	}
}
