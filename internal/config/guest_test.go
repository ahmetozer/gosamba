package config

import (
	"strings"
	"testing"
)

// A guest session has no key, so a guest_ok share and required encryption
// cannot both be had.
func TestValidate_GuestAndEncryption(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		name, server string
		cli          CLI
		guestOK      bool
		refused      bool
	}{
		{"default", "", CLI{}, true, true},
		{"required", `encryption = "required"`, CLI{}, true, true},
		{"preferred", `encryption = "preferred"`, CLI{}, true, false},
		{"off", `encryption = "off"`, CLI{}, true, false},
		{"--no-encryption", `encryption = "required"`, CLI{NoEncryption: &yes}, true, false},
		{"--no-encryption=false", "", CLI{NoEncryption: &no}, true, true},
		{"no guests", "", CLI{}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			guest := ""
			if tc.guestOK {
				guest = "guest_ok = true"
			}
			file, err := ParseFile(writeTemp(t, "[server]\n"+tc.server+"\n[[share]]\nname = \"public\"\npath = \""+t.TempDir()+"\"\n"+guest+"\n"))
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := Merge(tc.cli, file)
			if err != nil {
				t.Fatal(err)
			}
			err = Validate(&cfg)
			if !tc.refused {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil {
				t.Fatal("accepted")
			}
			for _, part := range []string{`"public"`, `"preferred"`, `"off"`, "--no-encryption", "remove guest_ok"} {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("the error lacks %s: %v", part, err)
				}
			}
		})
	}
}
