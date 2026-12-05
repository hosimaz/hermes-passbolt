package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
)

const fakeKey = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nxxxx\n-----END PGP PRIVATE KEY BLOCK-----\n"

// The metadata-key trust decision is the security-relevant part: first sight
// pins, an unchanged key is a no-op, a CHANGED key fails closed unless
// --retrust was passed explicitly.
func TestDecidePin(t *testing.T) {
	const a = "aaaa1111bbbb2222cccc3333dddd4444eeee5555"
	const b = "9999888877776666555544443333222211110000"
	for _, tc := range []struct {
		name             string
		pinned, offered  string
		trusted, retrust bool
		want             string
		wantErr          bool
	}{
		{name: "first sight pins", offered: a, want: a},
		{name: "first sight pins even when unsigned", offered: a, want: a},
		{name: "unchanged is a no-op", pinned: a, offered: a, want: ""},
		{name: "case insensitive", pinned: a, offered: strings.ToUpper(a), want: ""},
		{name: "changed key is refused", pinned: a, offered: b, wantErr: true},
		{name: "changed key refused even if signed", pinned: a, offered: b, trusted: true, wantErr: true},
		{name: "retrust accepts the new key", pinned: a, offered: b, retrust: true, want: b},
		{name: "empty fingerprint is refused", offered: "", wantErr: true},
	} {
		got, err := decidePin(tc.pinned, tc.offered, tc.trusted, tc.retrust, "/x.pin")
		if (err != nil) != tc.wantErr {
			t.Fatalf("%s: err = %v, wantErr %v", tc.name, err, tc.wantErr)
		}
		if !tc.wantErr && got != tc.want {
			t.Fatalf("%s: pin = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestPinRoundTripIs0600(t *testing.T) {
	pin := filepath.Join(t.TempDir(), "sub", "metadata-key.pin")
	if got, err := readPin(pin); err != nil || got != "" {
		t.Fatalf("missing pin file: %q, %v; want empty and no error", got, err)
	}
	if err := writePin(pin, "abc123"); err != nil {
		t.Fatal(err)
	}
	if got, _ := readPin(pin); got != "abc123" {
		t.Fatalf("pin = %q, want abc123", got)
	}
	fi, err := os.Stat(pin)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("pin mode = %v, want 0600", fi.Mode().Perm())
	}
}

func clearEnv(t *testing.T) {
	for _, k := range append(credentialKeys, envResolved, "HERMES_HOME") {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
}

func resolved(t *testing.T, url string) {
	t.Setenv(envResolved, "1")
	t.Setenv(envURL, url)
	t.Setenv(envKey, fakeKey)
	t.Setenv(envPassphrase, "pass #with hash ")
	t.Setenv(envPin, "/data/passbolt/metadata-key.pin")
	t.Setenv(envProfile, "alpha")
}

func TestConfigComesOnlyFromThePlugin(t *testing.T) {
	clearEnv(t)
	// Without the plugin's marker the account in the environment is refused,
	// whatever it holds (it could be a gateway's or a shell's).
	t.Setenv(envURL, "https://ambient.example.com")
	t.Setenv(envKey, fakeKey)
	t.Setenv(envPassphrase, "x")
	t.Setenv(envPin, "/tmp/pin")
	if _, err := loadConfig(); err == nil || !strings.Contains(err.Error(), "hermes [-p <profile>] passbolt") {
		t.Fatalf("err = %v; want a refusal", err)
	}
	resolved(t, "https://vault-a.example.com/")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.URL != "https://vault-a.example.com" || cfg.Passphrase != "pass #with hash " || cfg.Profile != "alpha" {
		t.Fatalf("cfg = %+v", cfg)
	}
	if cfg.PinPath != "/data/passbolt/metadata-key.pin" || cfg.Source != "Hermes profile alpha" {
		t.Fatalf("cfg = %+v", cfg)
	}
}

func TestConfigRejectsBadValues(t *testing.T) {
	clearEnv(t)
	good := map[string]string{envURL: "https://x.example.com", envKey: fakeKey, envPassphrase: "x", envPin: "/p"}
	for name, change := range map[string]map[string]string{
		"no url":       {envURL: ""},
		"bad scheme":   {envURL: "ftp://x"},
		"no key":       {envKey: ""},
		"not armored":  {envKey: "not a key"},
		"no pass":      {envPassphrase: ""},
		"no pin":       {envPin: ""},
		"relative pin": {envPin: "pin"},
		"relative ca":  {envCAFile: "ca.pem"},
	} {
		vals := map[string]string{}
		for k, v := range good {
			vals[k] = v
		}
		for k, v := range change {
			vals[k] = v
		}
		if _, err := buildConfig(vals, "test"); err == nil {
			t.Fatalf("%s: no error", name)
		}
	}
}

func TestGeneratePassword(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		p, err := generatePassword(24)
		if err != nil {
			t.Fatal(err)
		}
		if len(p) != 24 {
			t.Fatalf("len = %d", len(p))
		}
		var l, u, d, s bool
		for _, r := range p {
			switch {
			case unicode.IsLower(r):
				l = true
			case unicode.IsUpper(r):
				u = true
			case unicode.IsDigit(r):
				d = true
			default:
				s = true
			}
		}
		if !(l && u && d && s) {
			t.Fatalf("%q is missing a character class", p)
		}
		if seen[p] {
			t.Fatal("repeated password")
		}
		seen[p] = true
	}
}

func TestResolveByNameAndFilter(t *testing.T) {
	es := []entry{
		{ID: "1", Name: "GitHub deploy", Username: "ci", URI: "https://github.com"},
		{ID: "2", Name: "Mail", Username: "bot@example.com"},
		{ID: "3", Name: "Mail", Username: "other@example.com"},
	}
	if id, err := resolveByName(es, "GitHub deploy"); err != nil || id != "1" {
		t.Fatalf("id=%q err=%v", id, err)
	}
	if _, err := resolveByName(es, "Mail"); err == nil || !strings.Contains(err.Error(), "several") {
		t.Fatalf("ambiguous name: err=%v", err)
	}
	if _, err := resolveByName(es, "nope"); err == nil {
		t.Fatal("missing name: no error")
	}
	if got := filterEntries(es, "GITHUB"); len(got) != 1 {
		t.Fatalf("filter = %v", got)
	}
	if got := filterEntries(es, ""); len(got) != 3 {
		t.Fatalf("empty filter = %v", got)
	}
}

func TestReadSecretKeepsTrailingSpaces(t *testing.T) {
	s, err := readSecret(strings.NewReader("p@ss word  \n"))
	if err != nil || s != "p@ss word  " {
		t.Fatalf("%q %v", s, err)
	}
}

func TestCommandFromArgv0(t *testing.T) {
	old := os.Args
	defer func() { os.Args = old }()
	os.Args = []string{"/usr/local/bin/passbolt-get", "--name", "x"}
	if c, a := command(); c != "get" || len(a) != 2 {
		t.Fatalf("%q %v", c, a)
	}
	os.Args = []string{"passbolt-helper-linux-amd64", "share", "--id", "x"}
	if c, a := command(); c != "share" || len(a) != 2 {
		t.Fatalf("%q %v", c, a)
	}
	os.Args = []string{"passbolt-helper", "rm"}
	if c, _ := command(); c != "" {
		t.Fatalf("unknown command dispatched as %q", c)
	}
}

func TestConfigShareDefaults(t *testing.T) {
	base := map[string]string{envURL: "https://x.example.com", envKey: fakeKey, envPassphrase: "x", envPin: "/p"}
	cfg, err := buildConfig(base, "test")
	if err != nil || cfg.ShareGroup != "" || cfg.ShareType != "owner" {
		t.Fatalf("%+v %v", cfg, err)
	}
	base[envShareGroup], base[envShareType] = "Ops", "READ"
	cfg, _ = buildConfig(base, "test")
	if cfg.ShareGroup != "Ops" || cfg.ShareType != "read" {
		t.Fatalf("%+v", cfg)
	}
	base[envShareType] = "admin"
	if cfg, _ = buildConfig(base, "test"); cfg.ShareType != "owner" {
		t.Fatalf("bad share type kept: %q", cfg.ShareType)
	}
}
