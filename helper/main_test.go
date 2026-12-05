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

// profile builds a Hermes home with a .env and a key file.
func profile(t *testing.T, home, url string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(home, "passbolt"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "passbolt", "private.asc"), []byte(fakeKey), 0o600); err != nil {
		t.Fatal(err)
	}
	env := "# comment\nOTHER=1\nexport PASSBOLT_URL=\"" + url + "/\"\n" +
		"PASSBOLT_PRIVATE_KEY_FILE=passbolt/private.asc\n" +
		"PASSBOLT_PASSPHRASE='pass #with hash '\n"
	if err := os.WriteFile(filepath.Join(home, ".env"), []byte(env), 0o600); err != nil {
		t.Fatal(err)
	}
}

func clearEnv(t *testing.T) {
	for _, k := range append(credentialKeys, envResolved, "HERMES_HOME") {
		t.Setenv(k, "")
		os.Unsetenv(k)
	}
}

func TestConfigComesFromTheActiveProfile(t *testing.T) {
	clearEnv(t)
	root := t.TempDir()
	t.Setenv("HOME", root)
	a := filepath.Join(root, ".hermes", "profiles", "alpha")
	b := filepath.Join(root, ".hermes", "profiles", "beta")
	profile(t, a, "https://vault-a.example.com")
	profile(t, b, "https://vault-b.example.com")

	// The ambient environment names a different account; it must be ignored.
	t.Setenv("PASSBOLT_URL", "https://ambient.example.com")

	for home, want := range map[string]string{a: "https://vault-a.example.com", b: "https://vault-b.example.com"} {
		t.Setenv("HERMES_HOME", home)
		cfg, err := loadConfig()
		if err != nil {
			t.Fatalf("%s: %v", home, err)
		}
		if cfg.URL != want {
			t.Fatalf("%s: URL = %q, want %q", home, cfg.URL, want)
		}
		if cfg.Passphrase != "pass #with hash " {
			t.Fatalf("passphrase = %q", cfg.Passphrase)
		}
		if !strings.HasPrefix(cfg.PinPath, filepath.Join(home, "passbolt")) {
			t.Fatalf("pin %q is not under the profile", cfg.PinPath)
		}
		if !strings.Contains(cfg.PinPath, strings.TrimPrefix(want, "https://")) {
			t.Fatalf("pin %q is not keyed by server", cfg.PinPath)
		}
	}
}

func TestNamedProfileNeverBorrowsTheAmbientAccount(t *testing.T) {
	clearEnv(t)
	root := t.TempDir()
	t.Setenv("HOME", root)
	named := filepath.Join(root, ".hermes", "profiles", "gamma")
	if err := os.MkdirAll(named, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HERMES_HOME", named)
	t.Setenv("PASSBOLT_URL", "https://ambient.example.com")
	t.Setenv("PASSBOLT_PRIVATE_KEY_FILE", "/nope")
	t.Setenv("PASSBOLT_PASSPHRASE", "x")
	_, err := loadConfig()
	if err == nil || !strings.Contains(err.Error(), "not configured for this Hermes profile") {
		t.Fatalf("err = %v; want a not-configured error", err)
	}
}

func TestDefaultProfileMayUseTheEnvironment(t *testing.T) {
	clearEnv(t)
	root := t.TempDir()
	t.Setenv("HOME", root)
	if err := os.MkdirAll(filepath.Join(root, ".hermes"), 0o700); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(root, "key.asc")
	os.WriteFile(keyPath, []byte(fakeKey), 0o600)
	t.Setenv("PASSBOLT_URL", "https://vault.example.com")
	t.Setenv("PASSBOLT_PRIVATE_KEY_FILE", keyPath)
	t.Setenv("PASSBOLT_PASSPHRASE", "x")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Source != "process environment" || cfg.URL != "https://vault.example.com" {
		t.Fatalf("cfg = %+v", cfg)
	}
}

func TestResolvedEnvironmentWins(t *testing.T) {
	clearEnv(t)
	root := t.TempDir()
	t.Setenv("HOME", root)
	home := filepath.Join(root, ".hermes", "profiles", "alpha")
	profile(t, home, "https://from-file.example.com")
	t.Setenv("HERMES_HOME", home)
	t.Setenv(envResolved, "1")
	t.Setenv("PASSBOLT_URL", "https://resolved.example.com")
	t.Setenv("PASSBOLT_PRIVATE_KEY_FILE", "passbolt/private.asc")
	t.Setenv("PASSBOLT_PASSPHRASE_FILE", "pp")
	os.WriteFile(filepath.Join(home, "pp"), []byte("from-file\n"), 0o600)
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.URL != "https://resolved.example.com" || cfg.Passphrase != "from-file" {
		t.Fatalf("cfg = %+v", cfg)
	}
}

func TestConfigRejectsBadValues(t *testing.T) {
	clearEnv(t)
	home := t.TempDir()
	keyPath := filepath.Join(home, "k")
	os.WriteFile(keyPath, []byte("not a key"), 0o600)
	for name, vals := range map[string]map[string]string{
		"no url":      {envKeyFile: keyPath, envPassphrase: "x"},
		"bad scheme":  {envURL: "ftp://x", envKeyFile: keyPath, envPassphrase: "x"},
		"no key":      {envURL: "https://x.example.com", envPassphrase: "x"},
		"not armored": {envURL: "https://x.example.com", envKeyFile: keyPath, envPassphrase: "x"},
	} {
		if _, err := buildConfig(home, vals, "test"); err == nil {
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
	home := t.TempDir()
	keyPath := filepath.Join(home, "k")
	os.WriteFile(keyPath, []byte(fakeKey), 0o600)
	base := map[string]string{envURL: "https://x.example.com", envKeyFile: keyPath, envPassphrase: "x"}
	cfg, err := buildConfig(home, base, "test")
	if err != nil || cfg.ShareGroup != "" || cfg.ShareType != "owner" {
		t.Fatalf("%+v %v", cfg, err)
	}
	base[envShareGroup], base[envShareType] = "Ops", "READ"
	cfg, _ = buildConfig(home, base, "test")
	if cfg.ShareGroup != "Ops" || cfg.ShareType != "read" {
		t.Fatalf("%+v", cfg)
	}
	base[envShareType] = "admin"
	if cfg, _ = buildConfig(home, base, "test"); cfg.ShareType != "owner" {
		t.Fatalf("bad share type kept: %q", cfg.ShareType)
	}
}
