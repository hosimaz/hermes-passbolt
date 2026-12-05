package main

import (
	"bufio"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Config is one Passbolt account: the one that belongs to the active Hermes
// profile.
type Config struct {
	HermesHome string
	URL        string
	PrivateKey string // armored
	Passphrase string
	TOTPSecret string // optional: base32 TOTP seed, for an account with TOTP MFA
	CAFile     string // optional: extra CA bundle (PEM) for a private CA
	PinPath    string
	ShareGroup string // default group new resources are shared with
	ShareType  string // its permission: read | update | owner
	Source     string // where the account came from, for status output
}

// Environment variable names. The *_FILE paths may be relative; they are then
// taken relative to the profile's HERMES_HOME.
const (
	envURL            = "PASSBOLT_URL"
	envKeyFile        = "PASSBOLT_PRIVATE_KEY_FILE"
	envKeyFileAlias   = "PASSBOLT_GPG_PRIVATE_KEY_FILE" // accepted for older setups
	envPassphrase     = "PASSBOLT_PASSPHRASE"
	envPassphraseFile = "PASSBOLT_PASSPHRASE_FILE"
	envTOTP           = "PASSBOLT_TOTP_SECRET"
	envCAFile         = "PASSBOLT_CA_FILE"
	envPin            = "PASSBOLT_METADATA_PIN"
	envShareGroup     = "PASSBOLT_SHARE_GROUP"
	envShareType      = "PASSBOLT_SHARE_TYPE"
	// Set by the Hermes plugin when it has already resolved the account for the
	// profile it is serving and passes it in the environment. The helper then
	// reads the environment only.
	envResolved = "PASSBOLT_RESOLVED"
)

var credentialKeys = []string{
	envURL, envKeyFile, envKeyFileAlias, envPassphrase, envPassphraseFile, envTOTP, envCAFile, envPin, envShareGroup, envShareType,
}

// hermesHome is the active profile's home: HERMES_HOME (Hermes sets it for the
// processes a profile spawns), else ~/.hermes.
func hermesHome() string {
	if h := strings.TrimSpace(os.Getenv("HERMES_HOME")); h != "" {
		return expandHome(h)
	}
	return defaultHermesHome()
}

func defaultHermesHome() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".hermes"
	}
	return filepath.Join(home, ".hermes")
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(p, "~"))
		}
	}
	return p
}

// isDefaultHome reports whether home is the default profile's home. Only the
// default profile may take its account from the ambient process environment:
// a named profile that read it would silently borrow whatever account the
// gateway (or the shell) was started with.
func isDefaultHome(home string) bool {
	a, errA := filepath.Abs(home)
	b, errB := filepath.Abs(defaultHermesHome())
	if errA != nil || errB != nil {
		return home == defaultHermesHome()
	}
	if ra, err := filepath.EvalSymlinks(a); err == nil {
		a = ra
	}
	if rb, err := filepath.EvalSymlinks(b); err == nil {
		b = rb
	}
	return a == b
}

// parseDotenv reads KEY=value lines. `export` prefixes and one level of
// matching quotes are accepted; an inline # is kept (it is legal in a
// passphrase).
func parseDotenv(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, _ := strings.Cut(line, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if k == "" {
			continue
		}
		if len(v) >= 2 && v[0] == v[len(v)-1] && (v[0] == '"' || v[0] == '\'') {
			v = v[1 : len(v)-1]
		}
		out[k] = v
	}
	return out, sc.Err()
}

// loadConfig resolves the active profile's account.
//
// One source supplies the whole account, never a mix:
//
//  1. PASSBOLT_RESOLVED=1: the environment (the Hermes plugin resolved it).
//  2. The profile's own HERMES_HOME/.env, when it sets PASSBOLT_URL.
//  3. The process environment, but ONLY for the default profile (~/.hermes).
//
// There is deliberately no fallback to a per-OS-user file such as the
// go-passbolt-cli config: every profile on the host would share it.
func loadConfig() (*Config, error) {
	home := hermesHome()
	var vals map[string]string
	var source string

	switch {
	case os.Getenv(envResolved) == "1":
		vals, source = fromEnviron(), "environment (resolved by the Hermes plugin)"
	default:
		envPath := filepath.Join(home, ".env")
		file, err := parseDotenv(envPath)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("reading %s: %w", envPath, err)
		}
		if strings.TrimSpace(file[envURL]) != "" {
			vals, source = file, envPath
		} else if isDefaultHome(home) && strings.TrimSpace(os.Getenv(envURL)) != "" {
			vals, source = fromEnviron(), "process environment"
		} else {
			return nil, fmt.Errorf("Passbolt is not configured for this Hermes profile: set %s (and %s, %s) in %s",
				envURL, envKeyFile, envPassphrase, envPath)
		}
	}
	return buildConfig(home, vals, source)
}

func fromEnviron() map[string]string {
	out := map[string]string{}
	for _, k := range credentialKeys {
		if v, ok := os.LookupEnv(k); ok {
			out[k] = v
		}
	}
	return out
}

func buildConfig(home string, vals map[string]string, source string) (*Config, error) {
	get := func(k string) string { return strings.TrimSpace(vals[k]) }
	cfg := &Config{HermesHome: home, Source: source}

	cfg.URL = strings.TrimRight(get(envURL), "/")
	if cfg.URL == "" {
		return nil, fmt.Errorf("missing %s (%s)", envURL, source)
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("%s must be an http(s) URL, got %q", envURL, cfg.URL)
	}

	keyFile := get(envKeyFile)
	if keyFile == "" {
		keyFile = get(envKeyFileAlias)
	}
	if keyFile == "" {
		return nil, fmt.Errorf("missing %s (%s)", envKeyFile, source)
	}
	warnIfShared(resolvePath(home, keyFile))
	b, err := os.ReadFile(resolvePath(home, keyFile))
	if err != nil {
		return nil, fmt.Errorf("reading the private key %s: %w", resolvePath(home, keyFile), err)
	}
	if !strings.Contains(string(b), "BEGIN PGP PRIVATE KEY BLOCK") {
		return nil, fmt.Errorf("%s is not an armored PGP private key", resolvePath(home, keyFile))
	}
	cfg.PrivateKey = string(b)

	cfg.Passphrase = vals[envPassphrase] // not trimmed: a passphrase may end in a space
	if cfg.Passphrase == "" {
		if pf := get(envPassphraseFile); pf != "" {
			warnIfShared(resolvePath(home, pf))
			pb, err := os.ReadFile(resolvePath(home, pf))
			if err != nil {
				return nil, fmt.Errorf("reading %s: %w", envPassphraseFile, err)
			}
			cfg.Passphrase = strings.TrimSuffix(strings.TrimSuffix(string(pb), "\n"), "\r")
		}
	}
	if cfg.Passphrase == "" {
		return nil, fmt.Errorf("missing %s or %s (%s)", envPassphrase, envPassphraseFile, source)
	}

	cfg.TOTPSecret = get(envTOTP)
	cfg.ShareGroup = get(envShareGroup)
	cfg.ShareType = strings.ToLower(get(envShareType))
	if _, ok := permTypes[cfg.ShareType]; !ok {
		cfg.ShareType = "owner"
	}
	if ca := get(envCAFile); ca != "" {
		cfg.CAFile = resolvePath(home, ca)
	}
	if p := get(envPin); p != "" {
		cfg.PinPath = resolvePath(home, p)
	} else {
		cfg.PinPath = defaultPinPath(home, u.Host)
	}
	return cfg, nil
}

func resolvePath(home, p string) string {
	p = expandHome(p)
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(home, p)
}

var unsafeHostChars = regexp.MustCompile(`[^A-Za-z0-9._-]`)

// defaultPinPath keeps one pin per profile AND per server, so two accounts on
// two servers never trip each other's "metadata key CHANGED" refusal.
func defaultPinPath(home, host string) string {
	return filepath.Join(home, "passbolt", "metadata-key-"+unsafeHostChars.ReplaceAllString(host, "_")+".pin")
}

// warnIfShared warns (once per run) when a credential file is readable by other
// users of the host. It does not refuse: the operator may have a reason.
func warnIfShared(path string) {
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm()&0o077 == 0 {
		return
	}
	fmt.Fprintf(os.Stderr, "passbolt: warning: %s is readable by other users (mode %04o); run: chmod 600 %s\n",
		path, fi.Mode().Perm(), path)
}
