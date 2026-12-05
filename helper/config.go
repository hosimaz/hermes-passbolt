package main

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Config is one Passbolt account: the one that belongs to the Hermes profile the
// plugin is serving.
type Config struct {
	Profile    string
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

// Environment variable names. The Hermes plugin resolves the active profile's
// settings and secrets through Hermes and hands them to the helper in its
// environment; the helper never reads profile files itself.
const (
	envURL        = "PASSBOLT_URL"
	envKey        = "PASSBOLT_PRIVATE_KEY" // the armored private key itself
	envPassphrase = "PASSBOLT_PASSPHRASE"
	envTOTP       = "PASSBOLT_TOTP_SECRET"
	envCAFile     = "PASSBOLT_CA_FILE"
	envPin        = "PASSBOLT_METADATA_PIN"
	envShareGroup = "PASSBOLT_SHARE_GROUP"
	envShareType  = "PASSBOLT_SHARE_TYPE"
	envProfile    = "PASSBOLT_PROFILE"
	// Set by the Hermes plugin when it has resolved the account. Without it the
	// helper refuses: run it as `hermes passbolt <command>`.
	envResolved = "PASSBOLT_RESOLVED"
)

var credentialKeys = []string{
	envURL, envKey, envPassphrase, envTOTP, envCAFile, envPin, envShareGroup, envShareType, envProfile,
}

// loadConfig takes the account the Hermes plugin resolved for the active
// profile. There is deliberately no other source (no .env parsing, no
// per-OS-user config file): every profile on the host would share it.
func loadConfig() (*Config, error) {
	if os.Getenv(envResolved) != "1" {
		return nil, fmt.Errorf("passbolt-helper is run by the Hermes Passbolt plugin; use `hermes [-p <profile>] passbolt <command>`")
	}
	vals := map[string]string{}
	for _, k := range credentialKeys {
		if v, ok := os.LookupEnv(k); ok {
			vals[k] = v
		}
	}
	return buildConfig(vals, "Hermes profile "+strings.TrimSpace(vals[envProfile]))
}

func buildConfig(vals map[string]string, source string) (*Config, error) {
	get := func(k string) string { return strings.TrimSpace(vals[k]) }
	cfg := &Config{Profile: get(envProfile), Source: source}

	cfg.URL = strings.TrimRight(get(envURL), "/")
	if cfg.URL == "" {
		return nil, fmt.Errorf("missing %s (%s)", envURL, source)
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("the Passbolt url must be an http(s) URL, got %q", cfg.URL)
	}

	cfg.PrivateKey = vals[envKey]
	if strings.TrimSpace(cfg.PrivateKey) == "" {
		return nil, fmt.Errorf("missing %s (%s)", envKey, source)
	}
	if !strings.Contains(cfg.PrivateKey, "BEGIN PGP PRIVATE KEY BLOCK") {
		return nil, fmt.Errorf("%s is not an armored PGP private key", envKey)
	}

	cfg.Passphrase = vals[envPassphrase] // not trimmed: a passphrase may end in a space
	if cfg.Passphrase == "" {
		return nil, fmt.Errorf("missing %s (%s)", envPassphrase, source)
	}

	cfg.TOTPSecret = get(envTOTP)
	cfg.ShareGroup = get(envShareGroup)
	cfg.ShareType = strings.ToLower(get(envShareType))
	if _, ok := permTypes[cfg.ShareType]; !ok {
		cfg.ShareType = "owner"
	}
	if ca := get(envCAFile); ca != "" {
		if !filepath.IsAbs(ca) {
			return nil, fmt.Errorf("%s must be an absolute path, got %q", envCAFile, ca)
		}
		cfg.CAFile = ca
	}
	cfg.PinPath = get(envPin)
	if cfg.PinPath == "" || !filepath.IsAbs(cfg.PinPath) {
		return nil, fmt.Errorf("missing %s (an absolute path; the plugin sets it)", envPin)
	}
	return cfg, nil
}
