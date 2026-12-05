package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/passbolt/go-passbolt/api"
	"github.com/passbolt/go-passbolt/helper"
)

// login signs in to the profile's Passbolt account, with trust-on-first-use
// pinning of the server's shared metadata key.
//
// Why the pinning: on a server using the v5 encrypted-metadata format, resource
// metadata is encrypted to a shared metadata key. The SDK only hands that key
// out after a trust check, and it calls MetadataKeyUpdatedCallback to decide.
// The first fingerprint seen is pinned in a 0600 file under the profile's home;
// a LATER change is refused unless --retrust is passed, because a changed key is
// either a rotation or someone impersonating the server.
func login(ctx context.Context, cfg *Config, retrust bool) (*api.Client, error) {
	httpClient, err := httpClientFor(cfg)
	if err != nil {
		return nil, err
	}
	c, err := api.NewClient(httpClient, "hermes-passbolt/"+version, cfg.URL, cfg.PrivateKey, cfg.Passphrase)
	if err != nil {
		return nil, fmt.Errorf("creating client: %w", err)
	}

	pinned, err := readPin(cfg.PinPath)
	if err != nil {
		return nil, err
	}
	if pinned != "" {
		// A matching key then short-circuits inside the SDK; only a CHANGED key
		// reaches the callback.
		c.SetTrustedMetadatakeyFingerprint(pinned, time.Time{})
	}
	c.MetadataKeyUpdatedCallback = func(_ context.Context, trusted bool, fingerprint string, _ time.Time) error {
		newPin, err := decidePin(pinned, fingerprint, trusted, retrust, cfg.PinPath)
		if err != nil {
			return err
		}
		if newPin == "" {
			return nil
		}
		fmt.Fprintf(os.Stderr, "passbolt: pinning the server's metadata key %s in %s\n", newPin, cfg.PinPath)
		if err := writePin(cfg.PinPath, newPin); err != nil {
			return err
		}
		pinned = newPin
		return nil
	}

	if cfg.TOTPSecret != "" {
		helper.AddMFACallbackTOTP(c, 3, 10*time.Second, 0, cfg.TOTPSecret)
	}

	if err := c.Login(ctx); err != nil {
		return nil, fmt.Errorf("login to %s: %w", cfg.URL, err)
	}
	return c, nil
}

func httpClientFor(cfg *Config) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", envCAFile, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no PEM certificates", cfg.CAFile)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: tr, Timeout: 60 * time.Second}, nil
}

// decidePin is the trust-on-first-use decision for the server's metadata key.
// It returns the fingerprint to pin ("" = keep the current pin) or an error,
// which makes the SDK refuse the key. trusted means the server's metadata
// private key was signed by our own user key.
func decidePin(pinned, fingerprint string, trusted, retrust bool, pinPath string) (string, error) {
	fp := strings.ToLower(strings.TrimSpace(fingerprint))
	if fp == "" {
		return "", errors.New("the server offered an empty metadata key fingerprint")
	}
	switch {
	case pinned == "":
		return fp, nil // first sight: trust and pin
	case pinned == fp:
		return "", nil
	case retrust:
		fmt.Fprintf(os.Stderr, "passbolt: --retrust: replacing the pinned metadata key %s\n", pinned)
		return fp, nil
	default:
		return "", fmt.Errorf(
			"REFUSING: the server's metadata key CHANGED.\n"+
				"  pinned:      %s\n  server now:  %s\n  signed by your own key: %v\n"+
				"Confirm the key rotation with the Passbolt administrator out of band, then re-run with --retrust. Pin file: %s",
			pinned, fp, trusted, pinPath)
	}
}

func readPin(path string) (string, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("reading the metadata key pin %s: %w", path, err)
	}
	return strings.ToLower(strings.TrimSpace(string(b))), nil
}

func writePin(path, fingerprint string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("creating %s: %w", filepath.Dir(path), err)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(fingerprint+"\n"), 0o600); err != nil {
		return fmt.Errorf("writing the metadata key pin %s: %w", path, err)
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
