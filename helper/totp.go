package main

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// TOTP is a time-based one-time password generator as Passbolt stores it.
type TOTP struct {
	SecretKey string `json:"secret_key"`
	Algorithm string `json:"algorithm"` // SHA1 | SHA256 | SHA512
	Digits    int    `json:"digits"`    // 6..8
	Period    int    `json:"period"`    // seconds, default 30
}

func (t TOTP) normalized() TOTP {
	out := t
	out.SecretKey = normalizeBase32(t.SecretKey)
	out.Algorithm = strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(t.Algorithm), "-", ""))
	if out.Algorithm == "" {
		out.Algorithm = "SHA1"
	}
	if out.Digits == 0 {
		out.Digits = 6
	}
	if out.Period == 0 {
		out.Period = 30
	}
	return out
}

func normalizeBase32(s string) string {
	s = strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "\t", "").Replace(strings.TrimSpace(s)))
	return strings.TrimRight(s, "=")
}

func (t TOTP) validate() error {
	n := t.normalized()
	if n.SecretKey == "" {
		return errors.New("the TOTP secret is empty")
	}
	if _, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(n.SecretKey); err != nil {
		return errors.New("the TOTP secret is not valid base32")
	}
	if _, err := hashFor(n.Algorithm); err != nil {
		return err
	}
	if n.Digits < 6 || n.Digits > 8 {
		return fmt.Errorf("TOTP digits must be 6 to 8, got %d", n.Digits)
	}
	if n.Period < 1 || n.Period > 3600 {
		return fmt.Errorf("TOTP period must be 1 to 3600 seconds, got %d", n.Period)
	}
	return nil
}

func hashFor(alg string) (func() hash.Hash, error) {
	switch alg {
	case "SHA1":
		return sha1.New, nil
	case "SHA256":
		return sha256.New, nil
	case "SHA512":
		return sha512.New, nil
	}
	return nil, fmt.Errorf("unsupported TOTP algorithm %q (SHA1, SHA256 or SHA512)", alg)
}

// Code returns the code valid at `at` and how many seconds it stays valid
// (RFC 6238).
func (t TOTP) Code(at time.Time) (string, int, error) {
	if err := t.validate(); err != nil {
		return "", 0, err
	}
	n := t.normalized()
	key, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(n.SecretKey)
	h, _ := hashFor(n.Algorithm)
	unix := at.Unix()
	counter := uint64(unix / int64(n.Period))
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(h, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	v := (uint32(sum[off])&0x7f)<<24 | uint32(sum[off+1])<<16 | uint32(sum[off+2])<<8 | uint32(sum[off+3])
	code := v % uint32(math.Pow10(n.Digits))
	left := n.Period - int(unix%int64(n.Period))
	return fmt.Sprintf("%0*d", n.Digits, code), left, nil
}

// parseTOTP accepts an otpauth://totp/… URI or a bare base32 secret.
func parseTOTP(s string) (TOTP, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return TOTP{}, errors.New("empty TOTP")
	}
	if !strings.HasPrefix(strings.ToLower(s), "otpauth://") {
		t := TOTP{SecretKey: s}.normalized()
		return t, t.validate()
	}
	u, err := url.Parse(s)
	if err != nil {
		return TOTP{}, errors.New("the otpauth URI cannot be parsed")
	}
	if !strings.EqualFold(u.Host, "totp") {
		return TOTP{}, fmt.Errorf("only otpauth://totp/ URIs are supported (got %q)", u.Host)
	}
	q := u.Query()
	t := TOTP{SecretKey: q.Get("secret"), Algorithm: q.Get("algorithm")}
	if d := q.Get("digits"); d != "" {
		if t.Digits, err = strconv.Atoi(d); err != nil {
			return TOTP{}, errors.New("otpauth digits is not a number")
		}
	}
	if p := q.Get("period"); p != "" {
		if t.Period, err = strconv.Atoi(p); err != nil {
			return TOTP{}, errors.New("otpauth period is not a number")
		}
	}
	t = t.normalized()
	return t, t.validate()
}

// totpFromSecret reads Passbolt's secret "totp" object.
func totpFromSecret(v any) (*TOTP, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, nil
	}
	t := TOTP{}
	t.SecretKey, _ = m["secret_key"].(string)
	t.Algorithm, _ = m["algorithm"].(string)
	t.Digits = toInt(m["digits"])
	t.Period = toInt(m["period"])
	if strings.TrimSpace(t.SecretKey) == "" {
		return nil, nil
	}
	t = t.normalized()
	return &t, t.validate()
}

func toInt(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case int:
		return n
	case string:
		i, _ := strconv.Atoi(n)
		return i
	}
	return 0
}

// toSecretMap is the shape Passbolt stores.
func (t TOTP) toSecretMap() map[string]any {
	n := t.normalized()
	return map[string]any{"secret_key": n.SecretKey, "algorithm": n.Algorithm, "digits": n.Digits, "period": n.Period}
}
