package main

import (
	"encoding/base32"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func b32(s string) string { return base32.StdEncoding.EncodeToString([]byte(s)) }

// RFC 6238 appendix B test vectors (8 digits).
func TestTOTPRFC6238(t *testing.T) {
	keys := map[string]string{
		"SHA1":   b32("12345678901234567890"),
		"SHA256": b32("12345678901234567890123456789012"),
		"SHA512": b32("1234567890123456789012345678901234567890123456789012345678901234"),
	}
	for _, tc := range []struct {
		at   int64
		alg  string
		want string
	}{
		{59, "SHA1", "94287082"}, {59, "SHA256", "46119246"}, {59, "SHA512", "90693936"},
		{1111111109, "SHA1", "07081804"}, {1111111109, "SHA256", "68084774"}, {1111111109, "SHA512", "25091201"},
		{20000000000, "SHA1", "65353130"}, {20000000000, "SHA256", "77737706"}, {20000000000, "SHA512", "47863826"},
	} {
		got, _, err := TOTP{SecretKey: keys[tc.alg], Algorithm: tc.alg, Digits: 8, Period: 30}.Code(time.Unix(tc.at, 0))
		if err != nil || got != tc.want {
			t.Fatalf("%s @%d = %q, %v; want %s", tc.alg, tc.at, got, err, tc.want)
		}
	}
}

func TestTOTPDefaultsAndValidity(t *testing.T) {
	// lower case, spaces and padding are accepted, as authenticator apps do
	tp := TOTP{SecretKey: strings.ToLower("gezd gnbv gy3t qojq gezd gnbv gy3t qojq====")}
	code, left, err := tp.Code(time.Unix(59, 0))
	if err != nil || code != "287082" || left != 1 {
		t.Fatalf("code=%q left=%d err=%v", code, left, err)
	}
	for _, bad := range []TOTP{
		{SecretKey: "not base32!"}, {SecretKey: b32("x"), Algorithm: "MD5"},
		{SecretKey: b32("x"), Digits: 9}, {SecretKey: ""},
	} {
		if _, _, err := bad.Code(time.Now()); err == nil {
			t.Fatalf("%+v: no error", bad)
		}
	}
}

func TestParseTOTP(t *testing.T) {
	tp, err := parseTOTP("otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA256&digits=8&period=60")
	if err != nil {
		t.Fatal(err)
	}
	if tp.SecretKey != "JBSWY3DPEHPK3PXP" || tp.Algorithm != "SHA256" || tp.Digits != 8 || tp.Period != 60 {
		t.Fatalf("%+v", tp)
	}
	tp, err = parseTOTP("jbsw y3dp ehpk 3pxp")
	if err != nil || tp.Algorithm != "SHA1" || tp.Digits != 6 || tp.Period != 30 {
		t.Fatalf("%+v %v", tp, err)
	}
	for _, bad := range []string{"", "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP", "otpauth://totp/x?secret=!!", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=x"} {
		if _, err := parseTOTP(bad); err == nil {
			t.Fatalf("%q: no error", bad)
		}
	}
}

func mustJSON(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// A v5 record as GetResourceFieldMaps returns it (including the SDK's
// normalisation: uri copied from uris[0], note copied into an empty description).
func v5Record(t *testing.T) *Record {
	meta := mustJSON(t, `{"name":"Mail","username":"bot","uris":["https://a.example.com","https://b.example.com"],
		"uri":"https://a.example.com","description":"Secure note text",
		"custom_fields":[{"id":"c1","type":"text","metadata_key":"API key"},{"id":"c2","type":"number","metadata_key":"Port"}]}`)
	sec := mustJSON(t, `{"password":"pw","description":"Secure note text","pin_code":"1234",
		"totp":{"secret_key":"JBSWY3DPEHPK3PXP","algorithm":"SHA1","digits":6,"period":30},
		"custom_fields":[{"id":"c1","type":"text","secret_value":"k-123"},{"id":"c2","type":"number","secret_value":587},
		{"id":"c3","type":"text","secret_key":"Hidden name","secret_value":"h"}]}`)
	rec, err := buildRecord("r1", "v5-default-with-totp", "", meta, sec)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestBuildRecordAndView(t *testing.T) {
	rec := v5Record(t)
	if len(rec.URIs) != 2 {
		t.Fatalf("uris = %v", rec.URIs)
	}
	if rec.Note != "Secure note text" || rec.Description != "" {
		t.Fatalf("note=%q description=%q", rec.Note, rec.Description)
	}
	v := rec.View()
	b, _ := json.Marshal(v)
	out := string(b)
	for _, secret := range []string{`"pw"`, "1234", "JBSWY3DPEHPK3PXP", "k-123", "587", `"h"`} {
		if strings.Contains(out, secret) {
			t.Fatalf("view leaks %s: %s", secret, out)
		}
	}
	for _, shown := range []string{"API key", "Port", "Hidden name", "Secure note text", "https://b.example.com"} {
		if !strings.Contains(out, shown) {
			t.Fatalf("view misses %s: %s", shown, out)
		}
	}
	if !v.Secrets["password"] || !v.Secrets["totp"] || !v.Secrets["pin"] {
		t.Fatalf("secrets = %v", v.Secrets)
	}
}

func TestRecordValue(t *testing.T) {
	rec := v5Record(t)
	now := func() time.Time { return time.Unix(59, 0) }
	for field, want := range map[string]string{"password": "pw", "pin": "1234", "note": "Secure note text", "uri": "https://a.example.com", "username": "bot"} {
		if got, err := recordValue(rec, field, "", 0, now, nil); err != nil || got != want {
			t.Fatalf("%s = %q, %v", field, got, err)
		}
	}
	for name, want := range map[string]string{"API key": "k-123", "api KEY": "k-123", "Port": "587", "c3": "h"} {
		if got, err := recordValue(rec, "", name, 0, now, nil); err != nil || got != want {
			t.Fatalf("custom %s = %q, %v", name, got, err)
		}
	}
	if _, err := recordValue(rec, "", "nope", 0, now, nil); err == nil || !strings.Contains(err.Error(), "API key") {
		t.Fatalf("missing custom field: %v", err)
	}
}

func TestTOTPWaitsForAFreshCode(t *testing.T) {
	rec := v5Record(t)
	clock := time.Unix(58, 0) // 2 s left in the window
	var slept time.Duration
	now := func() time.Time { return clock }
	sleep := func(d time.Duration) { slept = d; clock = clock.Add(d) }
	code, err := recordValue(rec, "totp", "", 5, now, sleep)
	if err != nil || slept < 2*time.Second {
		t.Fatalf("code=%q slept=%v err=%v", code, slept, err)
	}
	want, _, _ := rec.TOTP.Code(time.Unix(60, 0))
	if code != want {
		t.Fatalf("code = %q, want the next window's %q", code, want)
	}
	slept = 0
	clock = time.Unix(31, 0)
	if _, err := recordValue(rec, "totp", "", 5, now, sleep); err != nil || slept != 0 {
		t.Fatalf("waited although the code was fresh: %v", slept)
	}
}

func TestBuildSpecPicksTheResourceType(t *testing.T) {
	pw := "p"
	tp := &TOTP{SecretKey: "JBSWY3DPEHPK3PXP"}
	cf := map[string]any{"API key": "v", "Port": float64(1), "On": true}
	for _, tc := range []struct {
		name string
		spec newRecordSpec
		v5   bool
		want string
		err  bool
	}{
		{"v5 password", newRecordSpec{Password: &pw}, true, "v5-default", false},
		{"v5 password+totp", newRecordSpec{Password: &pw, TOTP: tp}, true, "v5-default-with-totp", false},
		{"v5 totp only", newRecordSpec{TOTP: tp}, true, "v5-totp-standalone", false},
		{"v5 totp only + note", newRecordSpec{TOTP: tp, Note: "n"}, true, "", true},
		{"v5 custom fields only", newRecordSpec{CustomFields: cf}, true, "v5-custom-fields", false},
		{"v5 note only", newRecordSpec{Note: "n"}, true, "v5-note", false},
		{"nothing", newRecordSpec{}, true, "", true},
		{"v4 password", newRecordSpec{Password: &pw, Note: "n"}, false, "password-and-description", false},
		{"v4 password+totp", newRecordSpec{Password: &pw, TOTP: tp}, false, "password-description-totp", false},
		{"v4 totp", newRecordSpec{TOTP: tp}, false, "totp", false},
		{"v4 custom fields", newRecordSpec{Password: &pw, CustomFields: cf}, false, "", true},
		{"v4 two descriptions", newRecordSpec{Password: &pw, Note: "n", Description: "d"}, false, "", true},
	} {
		tc.spec.Name = "x"
		slug, meta, sec, err := tc.spec.build(tc.v5)
		if (err != nil) != tc.err {
			t.Fatalf("%s: err = %v", tc.name, err)
		}
		if tc.err {
			continue
		}
		if slug != tc.want {
			t.Fatalf("%s: slug = %s, want %s", tc.name, slug, tc.want)
		}
		if tc.spec.CustomFields != nil {
			mcf, scf := meta["custom_fields"].([]any), sec["custom_fields"].([]any)
			if len(mcf) != 3 || len(scf) != 3 {
				t.Fatalf("%s: custom fields %v / %v", tc.name, mcf, scf)
			}
			b, _ := json.Marshal(meta)
			if strings.Contains(string(b), `"v"`) {
				t.Fatalf("%s: a custom-field value landed in metadata: %s", tc.name, b)
			}
		}
	}
}
