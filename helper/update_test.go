package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/passbolt/go-passbolt/api"
)

func sp(s string) *string { return &s }

func jsonMap(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

var v5Default = slots{Password: true, Note: true, CustomFields: true, NewCustomFields: true}

func TestPlanUpdatePasswordTOTPNote(t *testing.T) {
	totp := TOTP{SecretKey: "JBSWY3DPEHPK3PXP", Algorithm: "SHA1", Digits: 6, Period: 30}
	sl := slots{Password: true, TOTP: true, Note: true}
	up, err := planUpdate("v5-default-with-totp", sl, map[string]any{}, nil,
		updateInput{Password: sp("n3w"), Note: sp("rotated")}, &totp)
	if err != nil {
		t.Fatal(err)
	}
	if up.Secret["password"] != "n3w" || up.Secret["description"] != "rotated" || up.Secret["totp"] == nil {
		t.Fatalf("secret updates: %v", up.Secret)
	}
	if len(up.Meta) != 0 {
		t.Fatalf("metadata must be left alone: %v", up.Meta)
	}
	if want := []string{"password", "totp", "note"}; !reflect.DeepEqual(up.Changed, want) {
		t.Fatalf("changed = %v", up.Changed)
	}
	// An empty note is a change too (it clears the note), not "nothing".
	if up, err := planUpdate("v5-default", v5Default, nil, nil, updateInput{Note: sp("")}, nil); err != nil || up.Changed[0] != "note" {
		t.Fatalf("empty note: %v %v", up, err)
	}
}

func TestPlanUpdateRefusesWhatTheTypeCannotHold(t *testing.T) {
	totp := TOTP{SecretKey: "JBSWY3DPEHPK3PXP"}
	for _, tc := range []struct {
		name string
		sl   slots
		in   updateInput
		totp *TOTP
		want string
	}{
		{"totp on a password-only record", v5Default, updateInput{}, &totp, "no place for a TOTP"},
		{"password on a totp-only record", slots{TOTP: true}, updateInput{Password: sp("x")}, nil, "no place for a password"},
		{"note on v4 password-string", slots{Password: true}, updateInput{Note: sp("x")}, nil, "no place for a note"},
		{"custom fields on v4", slots{Password: true, Note: true}, updateInput{CustomFields: map[string]any{"a": "b"}}, nil, "no place for custom fields"},
		{"nothing", v5Default, updateInput{}, nil, "nothing to update"},
	} {
		_, err := planUpdate("some-type", tc.sl, map[string]any{}, map[string]any{}, tc.in, tc.totp)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestMergeCustomFieldUpdates(t *testing.T) {
	meta := jsonMap(t, `{"custom_fields": [
		{"id": "id-host", "type": "text", "metadata_key": "host"},
		{"id": "id-port", "type": "number", "metadata_key": "port"},
		{"id": "id-tls",  "type": "boolean", "metadata_key": "tls"},
		{"id": "id-open", "type": "text", "metadata_key": "region", "metadata_value": "eu"},
		{"id": "id-hid",  "type": "text"}
	]}`)
	sec := jsonMap(t, `{"custom_fields": [
		{"id": "id-host", "type": "text", "secret_value": "old.example.com"},
		{"id": "id-port", "type": "number", "secret_value": 25},
		{"id": "id-tls",  "type": "boolean", "secret_value": false},
		{"id": "id-hid",  "type": "text", "secret_key": "api key", "secret_value": "old"}
	]}`)
	metaBefore, _ := json.Marshal(meta)
	secBefore, _ := json.Marshal(sec)

	up, err := planUpdate("v5-default", v5Default, meta, sec, updateInput{CustomFields: map[string]any{
		"HOST":    "new.example.com", // case-insensitive match
		"API KEY": "fresh",           // name kept in the secret
		"region":  "us",              // value was in the clear metadata
		"token":   "added",           // new field
		"port":    float64(587),
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The inputs are never edited.
	if a, _ := json.Marshal(meta); string(a) != string(metaBefore) {
		t.Fatal("metadata input was modified")
	}
	if a, _ := json.Marshal(sec); string(a) != string(secBefore) {
		t.Fatal("secret input was modified")
	}

	secCF := up.Secret["custom_fields"].([]any)
	vals := map[string]any{}
	for _, item := range secCF {
		m := item.(map[string]any)
		vals[str(m["id"])] = m["secret_value"]
	}
	if vals["id-host"] != "new.example.com" || vals["id-hid"] != "fresh" || vals["id-port"] != float64(587) ||
		vals["id-tls"] != false || vals["id-open"] != "us" {
		t.Fatalf("secret values: %v", vals)
	}
	if len(secCF) != 6 { // 4 kept + region's value moved in + token
		t.Fatalf("secret fields: %d", len(secCF))
	}

	metaCF := up.Meta["custom_fields"].([]any)
	if len(metaCF) != 6 { // 5 kept + token
		t.Fatalf("metadata fields: %d", len(metaCF))
	}
	var tokenID string
	for _, item := range metaCF {
		m := item.(map[string]any)
		if m["id"] == "id-open" {
			if _, ok := m["metadata_value"]; ok {
				t.Fatal("the clear metadata value must be removed")
			}
		}
		if m["metadata_key"] == "token" {
			tokenID = str(m["id"])
		}
	}
	if tokenID == "" || vals[tokenID] != "added" {
		t.Fatalf("new field: id %q, value %v", tokenID, vals[tokenID])
	}
	for _, c := range []string{"custom_field:API KEY", "custom_field:HOST", "custom_field:port", "custom_field:region", "custom_field:token"} {
		found := false
		for _, got := range up.Changed {
			found = found || got == c
		}
		if !found {
			t.Fatalf("changed %v lacks %s", up.Changed, c)
		}
	}
}

func TestMergeCustomFieldUpdatesAlwaysSendsBothSides(t *testing.T) {
	// The SDK refuses custom_fields on one side only, so an unchanged metadata
	// array is sent as it is.
	meta := jsonMap(t, `{"custom_fields": [{"id": "a", "type": "text", "metadata_key": "user"}]}`)
	sec := jsonMap(t, `{"custom_fields": [{"id": "a", "type": "text", "secret_value": "x"}]}`)
	up, err := planUpdate("v5-default", v5Default, meta, sec, updateInput{CustomFields: map[string]any{"user": "y"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(up.Meta["custom_fields"])
	want, _ := json.Marshal(meta["custom_fields"])
	if string(got) != string(want) {
		t.Fatalf("metadata custom_fields = %s, want %s", got, want)
	}
}

func TestSlotsFromTheResourceTypeSchemas(t *testing.T) {
	// The SDK's own copies of Passbolt's schemas, as a server without
	// definitions serves them.
	for slug, want := range map[string]slots{
		"v5-default":           {Password: true, Note: true},
		"v5-default-with-totp": {Password: true, TOTP: true, Note: true},
		"v5-totp-standalone":   {TOTP: true},
		"v5-custom-fields":     {CustomFields: true, NewCustomFields: true},
	} {
		rt := &api.ResourceType{Slug: slug, Definition: json.RawMessage("[]")}
		if got := slotsOf(rt); got != want {
			t.Errorf("%s: slots = %+v, want %+v", slug, got, want)
		}
	}
}

func TestMergeCustomFieldUpdatesRefuses(t *testing.T) {
	meta := jsonMap(t, `{"custom_fields": [
		{"id": "a", "type": "boolean", "metadata_key": "dup"},
		{"id": "b", "type": "text", "metadata_key": "dup"},
		{"id": "c", "type": "boolean", "metadata_key": "flag"}
	]}`)
	for _, tc := range []struct {
		in   map[string]any
		new  bool
		want string
	}{
		{map[string]any{"dup": "x"}, true, "several custom fields"},
		{map[string]any{"flag": "yes"}, true, "type boolean"},
		{map[string]any{"absent": "x"}, false, "cannot take new ones"},
		{map[string]any{"bad": []any{1}}, true, "text, a number or true/false"},
		{map[string]any{" ": "x"}, true, "needs a name"},
	} {
		_, _, _, err := mergeCustomFieldUpdates(meta["custom_fields"], nil, tc.in, tc.new)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%v: err = %v, want %q", tc.in, err, tc.want)
		}
	}
}

func TestHasTOTPComesFromTheType(t *testing.T) {
	for slug, want := range map[string]bool{
		"v5-default-with-totp": true, "v5-totp-standalone": true, "password-description-totp": true, "totp": true,
		"v5-default": false, "password-and-description": false, "v5-custom-fields": false,
	} {
		if got := slugHas(slug, "totp"); got != want {
			t.Errorf("%s: has totp = %v", slug, got)
		}
	}
}

func TestDeleteChecksTheExactName(t *testing.T) {
	if err := checkDeleteName("Mail relay", "Mail relay"); err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []string{"mail relay", "Mail relay ", "Other"} {
		if err := checkDeleteName("Mail relay", wrong); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Fatalf("%q: err = %v", wrong, err)
		}
	}
}
