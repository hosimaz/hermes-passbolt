package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/google/uuid"
	"github.com/passbolt/go-passbolt/api"
	"github.com/passbolt/go-passbolt/helper"
)

// ── update ──────────────────────────────────────────────────────────────────
//
// passbolt-update replaces secret parts of an existing record: the password,
// the TOTP, the note and custom-field values (a new custom field is added).
// New values come on stdin, never on the command line, and are never printed.
//
// The record keeps its Passbolt resource type: a part the type has no place
// for (a TOTP on a password-only record, a note on a TOTP-only one) is refused
// with a clear message rather than dropped. Nothing is ever removed.

// updateInput is what --secrets-stdin reads for an update.
type updateInput struct {
	Password     *string        `json:"password"`
	TOTP         string         `json:"totp"` // otpauth://totp/… URI or base32 secret
	Note         *string        `json:"note"`
	CustomFields map[string]any `json:"custom_fields"`
}

// slots says which secret parts a record's type can hold.
type slots struct {
	Password, TOTP, Note, CustomFields, NewCustomFields bool
}

func slotsOf(rt *api.ResourceType) slots {
	if rt.IsSecretString() { // v4 "password-string": the secret is the password alone
		return slots{Password: true}
	}
	return slots{
		Password:        rt.HasSecretField("password"),
		TOTP:            rt.HasSecretField("totp"),
		Note:            rt.HasSecretField("description"),
		CustomFields:    rt.HasSecretField("custom_fields"),
		NewCustomFields: rt.HasSecretField("custom_fields") && rt.HasMetadataField("custom_fields"),
	}
}

// secretUpdate is what planUpdate decided: the maps for UpdateResourceGeneric
// and the names of the parts it changes (never their values).
type secretUpdate struct {
	Meta, Secret map[string]any
	Changed      []string
}

// planUpdate turns the requested changes into metadata and secret updates for
// a record of type slug whose current (decrypted) maps are meta and sec. It is
// pure, so the custom-field merge can be tested without a server.
func planUpdate(slug string, sl slots, meta, sec map[string]any, in updateInput, totp *TOTP) (secretUpdate, error) {
	up := secretUpdate{Meta: map[string]any{}, Secret: map[string]any{}}
	refuse := func(part, hint string) error {
		return fmt.Errorf("this record (type %s) has no place for %s, and Passbolt cannot change a record's type in place; %s",
			slug, part, hint)
	}
	if in.Password != nil {
		if !sl.Password {
			return up, refuse("a password", "create a new record with the password and the parts you need")
		}
		up.Secret["password"] = *in.Password
		up.Changed = append(up.Changed, "password")
	}
	if totp != nil {
		if !sl.TOTP {
			return up, refuse("a TOTP", "create a new record that holds the password and the TOTP")
		}
		up.Secret["totp"] = totp.toSecretMap()
		up.Changed = append(up.Changed, "totp")
	}
	if in.Note != nil {
		if !sl.Note {
			return up, refuse("a note", "create a new record that holds the password and the note")
		}
		up.Secret["description"] = *in.Note
		up.Changed = append(up.Changed, "note")
	}
	if len(in.CustomFields) > 0 {
		if !sl.CustomFields {
			return up, refuse("custom fields", "custom fields need a record in the v5 format")
		}
		metaCF, secCF, names, err := mergeCustomFieldUpdates(meta["custom_fields"], sec["custom_fields"], in.CustomFields, sl.NewCustomFields)
		if err != nil {
			return up, err
		}
		up.Secret["custom_fields"] = secCF
		up.Meta["custom_fields"] = metaCF
		for _, n := range names {
			up.Changed = append(up.Changed, "custom_field:"+n)
		}
	}
	if len(up.Changed) == 0 {
		return up, usageError{"nothing to update: give a password, TOTP, note or custom fields"}
	}
	return up, nil
}

// mergeCustomFieldUpdates sets the value of each named custom field, keeping
// every other field and every field id as it is. A field is matched by name
// (exact, then case-insensitive) or id, wherever its name is kept; a name that
// matches none is added as a new field, when allowNew. It returns the full new
// metadata and secret arrays (always both: the SDK refuses custom_fields on
// one side only) and the names it changed.
func mergeCustomFieldUpdates(metaRaw, secRaw any, updates map[string]any, allowNew bool) ([]any, []any, []string, error) {
	metaArr, secArr := copyFieldArray(metaRaw), copyFieldArray(secRaw)
	rec := &Record{CustomFields: mergeCustomFields(metaRaw, secRaw)}

	names := make([]string, 0, len(updates))
	for n := range updates {
		names = append(names, n)
	}
	sort.Strings(names)

	for _, n := range names {
		v := updates[n]
		if strings.TrimSpace(n) == "" {
			return nil, nil, nil, usageError{"a custom field needs a name"}
		}
		cf, err := rec.customField(n)
		if err != nil && strings.HasPrefix(err.Error(), "several") { // ambiguous: never guess which
			return nil, nil, nil, err
		}
		if cf == nil { // a new field
			if !allowNew {
				return nil, nil, nil, fmt.Errorf("the record has no custom field %q, and its type cannot take new ones", n)
			}
			typ, err := customFieldType(v)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("custom field %q: %w", n, err)
			}
			id := uuid.NewString()
			metaArr = append(metaArr, map[string]any{"id": id, "type": typ, "metadata_key": n})
			secArr = append(secArr, map[string]any{"id": id, "type": typ, "secret_value": v})
			continue
		}
		if err := checkCustomFieldValue(cf.Type, v); err != nil {
			return nil, nil, nil, fmt.Errorf("custom field %q: %w", n, err)
		}
		// The value goes to the secret; a value kept in the clear metadata is
		// removed there, so the new one is not shadowed (or left readable).
		found := false
		for _, item := range secArr {
			if m := item.(map[string]any); str(m["id"]) == cf.ID {
				m["secret_value"] = v
				found = true
			}
		}
		if !found {
			secArr = append(secArr, map[string]any{"id": cf.ID, "type": cf.Type, "secret_value": v})
		}
		for _, item := range metaArr {
			if m := item.(map[string]any); str(m["id"]) == cf.ID {
				delete(m, "metadata_value")
			}
		}
	}
	return metaArr, secArr, names, nil
}

// copyFieldArray deep-copies a custom-field array (a list of objects), so the
// merge never edits the decrypted maps it was given.
func copyFieldArray(raw any) []any {
	arr, _ := raw.([]any)
	out := make([]any, 0, len(arr))
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		c := make(map[string]any, len(m))
		for k, v := range m {
			c[k] = v
		}
		out = append(out, c)
	}
	return out
}

func customFieldType(v any) (string, error) {
	switch v.(type) {
	case string:
		return "text", nil
	case bool:
		return "boolean", nil
	case float64, int:
		return "number", nil
	}
	return "", errors.New("the value must be text, a number or true/false")
}

// checkCustomFieldValue keeps a field's type: a boolean field takes true/false,
// a number field a number, every other type text.
func checkCustomFieldValue(typ string, v any) error {
	got, err := customFieldType(v)
	if err != nil {
		return err
	}
	switch typ {
	case "boolean", "number":
		if got != typ {
			return fmt.Errorf("the field is of type %s; give a %s value", typ, typ)
		}
	default:
		if got != "text" {
			return fmt.Errorf("the field is of type %s; give a text value", typ)
		}
	}
	return nil
}

func runUpdate(args []string) error {
	fs := flag.NewFlagSet("passbolt-update", flag.ContinueOnError)
	name := fs.String("name", "", "resource name (exact)")
	id := fs.String("id", "", "resource UUID")
	note := fs.String("note", "", "new note (stored in the encrypted secret)")
	stdinPw := fs.Bool("password-stdin", false, "read the new password from stdin")
	secretsStdin := fs.Bool("secrets-stdin", false, `read JSON from stdin: {"password": "...", "totp": "otpauth://... or base32", "note": "...", "custom_fields": {"name": "value"}}`)
	generate := fs.Bool("generate", false, "generate a new random password (never printed)")
	length := fs.Int("length", 32, "length of a generated password (16-128)")
	asJSON := fs.Bool("json", false, "print JSON")
	retrust := fs.Bool("retrust", false, "accept a changed server metadata key and re-pin it")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if err := checkTarget(*id, *name); err != nil {
		return err
	}
	if *stdinPw && *secretsStdin {
		return usageError{"give --password-stdin or --secrets-stdin, not both"}
	}
	noteSet := false
	fs.Visit(func(fl *flag.Flag) { noteSet = noteSet || fl.Name == "note" })

	in := updateInput{}
	switch {
	case *stdinPw:
		pw, err := readSecret(os.Stdin)
		if err != nil {
			return fmt.Errorf("reading the password from stdin: %w", err)
		}
		if pw == "" {
			return errors.New("empty password on stdin")
		}
		in.Password = &pw
	case *secretsStdin:
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
		if err != nil {
			return fmt.Errorf("reading stdin: %w", err)
		}
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			return usageError{"--secrets-stdin: stdin must be a JSON object with password, totp, note and/or custom_fields"}
		}
		if in.Password != nil && *in.Password == "" {
			return usageError{"--secrets-stdin: the password is empty"}
		}
	}
	if noteSet {
		if in.Note != nil {
			return usageError{"give the note in --note or on stdin, not both"}
		}
		in.Note = note
	}
	if in.Password != nil && *generate {
		return usageError{"a password was given; drop --generate"}
	}
	if *generate {
		if *length < 16 || *length > 128 {
			return usageError{"--length must be between 16 and 128"}
		}
		pw, err := generatePassword(*length)
		if err != nil {
			return err
		}
		in.Password = &pw
	}
	var totp *TOTP
	if strings.TrimSpace(in.TOTP) != "" {
		t, err := parseTOTP(in.TOTP)
		if err != nil {
			return fmt.Errorf("totp: %w", err)
		}
		totp = &t
	}
	if in.Password == nil && totp == nil && in.Note == nil && len(in.CustomFields) == 0 {
		return usageError{"nothing to update: use --password-stdin, --generate, --note or --secrets-stdin"}
	}

	ctx, cancel, c, err := session(*retrust)
	if err != nil {
		return err
	}
	defer cancel()
	defer c.Logout(ctx)
	rid, err := resolveTarget(ctx, c, *id, *name)
	if err != nil {
		return err
	}
	up, slug, recName, err := prepareUpdate(ctx, c, rid, in, totp)
	if err != nil {
		return err
	}
	if err := helper.UpdateResourceGeneric(ctx, c, rid, up.Meta, up.Secret); err != nil {
		return fmt.Errorf("updating the resource: %w", err)
	}
	if *asJSON {
		return printJSON(map[string]any{
			"id": rid, "name": recName, "type": slug, "updated": up.Changed, "generated": *generate,
		})
	}
	fmt.Fprintf(os.Stderr, "passbolt: updated %s of %s\n", strings.Join(up.Changed, ", "), rid)
	return nil
}

// prepareUpdate reads the record (with its secret, for the custom-field merge)
// and plans the update against what its type can hold.
func prepareUpdate(ctx context.Context, c *api.Client, rid string, in updateInput, totp *TOTP) (secretUpdate, string, string, error) {
	r, err := c.GetResource(ctx, rid)
	if err != nil {
		return secretUpdate{}, "", "", fmt.Errorf("resource %s not found or not shared with this account: %w", rid, err)
	}
	rt, err := c.GetResourceTypeCached(ctx, r.ResourceTypeID)
	if err != nil {
		return secretUpdate{}, "", "", fmt.Errorf("getting the resource type: %w", err)
	}
	var secret api.Secret
	needSecret := len(in.CustomFields) > 0
	if needSecret {
		s, err := c.GetSecret(ctx, rid)
		if err != nil {
			return secretUpdate{}, "", "", fmt.Errorf("getting the secret: %w", err)
		}
		secret = *s
	}
	_, meta, sec, err := helper.GetResourceFieldMaps(c, *r, secret, *rt, needSecret)
	if err != nil {
		return secretUpdate{}, "", "", fmt.Errorf("decrypting the resource: %w", err)
	}
	up, err := planUpdate(rt.Slug, slotsOf(rt), meta, sec, in, totp)
	return up, rt.Slug, str(meta["name"]), err
}

// ── delete ──────────────────────────────────────────────────────────────────

// runDelete deletes one resource, by id only, and only when its current name
// is exactly --expect-name: a wrong or stale id then deletes nothing. Passbolt
// allows it to owners of the resource; it cannot be undone.
func runDelete(args []string) error {
	fs := flag.NewFlagSet("passbolt-delete", flag.ContinueOnError)
	id := fs.String("id", "", "resource UUID")
	expect := fs.String("expect-name", "", "the resource's exact current name, as a check (required)")
	asJSON := fs.Bool("json", false, "print JSON")
	retrust := fs.Bool("retrust", false, "accept a changed server metadata key and re-pin it")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	rid := strings.TrimSpace(*id)
	if !uuidRE.MatchString(rid) {
		return usageError{"--id must be a UUID"}
	}
	if *expect == "" {
		return usageError{"--expect-name is required: the record's exact current name"}
	}
	ctx, cancel, c, err := session(*retrust)
	if err != nil {
		return err
	}
	defer cancel()
	defer c.Logout(ctx)
	rec, err := loadRecord(ctx, c, rid, false)
	if err != nil {
		return err
	}
	if err := checkDeleteName(rec.Name, *expect); err != nil {
		return err
	}
	if err := helper.DeleteResource(ctx, c, rid); err != nil {
		return fmt.Errorf("deleting the resource (only its owners may): %w", err)
	}
	if *asJSON {
		return printJSON(map[string]any{"id": rid, "name": rec.Name, "type": rec.Type, "deleted": true})
	}
	fmt.Fprintf(os.Stderr, "passbolt: deleted %s (%s)\n", rid, rec.Name)
	return nil
}

func checkDeleteName(actual, expected string) error {
	if actual != expected {
		return fmt.Errorf("refusing to delete: resource is named %q, not %q; check the id", actual, expected)
	}
	return nil
}
