package main

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/passbolt/go-passbolt/api"
	"github.com/passbolt/go-passbolt/helper"
)

// A Passbolt record, decrypted.
//
// What may be shown to the model (the "view"): name, username, URIs,
// description, note, custom-field NAMES and types, and which secret parts the
// record has. What may not (only `get` prints them, one at a time): password,
// TOTP secret and codes, PIN code, custom-field VALUES.
//
// Where Passbolt keeps each part:
//   - description: resource metadata (v5, and v4 "password-string")
//   - note:        the encrypted secret's "description" (v5 secure note; v4
//     "password-and-description")
//   - custom fields: id+type on both sides; the key (name) and the value can
//     each sit in metadata (metadata_key/metadata_value) or in the secret
//     (secret_key/secret_value)
type Record struct {
	ID           string
	Type         string
	FolderID     string
	Name         string
	Username     string
	URIs         []string
	Description  string
	Note         string
	Password     string
	HasPassword  bool
	TOTP         *TOTP
	PIN          string
	CustomFields []CustomField
}

type CustomField struct {
	ID    string
	Type  string
	Name  string
	Value any
}

// CustomFieldView is a custom field as the model may see it: no value.
type CustomFieldView struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

// View is everything about a record that may enter the conversation.
type View struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Username     string            `json:"username"`
	URIs         []string          `json:"uris"`
	Description  string            `json:"description"`
	Note         string            `json:"note"`
	Type         string            `json:"type"`
	FolderID     string            `json:"folder_id,omitempty"`
	Secrets      map[string]bool   `json:"secrets"`
	CustomFields []CustomFieldView `json:"custom_fields"`
}

func (r *Record) View() View {
	v := View{
		ID: r.ID, Name: r.Name, Username: r.Username, URIs: r.URIs, Description: r.Description,
		Note: r.Note, Type: r.Type, FolderID: r.FolderID,
		Secrets:      map[string]bool{"password": r.HasPassword, "totp": r.TOTP != nil, "pin": r.PIN != ""},
		CustomFields: []CustomFieldView{},
	}
	if v.URIs == nil {
		v.URIs = []string{}
	}
	for _, cf := range r.CustomFields {
		v.CustomFields = append(v.CustomFields, CustomFieldView{ID: cf.ID, Name: cf.Name, Type: cf.Type})
	}
	return v
}

// loadRecord fetches and decrypts one resource. With decryptSecret false only
// the metadata is decrypted (password, note, TOTP, PIN and secret-side custom
// fields stay empty).
func loadRecord(ctx context.Context, c *api.Client, id string, decryptSecret bool) (*Record, error) {
	r, err := c.GetResource(ctx, id)
	if err != nil {
		return nil, fmt.Errorf("resource %s not found or not shared with this account: %w", id, err)
	}
	rt, err := c.GetResourceTypeCached(ctx, r.ResourceTypeID)
	if err != nil {
		return nil, fmt.Errorf("getting the resource type: %w", err)
	}
	secret := api.Secret{}
	if decryptSecret {
		s, err := c.GetSecret(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("getting the secret: %w", err)
		}
		secret = *s
	}
	return recordFrom(c, *r, secret, *rt, decryptSecret)
}

func recordFrom(c *api.Client, r api.Resource, secret api.Secret, rt api.ResourceType, decryptSecret bool) (*Record, error) {
	folder, meta, sec, err := helper.GetResourceFieldMaps(c, r, secret, rt, decryptSecret)
	if err != nil {
		return nil, fmt.Errorf("decrypting the resource: %w", err)
	}
	return buildRecord(r.ID, rt.Slug, folder, meta, sec)
}

// buildRecord turns Passbolt's metadata and secret maps into a Record.
func buildRecord(id, slug, folder string, meta, sec map[string]any) (*Record, error) {
	rec := &Record{ID: id, Type: slug, FolderID: folder}
	rec.Name = str(meta["name"])
	rec.Username = str(meta["username"])
	// The SDK also copies uris[0] into "uri"; prefer the full list when present.
	if arr, ok := meta["uris"].([]any); ok {
		for _, u := range arr {
			if s := str(u); s != "" {
				rec.URIs = append(rec.URIs, s)
			}
		}
	} else if u := str(meta["uri"]); u != "" {
		rec.URIs = append(rec.URIs, u)
	}
	rec.Description = str(meta["description"])
	if sec != nil {
		rec.Note = str(sec["description"])
		if pw, ok := sec["password"]; ok {
			rec.Password = str(pw)
			rec.HasPassword = true
		}
		rec.PIN = str(sec["pin_code"])
		t, err := totpFromSecret(sec["totp"])
		if err != nil {
			return nil, fmt.Errorf("the record's TOTP is invalid: %w", err)
		}
		rec.TOTP = t
	}
	// The SDK copies the secret's description into an empty metadata
	// description; it is the note, so don't report it twice.
	if rec.Note != "" && rec.Description == rec.Note {
		rec.Description = ""
	}
	rec.CustomFields = mergeCustomFields(meta["custom_fields"], sec["custom_fields"])
	if sec == nil {
		// Without the secret we still know from the type which parts exist.
		rec.HasPassword = slugHas(slug, "password")
	}
	return rec, nil
}

func slugHas(slug, part string) bool {
	switch part {
	case "password":
		return slug != "totp" && slug != "v5-totp-standalone" && slug != "v5-note" &&
			slug != "v5-pin-code" && slug != "v5-custom-fields"
	case "totp":
		return strings.Contains(slug, "totp")
	}
	return false
}

func mergeCustomFields(metaCF, secCF any) []CustomField {
	byID := map[string]*CustomField{}
	var order []string
	add := func(raw any, keyName, valueName string) {
		arr, _ := raw.([]any)
		for _, item := range arr {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			id := str(m["id"])
			if id == "" {
				continue
			}
			cf, ok := byID[id]
			if !ok {
				cf = &CustomField{ID: id}
				byID[id] = cf
				order = append(order, id)
			}
			if t := str(m["type"]); t != "" {
				cf.Type = t
			}
			if k := str(m[keyName]); k != "" {
				cf.Name = k
			}
			if v, ok := m[valueName]; ok && v != nil {
				cf.Value = v
			}
		}
	}
	add(metaCF, "metadata_key", "metadata_value")
	add(secCF, "secret_key", "secret_value")
	out := make([]CustomField, 0, len(order))
	for _, id := range order {
		out = append(out, *byID[id])
	}
	return out
}

// customField finds a custom field by name (exact, then case-insensitive) or id.
func (r *Record) customField(want string) (*CustomField, error) {
	var exact, folded []int
	for i, cf := range r.CustomFields {
		switch {
		case cf.ID == want || cf.Name == want:
			exact = append(exact, i)
		case strings.EqualFold(cf.Name, want):
			folded = append(folded, i)
		}
	}
	hits := exact
	if len(hits) == 0 {
		hits = folded
	}
	switch len(hits) {
	case 1:
		return &r.CustomFields[hits[0]], nil
	case 0:
		names := make([]string, 0, len(r.CustomFields))
		for _, cf := range r.CustomFields {
			names = append(names, strconv.Quote(cf.Name))
		}
		sort.Strings(names)
		if len(names) == 0 {
			return nil, fmt.Errorf("the record has no custom fields")
		}
		return nil, fmt.Errorf("no custom field %q; the record has: %s", want, strings.Join(names, ", "))
	default:
		ids := []string{}
		for _, i := range hits {
			ids = append(ids, r.CustomFields[i].ID)
		}
		return nil, fmt.Errorf("several custom fields are named %q; use the id: %s", want, strings.Join(ids, ", "))
	}
}

// scalar prints a custom-field value as text (numbers and booleans as JSON).
func scalar(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

func str(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}
