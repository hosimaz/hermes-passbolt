// passbolt-helper: the Passbolt backend of the Hermes Passbolt plugin.
//
// One static binary, built on the official go-passbolt SDK, so it works with
// Passbolt v4 and v5 (encrypted metadata) servers and needs neither gpg nor the
// go-passbolt-cli on the host. It is installed under several names and picks
// its command from argv[0] (or from the first argument under any other name):
//
//	passbolt-list    metadata of every resource shared with the account
//	passbolt-show    a record without its secrets (safe to show the model)
//	passbolt-get     ONE value of ONE resource, printed alone: password, TOTP
//	                 code, PIN, a custom field's value, or a plain field
//	passbolt-create  create a resource (password from stdin or generated)
//	passbolt-update  replace secrets of a resource (password, TOTP, note,
//	                 custom-field values) from stdin or generated
//	passbolt-delete  delete a resource (by id, checked against its name)
//	passbolt-share   share a resource with one user or a group
//	passbolt-status  show which account the active profile uses; test the login
//
// The account is the active Hermes profile's, handed over by the plugin (see config.go). Secrets never go
// on the command line and are printed only by `get`, one value at a time.
package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/passbolt/go-passbolt/api"
	"github.com/passbolt/go-passbolt/helper"
)

// version is overridden at build time with -ldflags "-X main.version=…".
var version = "dev"

const timeout = 2 * time.Minute

// Passbolt permission type codes.
var permTypes = map[string]int{"read": 1, "update": 7, "owner": 15}

var fields = map[string]bool{"password": true, "totp": true, "pin": true, "username": true, "uri": true, "description": true, "note": true, "name": true}

var uuidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

const usage = `passbolt-helper — Passbolt for Hermes Agent (one account per Hermes profile)

  passbolt-list   [--search TEXT] [--json]
  passbolt-show   (--name NAME | --id UUID)
        Everything that may be shown: name, username, URIs, description, note,
        custom-field names and which secrets exist. Never a secret value.
  passbolt-get    (--name NAME | --id UUID)
                  [--field password|totp|pin|username|uri|description|note|name]
                  [--custom FIELD-NAME] [--min-validity SECONDS]
        Prints ONE value: the password (default), the current TOTP code, the
        PIN, a custom field's value (--custom), or a plain field.
  passbolt-create --name NAME [--username U] [--uri URL] [--description D] [--note N]
                  (--password-stdin | --secrets-stdin | --generate | --no-password) [--length N]
                  [--share-group G | --no-share] [--share-type read|update|owner] [--json]
        Shared with PASSBOLT_SHARE_GROUP unless --share-group or --no-share says otherwise.
        --secrets-stdin reads {"password": "...", "totp": "otpauth://... or base32",
        "custom_fields": {"name": "value"}} from stdin.
  passbolt-update (--name NAME | --id UUID)
                  [--password-stdin | --secrets-stdin] [--generate [--length N]] [--note N] [--json]
        Replaces secret parts of a record; everything else is kept. --secrets-stdin
        reads {"password": "...", "totp": "...", "note": "...", "custom_fields":
        {"name": "value"}}; a custom field not on the record is added. A part the
        record's type has no place for (e.g. a TOTP on a password-only record) is refused.
  passbolt-delete --id UUID --expect-name NAME [--json]
        Deletes the record, only if its current name is exactly NAME. Needs owner
        permission; cannot be undone.
  passbolt-share  --id UUID (--user EMAIL-OR-UUID | --group NAME-OR-UUID)
                  [--type read|update|owner] [--json]
        --type defaults to read for a user and owner for a group. With neither
        --user nor --group: PASSBOLT_SHARE_GROUP, at PASSBOLT_SHARE_TYPE. Only an
        owner of the record can share it. A user's access is never lowered.
  passbolt-status [--offline] [--json]
  passbolt-helper version

  Every command that talks to the server accepts --retrust, which accepts a
  CHANGED server metadata key and re-pins it. Without it a changed key is refused.

  The account is the active Hermes profile's, resolved by the Hermes plugin:
  run these as "hermes [-p <profile>] passbolt <command>".
`

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func main() {
	cmd, args := command()
	if err := runCommand(cmd, args); err != nil {
		fmt.Fprintf(os.Stderr, "passbolt-%s: %v\n", cmd, err)
		var ue usageError
		if errors.As(err, &ue) || errors.Is(err, flag.ErrHelp) {
			os.Exit(2)
		}
		os.Exit(1)
	}
}

// runCommand dispatches, turning a panic inside the SDK into a plain error.
func runCommand(cmd string, args []string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("internal error: %v", r)
		}
	}()
	switch cmd {
	case "list":
		err = runList(args)
	case "get":
		err = runGet(args)
	case "show":
		err = runShow(args)
	case "create":
		err = runCreate(args)
	case "update":
		err = runUpdate(args)
	case "delete":
		err = runDelete(args)
	case "share":
		err = runShare(args)
	case "status":
		err = runStatus(args)
	case "version":
		fmt.Println(version)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	return err
}

var commands = map[string]bool{"show": true, "list": true, "get": true, "create": true, "update": true, "delete": true, "share": true, "status": true, "version": true}

func command() (string, []string) {
	if c := strings.TrimPrefix(filepath.Base(os.Args[0]), "passbolt-"); commands[c] {
		return c, os.Args[1:]
	}
	if len(os.Args) > 1 && commands[os.Args[1]] {
		return os.Args[1], os.Args[2:]
	}
	return "", nil
}

// parseFlags turns a flag error (unknown flag, stray argument) into a usage
// error, so it exits 2.
func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if fs.NArg() > 0 {
		return usageError{fmt.Sprintf("unexpected argument %q", fs.Arg(0))}
	}
	return nil
}

// session loads the profile's account and logs in.
func session(retrust bool) (context.Context, context.CancelFunc, *api.Client, error) {
	cfg, err := loadConfig()
	if err != nil {
		return nil, nil, nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	c, err := login(ctx, cfg, retrust)
	if err != nil {
		cancel()
		return nil, nil, nil, err
	}
	return ctx, cancel, c, nil
}

func printJSON(v any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}

// ── list ────────────────────────────────────────────────────────────────────

type entry struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Username     string   `json:"username"`
	URI          string   `json:"uri"`
	Type         string   `json:"type"`
	FolderID     string   `json:"folder_id,omitempty"`
	HasTOTP      bool     `json:"has_totp,omitempty"` // from the type; no secret is decrypted
	CustomFields []string `json:"custom_fields,omitempty"`
}

func runList(args []string) error {
	fs := flag.NewFlagSet("passbolt-list", flag.ContinueOnError)
	search := fs.String("search", "", "only resources whose name, username or URI contains TEXT (case-insensitive)")
	asJSON := fs.Bool("json", false, "print JSON")
	retrust := fs.Bool("retrust", false, "accept a changed server metadata key and re-pin it")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	ctx, cancel, c, err := session(*retrust)
	if err != nil {
		return err
	}
	defer cancel()
	defer c.Logout(ctx)

	entries, err := listEntries(ctx, c)
	if err != nil {
		return err
	}
	entries = filterEntries(entries, *search)
	if *asJSON {
		if entries == nil {
			entries = []entry{}
		}
		return printJSON(entries)
	}
	for _, e := range entries {
		fmt.Printf("%s  %s  %s  %s\n", e.ID, e.Name, e.Username, e.URI)
	}
	return nil
}

// listEntries returns the metadata of every resource the account can see.
// No secret is decrypted.
func listEntries(ctx context.Context, c *api.Client) ([]entry, error) {
	resources, err := c.GetResources(ctx, &api.GetResourcesOptions{})
	if err != nil {
		return nil, fmt.Errorf("listing resources: %w", err)
	}
	var out []entry
	failed := 0
	for _, r := range resources {
		rt, err := c.GetResourceTypeCached(ctx, r.ResourceTypeID)
		if err != nil {
			failed++
			continue
		}
		rec, err := recordFrom(c, r, api.Secret{}, *rt, false)
		if err != nil {
			failed++
			continue
		}
		e := entry{ID: rec.ID, Name: rec.Name, Username: rec.Username, Type: rec.Type, FolderID: rec.FolderID,
			HasTOTP: slugHas(rec.Type, "totp")}
		if len(rec.URIs) > 0 {
			e.URI = rec.URIs[0]
		}
		for _, cf := range rec.CustomFields {
			if cf.Name != "" { // names kept in the secret are only known after decryption
				e.CustomFields = append(e.CustomFields, cf.Name)
			}
		}
		out = append(out, e)
	}
	if failed > 0 {
		fmt.Fprintf(os.Stderr, "passbolt: %d resource(s) could not be read and were skipped\n", failed)
	}
	sort.SliceStable(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out, nil
}

func filterEntries(entries []entry, search string) []entry {
	s := strings.ToLower(strings.TrimSpace(search))
	if s == "" {
		return entries
	}
	var out []entry
	for _, e := range entries {
		if strings.Contains(strings.ToLower(e.Name), s) ||
			strings.Contains(strings.ToLower(e.Username), s) ||
			strings.Contains(strings.ToLower(e.URI), s) {
			out = append(out, e)
		}
	}
	return out
}

// resolveByName finds the one resource with exactly this name.
func resolveByName(entries []entry, name string) (string, error) {
	var ids []string
	for _, e := range entries {
		if e.Name == name {
			ids = append(ids, e.ID)
		}
	}
	switch len(ids) {
	case 1:
		return ids[0], nil
	case 0:
		return "", fmt.Errorf("no resource named %q is shared with this account", name)
	default:
		if len(ids) > 5 {
			ids = ids[:5]
		}
		return "", fmt.Errorf("several resources are named %q; use --id with one of: %s", name, strings.Join(ids, ", "))
	}
}

// resolveTarget turns --id / --name into a resource id.
func resolveTarget(ctx context.Context, c *api.Client, id, name string) (string, error) {
	if id = strings.TrimSpace(id); id != "" {
		return id, nil
	}
	entries, err := listEntries(ctx, c)
	if err != nil {
		return "", err
	}
	return resolveByName(entries, name)
}

func checkTarget(id, name string) error {
	if (name == "") == (strings.TrimSpace(id) == "") {
		return usageError{"give exactly one of --name or --id"}
	}
	if id != "" && !uuidRE.MatchString(strings.TrimSpace(id)) {
		return usageError{"--id must be a UUID"}
	}
	return nil
}

// ── show ────────────────────────────────────────────────────────────────────

// runShow prints everything about a record that may enter the conversation:
// no password, TOTP, PIN or custom-field value.
func runShow(args []string) error {
	fs := flag.NewFlagSet("passbolt-show", flag.ContinueOnError)
	name := fs.String("name", "", "resource name (exact)")
	id := fs.String("id", "", "resource UUID")
	retrust := fs.Bool("retrust", false, "accept a changed server metadata key and re-pin it")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if err := checkTarget(*id, *name); err != nil {
		return err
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
	rec, err := loadRecord(ctx, c, rid, true)
	if err != nil {
		return err
	}
	return printJSON(rec.View())
}

// ── get ─────────────────────────────────────────────────────────────────────

func runGet(args []string) error {
	fs := flag.NewFlagSet("passbolt-get", flag.ContinueOnError)
	name := fs.String("name", "", "resource name (exact)")
	id := fs.String("id", "", "resource UUID")
	field := fs.String("field", "password", "password | totp | pin | username | uri | description | note | name")
	custom := fs.String("custom", "", "the value of the custom field with this name (or id)")
	minValid := fs.Int("min-validity", 5, "totp: if the current code expires within N seconds, wait for the next one")
	retrust := fs.Bool("retrust", false, "accept a changed server metadata key and re-pin it")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if err := checkTarget(*id, *name); err != nil {
		return err
	}
	f := strings.ToLower(strings.TrimSpace(*field))
	fieldSet := false
	fs.Visit(func(fl *flag.Flag) { fieldSet = fieldSet || fl.Name == "field" })
	if *custom != "" && fieldSet {
		return usageError{"give --field or --custom, not both"}
	}
	if *custom == "" && !fields[f] {
		return usageError{"--field must be one of password, totp, pin, username, uri, description, note, name"}
	}
	if *minValid < 0 || *minValid > 60 {
		return usageError{"--min-validity must be 0 to 60 seconds"}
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
	needSecret := *custom != "" || secretFields[f]
	rec, err := loadRecord(ctx, c, rid, needSecret)
	if err != nil {
		return err
	}
	val, err := recordValue(rec, f, *custom, *minValid, time.Now, time.Sleep)
	if err != nil {
		return err
	}
	fmt.Println(val)
	return nil
}

// Fields that live (at least partly) in the encrypted secret.
var secretFields = map[string]bool{"password": true, "totp": true, "pin": true, "note": true, "description": true}

func recordValue(rec *Record, field, custom string, minValid int, now func() time.Time, sleep func(time.Duration)) (string, error) {
	if custom != "" {
		cf, err := rec.customField(custom)
		if err != nil {
			return "", err
		}
		return scalar(cf.Value), nil
	}
	switch field {
	case "name":
		return rec.Name, nil
	case "username":
		return rec.Username, nil
	case "uri":
		if len(rec.URIs) == 0 {
			return "", nil
		}
		return rec.URIs[0], nil
	case "description":
		return rec.Description, nil
	case "note":
		return rec.Note, nil
	case "pin":
		if rec.PIN == "" {
			return "", errors.New("the record has no PIN code")
		}
		return rec.PIN, nil
	case "totp":
		if rec.TOTP == nil {
			return "", errors.New("the record has no TOTP")
		}
		code, left, err := rec.TOTP.Code(now())
		if err != nil {
			return "", err
		}
		if left < minValid {
			sleep(time.Duration(left)*time.Second + 200*time.Millisecond)
			code, _, err = rec.TOTP.Code(now())
		}
		return code, err
	default: // password
		if !rec.HasPassword {
			return "", fmt.Errorf("the record has no password (type %s)", rec.Type)
		}
		return rec.Password, nil
	}
}

// ── create ──────────────────────────────────────────────────────────────────

// secretInput is what --secrets-stdin reads: every secret part of a new record.
type secretInput struct {
	Password     *string        `json:"password"`
	TOTP         string         `json:"totp"` // otpauth://totp/… URI or base32 secret
	CustomFields map[string]any `json:"custom_fields"`
}

func runCreate(args []string) error {
	fs := flag.NewFlagSet("passbolt-create", flag.ContinueOnError)
	name := fs.String("name", "", "resource name (required)")
	username := fs.String("username", "", "login / username")
	uri := fs.String("uri", "", "service URL")
	description := fs.String("description", "", "description (not encrypted on v4 servers; visible to everyone it is shared with)")
	note := fs.String("note", "", "note, stored in the encrypted secret")
	stdinPw := fs.Bool("password-stdin", false, "read the password from stdin")
	secretsStdin := fs.Bool("secrets-stdin", false, `read JSON from stdin: {"password": "...", "totp": "otpauth://... or base32", "custom_fields": {"name": "value"}}`)
	generate := fs.Bool("generate", false, "generate a random password (never printed)")
	noPassword := fs.Bool("no-password", false, "store no password (a TOTP-only, note-only or custom-fields-only record)")
	length := fs.Int("length", 32, "length of a generated password (16-128)")
	shareGroup := fs.String("share-group", "", "group name or UUID to share the new resource with (default PASSBOLT_SHARE_GROUP)")
	shareType := fs.String("share-type", "", "permission for the share group: read | update | owner (default PASSBOLT_SHARE_TYPE, else owner)")
	noShare := fs.Bool("no-share", false, "do not share with the default group")
	asJSON := fs.Bool("json", false, "print JSON")
	retrust := fs.Bool("retrust", false, "accept a changed server metadata key and re-pin it")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if strings.TrimSpace(*name) == "" {
		return usageError{"--name is required"}
	}
	if *stdinPw && *secretsStdin {
		return usageError{"give --password-stdin or --secrets-stdin, not both"}
	}
	if *noShare && *shareGroup != "" {
		return usageError{"give --share-group or --no-share, not both"}
	}
	if *shareType != "" {
		if _, ok := permTypes[strings.ToLower(*shareType)]; !ok {
			return usageError{fmt.Sprintf("--share-type must be read, update or owner (got %q)", *shareType)}
		}
	}

	in := secretInput{}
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
			return usageError{"--secrets-stdin: stdin must be a JSON object with password, totp and/or custom_fields"}
		}
	}
	switch {
	case in.Password != nil && *generate:
		return usageError{"a password was given on stdin; drop --generate"}
	case in.Password != nil && *noPassword:
		return usageError{"a password was given on stdin; drop --no-password"}
	case *generate && *noPassword:
		return usageError{"give --generate or --no-password, not both"}
	case in.Password == nil && !*generate && !*noPassword:
		return usageError{"no password: use --password-stdin, --generate, --no-password, or put \"password\" in --secrets-stdin"}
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

	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	group := strings.TrimSpace(*shareGroup)
	if group == "" && !*noShare {
		group = cfg.ShareGroup
	}
	st := strings.ToLower(*shareType)
	if st == "" {
		st = cfg.ShareType
	}
	perm := permTypes[st]

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c, err := login(ctx, cfg, *retrust)
	if err != nil {
		return err
	}
	defer c.Logout(ctx)

	v5 := c.MetadataTypeSettings().DefaultResourceType == api.PassboltAPIVersionTypeV5
	spec := newRecordSpec{
		Name: *name, Username: *username, URI: *uri, Description: *description, Note: *note,
		Password: in.Password, TOTP: totp, CustomFields: in.CustomFields,
	}
	slug, meta, sec, err := spec.build(v5)
	if err != nil {
		return err
	}
	id, err := helper.CreateResourceGeneric(ctx, c, slug, "", meta, sec)
	if err != nil {
		return fmt.Errorf("creating the resource: %w", err)
	}
	if group != "" {
		if err := shareResource(ctx, c, id, "Group", group, perm); err != nil {
			// Never leave a credential stored but unshared: undo the create.
			if delErr := helper.DeleteResource(ctx, c, id); delErr != nil {
				return fmt.Errorf("%w -- AND the new resource %s could not be deleted: %v", err, id, delErr)
			}
			return fmt.Errorf("%w (the new resource %s was deleted again)", err, id)
		}
	}
	if *asJSON {
		names := make([]string, 0, len(spec.CustomFields))
		for k := range spec.CustomFields {
			names = append(names, k)
		}
		sort.Strings(names)
		return printJSON(map[string]any{
			"id": id, "name": *name, "type": slug, "shared_with_group": group, "generated": *generate,
			"has_password": in.Password != nil, "has_totp": totp != nil, "custom_fields": names,
		})
	}
	fmt.Println(id)
	return nil
}

type newRecordSpec struct {
	Name, Username, URI, Description, Note string
	Password                               *string
	TOTP                                   *TOTP
	CustomFields                           map[string]any
}

// build picks the Passbolt resource type for what the record holds and lays
// out its metadata and secret maps.
func (s newRecordSpec) build(v5 bool) (string, map[string]any, map[string]any, error) {
	hasPw, hasTOTP, hasCF := s.Password != nil, s.TOTP != nil, len(s.CustomFields) > 0
	hasNote := s.Note != ""
	if !hasPw && !hasTOTP && !hasCF && !hasNote {
		return "", nil, nil, usageError{"the record would hold nothing secret: give a password, TOTP, note or custom fields"}
	}
	meta := map[string]any{"name": s.Name}
	if s.Username != "" {
		meta["username"] = s.Username
	}
	if s.URI != "" {
		meta["uri"] = s.URI
	}
	sec := map[string]any{}
	if hasPw {
		sec["password"] = *s.Password
	}
	if hasTOTP {
		sec["totp"] = s.TOTP.toSecretMap()
	}

	var slug string
	if v5 {
		switch {
		case hasTOTP && hasPw:
			slug = "v5-default-with-totp"
		case hasTOTP:
			if hasCF || hasNote {
				return "", nil, nil, usageError{"a record with a TOTP but no password cannot hold notes or custom fields; add a password (--generate)"}
			}
			slug = "v5-totp-standalone"
		case hasPw:
			slug = "v5-default"
		case hasCF:
			slug = "v5-custom-fields"
		default:
			slug = "v5-note"
		}
		if s.Description != "" {
			meta["description"] = s.Description
		}
		if hasNote {
			sec["description"] = s.Note
		}
		if hasCF {
			mcf, scf := customFieldMaps(s.CustomFields)
			meta["custom_fields"], sec["custom_fields"] = mcf, scf
		}
		return slug, meta, sec, nil
	}

	// v4 formats: no custom fields, and one (encrypted) description.
	if hasCF {
		return "", nil, nil, errors.New("custom fields need a Passbolt server using the v5 format (encrypted metadata)")
	}
	if s.Description != "" && hasNote {
		return "", nil, nil, errors.New("this server uses the v4 format, which has one description: give --description or --note, not both")
	}
	desc := s.Note + s.Description
	switch {
	case hasTOTP && hasPw:
		slug = "password-description-totp"
	case hasTOTP:
		if desc != "" {
			return "", nil, nil, errors.New("on a v4-format server a TOTP-only record cannot hold a description")
		}
		slug = "totp"
	case hasPw:
		slug = "password-and-description"
	default:
		return "", nil, nil, errors.New("on a v4-format server a record needs a password or a TOTP")
	}
	if desc != "" {
		sec["description"] = desc
	}
	return slug, meta, sec, nil
}

// customFieldMaps keeps each field's name in the metadata and its value in the
// encrypted secret, as the Passbolt web extension does.
func customFieldMaps(fields map[string]any) ([]any, []any) {
	names := make([]string, 0, len(fields))
	for k := range fields {
		names = append(names, k)
	}
	sort.Strings(names)
	var meta, sec []any
	for _, n := range names {
		v := fields[n]
		typ := "text"
		switch v.(type) {
		case bool:
			typ = "boolean"
		case float64, int:
			typ = "number"
		}
		id := uuid.NewString()
		meta = append(meta, map[string]any{"id": id, "type": typ, "metadata_key": n})
		sec = append(sec, map[string]any{"id": id, "type": typ, "secret_value": v})
	}
	return meta, sec
}

const (
	lower   = "abcdefghijkmnopqrstuvwxyz"
	upper   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	digits  = "23456789"
	symbols = "!#%+-.:=?@_~"
)

// generatePassword returns a random password with at least one character of
// each class, from crypto/rand.
func generatePassword(n int) (string, error) {
	classes := []string{lower, upper, digits, symbols}
	all := strings.Join(classes, "")
	pick := func(set string) (byte, error) {
		i, err := rand.Int(rand.Reader, big.NewInt(int64(len(set))))
		if err != nil {
			return 0, err
		}
		return set[i.Int64()], nil
	}
	out := make([]byte, 0, n)
	for _, set := range classes {
		b, err := pick(set)
		if err != nil {
			return "", err
		}
		out = append(out, b)
	}
	for len(out) < n {
		b, err := pick(all)
		if err != nil {
			return "", err
		}
		out = append(out, b)
	}
	// Fisher-Yates so the guaranteed characters are not always first.
	for i := len(out) - 1; i > 0; i-- {
		j, err := rand.Int(rand.Reader, big.NewInt(int64(i+1)))
		if err != nil {
			return "", err
		}
		out[i], out[j.Int64()] = out[j.Int64()], out[i]
	}
	return string(out), nil
}

// readSecret reads all of r and strips one trailing newline; a password may
// legitimately end in spaces, so nothing else is trimmed.
func readSecret(r io.Reader) (string, error) {
	b, err := io.ReadAll(io.LimitReader(r, 64*1024))
	if err != nil {
		return "", err
	}
	s := strings.TrimSuffix(string(b), "\n")
	return strings.TrimSuffix(s, "\r"), nil
}

// ── share ───────────────────────────────────────────────────────────────────

func runShare(args []string) error {
	fs := flag.NewFlagSet("passbolt-share", flag.ContinueOnError)
	id := fs.String("id", "", "resource UUID to share")
	user := fs.String("user", "", "email or UUID of the one user to share with")
	group := fs.String("group", "", "group name or UUID to share with (default PASSBOLT_SHARE_GROUP)")
	pType := fs.String("type", "", "permission: read | update | owner (default: read for a user, owner for a group)")
	asJSON := fs.Bool("json", false, "print JSON")
	retrust := fs.Bool("retrust", false, "accept a changed server metadata key and re-pin it")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	rid := strings.TrimSpace(*id)
	if !uuidRE.MatchString(rid) {
		return usageError{"--id is required and must be a UUID"}
	}
	// An empty --user must never turn into a share with the default group.
	userSet := false
	fs.Visit(func(f *flag.Flag) { userSet = userSet || f.Name == "user" })
	if userSet && strings.TrimSpace(*user) == "" {
		return usageError{"--user is empty"}
	}
	if _, ok := permTypes[strings.ToLower(*pType)]; !ok && *pType != "" {
		return usageError{fmt.Sprintf("--type must be read, update or owner (got %q)", *pType)}
	}
	if userSet && strings.TrimSpace(*group) != "" {
		return usageError{"give --user or --group, not both"}
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	aro, target, level, err := shareTarget(*user, *group, *pType, cfg)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	c, err := login(ctx, cfg, *retrust)
	if err != nil {
		return err
	}
	defer c.Logout(ctx)

	if err := shareResource(ctx, c, rid, aro, target, permTypes[level]); err != nil {
		return err
	}
	if *asJSON {
		return printJSON(map[string]any{"id": rid, strings.ToLower(aro): target, "type": level})
	}
	return nil
}

// shareTarget decides whom to share with and at which level. One user gets
// read unless more is asked for; the default group is used only when neither
// a user nor a group is given.
func shareTarget(user, group, level string, cfg *Config) (aro, target, perm string, err error) {
	user, group, level = strings.TrimSpace(user), strings.TrimSpace(group), strings.ToLower(level)
	fallback := "owner"
	switch {
	case user != "" && group != "":
		return "", "", "", usageError{"give --user or --group, not both"}
	case user != "":
		aro, target, fallback = "User", user, "read"
	case group != "":
		aro, target = "Group", group
	case cfg.ShareGroup != "":
		aro, target, fallback = "Group", cfg.ShareGroup, cfg.ShareType
	default:
		return "", "", "", usageError{"give --user or --group (no default share group is set)"}
	}
	if level == "" {
		level = fallback
	}
	return aro, target, level, nil
}

// shareResource grants a user or group (aro "User" or "Group") permission perm
// on resourceID. A target that already holds exactly that permission is left
// alone, so retrying after a partial failure is safe. Everything is checked
// before the SDK's share, which may re-encrypt the metadata as its first step.
func shareResource(ctx context.Context, c *api.Client, resourceID, aro, target string, perm int) error {
	var aroID string
	var err error
	if aro == "User" {
		aroID, err = resolveUser(ctx, c, target)
	} else {
		aroID, err = resolveGroup(ctx, c, target)
	}
	if err != nil {
		return err
	}
	kind := strings.ToLower(aro)
	perms, err := c.GetResourcePermissions(ctx, resourceID)
	if err != nil {
		return fmt.Errorf("getting the resource's permissions: %w", err)
	}
	for _, p := range perms {
		if p.ARO != aro || p.AROForeignKey != aroID {
			continue
		}
		if p.Type == perm {
			fmt.Fprintf(os.Stderr, "passbolt: %s is already shared with %s %s at that level\n", resourceID, kind, target)
			return nil
		}
		if aro == "User" && p.Type > perm {
			return fmt.Errorf("user %s already has %s access to this record, more than %s; nothing was changed "+
				"(sharing never lowers a user's access: an owner can do that in Passbolt)", target, permName(p.Type), permName(perm))
		}
	}
	own := ownPermission(ctx, c, resourceID)
	if own != 0 && own < permTypes["owner"] {
		return notOwnerError(own)
	}
	var users, groups []string
	if aro == "User" {
		users = []string{aroID}
	} else {
		groups = []string{aroID}
	}
	if err := helper.ShareResourceWithUsersAndGroups(ctx, c, resourceID, users, groups, perm); err != nil {
		var ae *api.APIError
		if own == 0 && errors.As(err, &ae) && ae.StatusCode == 403 {
			return fmt.Errorf("%w (%v)", notOwnerError(0), err)
		}
		return fmt.Errorf("sharing with %s %s: %w", kind, target, err)
	}
	return nil
}

// ownPermission is this account's effective permission on the resource, direct
// or through a group, or 0 when the server does not say (it then decides).
func ownPermission(ctx context.Context, c *api.Client, resourceID string) int {
	rs, err := c.GetResources(ctx, &api.GetResourcesOptions{FilterHasID: []string{resourceID}, ContainPermissions: true})
	if err != nil {
		return 0
	}
	for _, r := range rs {
		if strings.EqualFold(r.ID, resourceID) && r.Permission != nil {
			return r.Permission.Type
		}
	}
	return 0
}

func notOwnerError(own int) error {
	const rule = "Only an owner can share it: ask an owner to share it, or to make this account an owner"
	if own == 0 {
		return errors.New("Passbolt did not allow this account to share this record. " + rule)
	}
	return fmt.Errorf("You have %s access to this record. %s", permName(own), rule)
}

func permName(perm int) string {
	for name, p := range permTypes {
		if p == perm {
			return name
		}
	}
	return fmt.Sprintf("level %d", perm)
}

func resolveUser(ctx context.Context, c *api.Client, want string) (string, error) {
	users, err := c.GetUsers(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("listing users: %w", err)
	}
	return pickUser(users, want, c.GetUserID())
}

// pickUser finds the one user with exactly this email (ignoring case) or UUID.
func pickUser(users []api.User, want, self string) (string, error) {
	var found []api.User
	for _, u := range users {
		if u.Deleted {
			continue
		}
		if strings.EqualFold(u.ID, want) || strings.EqualFold(u.Username, want) {
			found = append(found, u)
		}
	}
	switch len(found) {
	case 0:
		return "", fmt.Errorf("no user with the email or id %q is visible to this account; nothing was shared", want)
	case 1:
	default:
		ids := make([]string, len(found))
		for i, u := range found {
			ids[i] = u.ID
		}
		return "", fmt.Errorf("%d users match %q; nothing was shared. Pass one of these ids instead: %s",
			len(found), want, strings.Join(ids, ", "))
	}
	u := found[0]
	switch {
	case self != "" && strings.EqualFold(u.ID, self):
		return "", fmt.Errorf("%s is this agent's own account; nothing was shared", want)
	case u.GPGKey == nil: // nothing to encrypt the secret to
		return "", fmt.Errorf("user %s has not finished setting up their Passbolt account; nothing was shared", want)
	case u.Disabled != nil && !u.Disabled.IsZero() && u.Disabled.Before(time.Now()):
		return "", fmt.Errorf("user %s is disabled in Passbolt; nothing was shared", want)
	}
	return u.ID, nil
}

func resolveGroup(ctx context.Context, c *api.Client, want string) (string, error) {
	groups, err := c.GetGroups(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("listing groups: %w", err)
	}
	var byName []string
	for _, g := range groups {
		if g.ID == want {
			return g.ID, nil
		}
		if g.Name == want {
			byName = append(byName, g.ID)
		}
	}
	switch len(byName) {
	case 1:
		return byName[0], nil
	case 0:
		return "", fmt.Errorf("no group named %q is visible to this account", want)
	default:
		return "", fmt.Errorf("%d groups are named %q; pass one of these ids instead: %s",
			len(byName), want, strings.Join(byName, ", "))
	}
}

// ── status ──────────────────────────────────────────────────────────────────

func runStatus(args []string) error {
	fs := flag.NewFlagSet("passbolt-status", flag.ContinueOnError)
	offline := fs.Bool("offline", false, "only check the configuration; do not log in")
	asJSON := fs.Bool("json", false, "print JSON")
	retrust := fs.Bool("retrust", false, "accept a changed server metadata key and re-pin it")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	pin, _ := readPin(cfg.PinPath)
	st := map[string]any{
		"profile":    cfg.Profile,
		"source":     cfg.Source,
		"url":        cfg.URL,
		"mfa_totp":   cfg.TOTPSecret != "",
		"pin_file":   cfg.PinPath,
		"pinned_key": pin,
		"logged_in":  false,
	}
	if !*offline {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		c, err := login(ctx, cfg, *retrust)
		if err != nil {
			return err
		}
		defer c.Logout(ctx)
		st["logged_in"] = true
		if me, err := c.GetMe(ctx); err == nil && me != nil {
			st["username"] = me.Username
			if me.Profile != nil {
				st["full_name"] = strings.TrimSpace(me.Profile.FirstName + " " + me.Profile.LastName)
			}
		}
		// Fetch and verify the server's shared metadata key, so a changed key is
		// caught (and --retrust can accept it) here rather than on the next write.
		mk, err := checkMetadataKey(ctx, c)
		if err != nil {
			return err
		}
		st["metadata_key"] = mk
		if p, _ := readPin(cfg.PinPath); p != "" {
			st["pinned_key"] = p
		}
	}
	if *asJSON {
		return printJSON(st)
	}
	keys := []string{"profile", "source", "url", "username", "full_name", "mfa_totp", "metadata_key", "pin_file", "pinned_key", "logged_in"}
	for _, k := range keys {
		if v, ok := st[k]; ok {
			fmt.Printf("%-12s %v\n", k+":", v)
		}
	}
	return nil
}

// checkMetadataKey loads the server's shared metadata key through the SDK's
// trust check (and so through the pin). A server without one (v4 format only)
// is reported, not an error. A refused key is an error.
func checkMetadataKey(ctx context.Context, c *api.Client) (string, error) {
	keys, err := c.GetMetadataKeys(ctx, &api.GetMetadataKeysOptions{})
	if err != nil {
		return "unknown (" + err.Error() + ")", nil
	}
	if len(keys) == 0 {
		return "none (v4 format only)", nil
	}
	if _, _, _, err := c.GetMetadataKey(ctx, false); err != nil {
		if strings.Contains(err.Error(), "REFUSING") {
			return "", err
		}
		return "not available to this user (" + err.Error() + ")", nil
	}
	return "verified", nil
}
