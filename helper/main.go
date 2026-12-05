// passbolt-helper: the Passbolt backend of the Hermes Passbolt plugin.
//
// One static binary, built on the official go-passbolt SDK, so it works with
// Passbolt v4 and v5 (encrypted metadata) servers and needs neither gpg nor the
// go-passbolt-cli on the host. It is installed under several names and picks
// its command from argv[0] (or from the first argument under any other name):
//
//	passbolt-list    metadata of every resource shared with the account
//	passbolt-get     ONE field of ONE resource, printed alone
//	passbolt-create  create a resource (password from stdin or generated)
//	passbolt-share   share a resource with a group
//	passbolt-status  show which account the active profile uses; test the login
//
// The account is the active Hermes profile's (see config.go). Secrets never go
// on the command line and are never printed except by `get --field password`.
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

	"github.com/passbolt/go-passbolt/api"
	"github.com/passbolt/go-passbolt/helper"
)

// version is overridden at build time with -ldflags "-X main.version=…".
var version = "dev"

const timeout = 2 * time.Minute

// Passbolt permission type codes.
var permTypes = map[string]int{"read": 1, "update": 7, "owner": 15}

var fields = map[string]bool{"password": true, "username": true, "uri": true, "description": true, "name": true}

var uuidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

const usage = `passbolt-helper — Passbolt for Hermes Agent (one account per Hermes profile)

  passbolt-list   [--search TEXT] [--json]
  passbolt-get    (--name NAME | --id UUID) [--field password|username|uri|description|name]
  passbolt-create --name NAME [--username U] [--uri URL] [--description D]
                  (--password-stdin | --generate [--length N])
                  [--share-group G [--share-type read|update|owner]] [--json]
  passbolt-share  --id UUID --group NAME-OR-UUID [--type read|update|owner] [--json]
  passbolt-status [--offline] [--json]
  passbolt-helper version

  Every command that talks to the server accepts --retrust, which accepts a
  CHANGED server metadata key and re-pins it. Without it a changed key is refused.

  The account comes from the active profile: $HERMES_HOME/.env (PASSBOLT_URL,
  PASSBOLT_PRIVATE_KEY_FILE, PASSBOLT_PASSPHRASE or PASSBOLT_PASSPHRASE_FILE).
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
	case "create":
		err = runCreate(args)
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

var commands = map[string]bool{"list": true, "get": true, "create": true, "share": true, "status": true, "version": true}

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
	ID       string `json:"id"`
	Name     string `json:"name"`
	Username string `json:"username"`
	URI      string `json:"uri"`
	FolderID string `json:"folder_id,omitempty"`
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
// Nothing secret is decrypted: on v5 servers only the metadata is.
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
		folder, name, username, uri, _, _, err := helper.GetResourceFromDataWithOptions(c, r, api.Secret{}, *rt, false)
		if err != nil {
			failed++
			continue
		}
		out = append(out, entry{ID: r.ID, Name: name, Username: username, URI: uri, FolderID: folder})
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

// ── get ─────────────────────────────────────────────────────────────────────

func runGet(args []string) error {
	fs := flag.NewFlagSet("passbolt-get", flag.ContinueOnError)
	name := fs.String("name", "", "resource name (exact)")
	id := fs.String("id", "", "resource UUID")
	field := fs.String("field", "password", "password | username | uri | description | name")
	retrust := fs.Bool("retrust", false, "accept a changed server metadata key and re-pin it")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if (*name == "") == (*id == "") {
		return usageError{"give exactly one of --name or --id"}
	}
	f := strings.ToLower(strings.TrimSpace(*field))
	if !fields[f] {
		return usageError{"--field must be one of password, username, uri, description, name"}
	}
	if *id != "" && !uuidRE.MatchString(strings.TrimSpace(*id)) {
		return usageError{"--id must be a UUID"}
	}

	ctx, cancel, c, err := session(*retrust)
	if err != nil {
		return err
	}
	defer cancel()
	defer c.Logout(ctx)

	rid := strings.TrimSpace(*id)
	if rid == "" {
		entries, err := listEntries(ctx, c)
		if err != nil {
			return err
		}
		if rid, err = resolveByName(entries, *name); err != nil {
			return err
		}
	}
	val, err := getField(ctx, c, rid, f)
	if err != nil {
		return err
	}
	fmt.Println(val)
	return nil
}

// getField decrypts the resource's secret only when the field needs it.
func getField(ctx context.Context, c *api.Client, id, field string) (string, error) {
	r, err := c.GetResource(ctx, id)
	if err != nil {
		return "", fmt.Errorf("resource %s not found or not shared with this account: %w", id, err)
	}
	rt, err := c.GetResourceTypeCached(ctx, r.ResourceTypeID)
	if err != nil {
		return "", fmt.Errorf("getting the resource type: %w", err)
	}
	_, name, username, uri, _, description, err := helper.GetResourceFromDataWithOptions(c, *r, api.Secret{}, *rt, false)
	if err != nil {
		return "", fmt.Errorf("reading the resource: %w", err)
	}
	switch field {
	case "name":
		return name, nil
	case "username":
		return username, nil
	case "uri":
		return uri, nil
	case "description":
		if description != "" {
			return description, nil
		}
	}
	// password, or a description kept inside the secret.
	secret, err := c.GetSecret(ctx, id)
	if err != nil {
		return "", fmt.Errorf("getting the secret: %w", err)
	}
	_, _, _, _, password, description, err := helper.GetResourceFromDataWithOptions(c, *r, *secret, *rt, true)
	if err != nil {
		return "", fmt.Errorf("decrypting the secret: %w", err)
	}
	if field == "password" {
		return password, nil
	}
	return description, nil
}

// ── create ──────────────────────────────────────────────────────────────────

func runCreate(args []string) error {
	fs := flag.NewFlagSet("passbolt-create", flag.ContinueOnError)
	name := fs.String("name", "", "resource name (required)")
	username := fs.String("username", "", "login / username")
	uri := fs.String("uri", "", "service URL")
	description := fs.String("description", "", "description")
	stdinPw := fs.Bool("password-stdin", false, "read the password from stdin")
	generate := fs.Bool("generate", false, "generate a random password (never printed)")
	length := fs.Int("length", 32, "length of a generated password (16-128)")
	shareGroup := fs.String("share-group", "", "group name or UUID to share the new resource with")
	shareType := fs.String("share-type", "owner", "permission for --share-group: read | update | owner")
	asJSON := fs.Bool("json", false, "print JSON")
	retrust := fs.Bool("retrust", false, "accept a changed server metadata key and re-pin it")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if strings.TrimSpace(*name) == "" {
		return usageError{"--name is required"}
	}
	if *stdinPw == *generate {
		return usageError{"give exactly one of --password-stdin or --generate (a password is never taken from the command line)"}
	}
	perm, ok := permTypes[strings.ToLower(*shareType)]
	if !ok {
		return usageError{fmt.Sprintf("--share-type must be read, update or owner (got %q)", *shareType)}
	}

	var password string
	var err error
	if *generate {
		if *length < 16 || *length > 128 {
			return usageError{"--length must be between 16 and 128"}
		}
		if password, err = generatePassword(*length); err != nil {
			return err
		}
	} else {
		if password, err = readSecret(os.Stdin); err != nil {
			return fmt.Errorf("reading the password from stdin: %w", err)
		}
		if password == "" {
			return errors.New("empty password on stdin")
		}
	}

	ctx, cancel, c, err := session(*retrust)
	if err != nil {
		return err
	}
	defer cancel()
	defer c.Logout(ctx)

	id, err := helper.CreateResource(ctx, c, "", *name, *username, *uri, password, *description)
	if err != nil {
		return fmt.Errorf("creating the resource: %w", err)
	}
	group := strings.TrimSpace(*shareGroup)
	if group != "" {
		if err := shareWithGroup(ctx, c, id, group, perm); err != nil {
			// Never leave a credential stored but unshared: undo the create.
			if delErr := helper.DeleteResource(ctx, c, id); delErr != nil {
				return fmt.Errorf("%w -- AND the new resource %s could not be deleted: %v", err, id, delErr)
			}
			return fmt.Errorf("%w (the new resource %s was deleted again)", err, id)
		}
	}
	if *asJSON {
		return printJSON(map[string]any{"id": id, "name": *name, "shared_with_group": group, "generated": *generate})
	}
	fmt.Println(id)
	return nil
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
	group := fs.String("group", "", "group name or UUID to share with")
	pType := fs.String("type", "owner", "permission: read | update | owner")
	asJSON := fs.Bool("json", false, "print JSON")
	retrust := fs.Bool("retrust", false, "accept a changed server metadata key and re-pin it")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *id == "" || *group == "" {
		return usageError{"--id and --group are required"}
	}
	if !uuidRE.MatchString(strings.TrimSpace(*id)) {
		return usageError{"--id must be a UUID"}
	}
	perm, ok := permTypes[strings.ToLower(*pType)]
	if !ok {
		return usageError{fmt.Sprintf("--type must be read, update or owner (got %q)", *pType)}
	}

	ctx, cancel, c, err := session(*retrust)
	if err != nil {
		return err
	}
	defer cancel()
	defer c.Logout(ctx)

	if err := shareWithGroup(ctx, c, strings.TrimSpace(*id), strings.TrimSpace(*group), perm); err != nil {
		return err
	}
	if *asJSON {
		return printJSON(map[string]any{"id": strings.TrimSpace(*id), "group": *group, "type": strings.ToLower(*pType)})
	}
	return nil
}

// shareWithGroup grants group (name or UUID) permission perm on resourceID.
// A group that already holds exactly that permission is left alone, so retrying
// after a partial failure is safe.
func shareWithGroup(ctx context.Context, c *api.Client, resourceID, group string, perm int) error {
	gid, err := resolveGroup(ctx, c, group)
	if err != nil {
		return err
	}
	perms, err := c.GetResourcePermissions(ctx, resourceID)
	if err != nil {
		return fmt.Errorf("getting the resource's permissions: %w", err)
	}
	for _, p := range perms {
		if p.ARO == "Group" && p.AROForeignKey == gid && p.Type == perm {
			fmt.Fprintf(os.Stderr, "passbolt: %s is already shared with group %s at that level\n", resourceID, group)
			return nil
		}
	}
	if err := helper.ShareResourceWithUsersAndGroups(ctx, c, resourceID, nil, []string{gid}, perm); err != nil {
		return fmt.Errorf("sharing with group %s: %w", group, err)
	}
	return nil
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
		"hermes_home": cfg.HermesHome,
		"source":      cfg.Source,
		"url":         cfg.URL,
		"mfa_totp":    cfg.TOTPSecret != "",
		"pin_file":    cfg.PinPath,
		"pinned_key":  pin,
		"logged_in":   false,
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
	keys := []string{"hermes_home", "source", "url", "username", "full_name", "mfa_totp", "metadata_key", "pin_file", "pinned_key", "logged_in"}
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
