package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/gopenpgp/v3/crypto"
	"github.com/passbolt/go-passbolt/api"
)

const (
	recID   = "11111111-1111-4111-8111-111111111111"
	agentID = "22222222-2222-4222-8222-222222222222"
	aliceID = "33333333-3333-4333-8333-333333333333"
	bobID   = "44444444-4444-4444-8444-444444444444"
	opsID   = "55555555-5555-4555-8555-555555555555"
	typeID  = "66666666-6666-4666-8666-666666666666"

	secretJSON = `{"object_type":"PASSBOLT_SECRET_DATA","password":"s3cret"}`
)

func TestShareTarget(t *testing.T) {
	withDefault := &Config{ShareGroup: "Agents", ShareType: "update"}
	for _, tc := range []struct {
		name, user, group, level string
		cfg                      *Config
		want                     [3]string
		wantErr                  bool
	}{
		{name: "a user gets read", user: "alice@example.com", cfg: &Config{}, want: [3]string{"User", "alice@example.com", "read"}},
		{name: "a user never gets the default group or its level", user: "alice@example.com", cfg: withDefault, want: [3]string{"User", "alice@example.com", "read"}},
		{name: "a user at a given level", user: "alice@example.com", level: "Update", cfg: &Config{}, want: [3]string{"User", "alice@example.com", "update"}},
		{name: "a group gets owner", group: "Ops", cfg: withDefault, want: [3]string{"Group", "Ops", "owner"}},
		{name: "neither: the default group", cfg: withDefault, want: [3]string{"Group", "Agents", "update"}},
		{name: "neither, no default", cfg: &Config{}, wantErr: true},
		{name: "both", user: "alice@example.com", group: "Ops", cfg: withDefault, wantErr: true},
	} {
		aro, target, level, err := shareTarget(tc.user, tc.group, tc.level, tc.cfg)
		var ue usageError
		if tc.wantErr {
			if !errors.As(err, &ue) {
				t.Errorf("%s: err = %v, want a usage error", tc.name, err)
			}
			continue
		}
		if got := [3]string{aro, target, level}; err != nil || got != tc.want {
			t.Errorf("%s: got %v, %v; want %v", tc.name, got, err, tc.want)
		}
	}
}

// Refused before the account is even loaded.
func TestRunShareRefusesBadFlags(t *testing.T) {
	for _, args := range [][]string{
		{"--id", recID, "--user", "", "--group", "Ops"},
		{"--id", recID, "--user", " "},
		{"--id", recID, "--user", "alice@example.com", "--group", "Ops"},
		{"--id", recID, "--user", "alice@example.com", "--type", "admin"},
		{"--id", "x", "--user", "alice@example.com"},
		{"--user", "alice@example.com"},
	} {
		var ue usageError
		if err := runShare(args); !errors.As(err, &ue) {
			t.Errorf("%v: err = %v, want a usage error", args, err)
		}
	}
}

func TestPickUser(t *testing.T) {
	key := &api.GPGKey{}
	past := &api.Time{Time: time.Now().Add(-time.Hour)}
	users := []api.User{
		{ID: agentID, Username: "agent@example.com", GPGKey: key},
		{ID: aliceID, Username: "alice@example.com", GPGKey: key},
		{ID: "a1", Username: "dup@example.com", GPGKey: key},
		{ID: "a2", Username: "DUP@example.com", GPGKey: key},
		{ID: "a3", Username: "new@example.com"},
		{ID: "a4", Username: "off@example.com", GPGKey: key, Disabled: past},
		{ID: "a5", Username: "gone@example.com", GPGKey: key, Deleted: true},
	}
	for _, want := range []string{"alice@example.com", "Alice@Example.com", aliceID, strings.ToUpper(aliceID)} {
		if got, err := pickUser(users, want, agentID); err != nil || got != aliceID {
			t.Errorf("%s: %q, %v", want, got, err)
		}
	}
	for want, msg := range map[string]string{
		"alice":              "no user",
		"nobody@example.com": "no user",
		"gone@example.com":   "no user",
		"dup@example.com":    "a1, a2",
		"new@example.com":    "not finished",
		"off@example.com":    "disabled",
		"agent@example.com":  "own account",
	} {
		if got, err := pickUser(users, want, agentID); err == nil || got != "" || !strings.Contains(err.Error(), msg) {
			t.Errorf("%s: %q, %v; want an error with %q", want, got, err, msg)
		}
	}
}

// fakePassbolt is one record on a server, enough of it to run a whole share.
type fakePassbolt struct {
	perms   []api.Permission
	own     int // the agent's effective level; 0: the server does not say
	secrets []api.Secret
	writes  int // simulate and share requests
}

func (f *fakePassbolt) level(aro, id string) int {
	for _, p := range f.perms {
		if p.ARO == aro && p.AROForeignKey == id {
			return p.Type
		}
	}
	return 0
}

func newKey(t *testing.T, name string) (private, public string) {
	t.Helper()
	k, err := crypto.PGP().KeyGeneration().AddUserId(name, name+"@example.com").New().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	locked, err := crypto.PGP().LockKey(k, []byte("test"))
	if err != nil {
		t.Fatal(err)
	}
	if private, err = locked.Armor(); err != nil {
		t.Fatal(err)
	}
	if public, err = k.GetArmoredPublicKey(); err != nil {
		t.Fatal(err)
	}
	return private, public
}

func (f *fakePassbolt) start(t *testing.T) (c *api.Client, bob *api.Client) {
	t.Helper()
	agentPriv, agentPub := newKey(t, "agent")
	bobPriv, bobPub := newKey(t, "bob")
	var secretData string
	refused := func() bool { return f.own != 15 && f.level("User", agentID) != 15 }

	reply := func(w http.ResponseWriter, status string, code int, msg string, body any) {
		raw, _ := json.Marshal(body)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"header": map[string]any{"status": status, "code": code, "message": msg}, "body": json.RawMessage(raw)})
	}
	ok := func(w http.ResponseWriter, body any) { reply(w, "success", 200, "ok", body) }
	get := func(mux *http.ServeMux, path string, body func() any) {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, _ *http.Request) { ok(w, body()) })
	}
	mux := http.NewServeMux()
	get(mux, "/users.json", func() any {
		return []api.User{
			{ID: agentID, Username: "agent@example.com", GPGKey: &api.GPGKey{ArmoredKey: agentPub}},
			{ID: bobID, Username: "bob@example.com", GPGKey: &api.GPGKey{ArmoredKey: bobPub}},
		}
	})
	get(mux, "/groups.json", func() any { return []api.Group{{ID: opsID, Name: "Ops"}} })
	get(mux, "/permissions/resource/"+recID+".json", func() any { return f.perms })
	get(mux, "/secrets/resource/"+recID+".json", func() any { return api.Secret{ResourceID: recID, Data: secretData} })
	rec := api.Resource{ID: recID, Name: "Mail relay", ResourceTypeID: typeID}
	get(mux, "/resources/"+recID+".json", func() any { return rec })
	get(mux, "/resource-types/"+typeID+".json", func() any {
		return map[string]any{"id": typeID, "slug": "v5-default", "definition": []any{}}
	})
	mux.HandleFunc("GET /resources.json", func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query(); q.Get("filter[has-id][]") != recID || q.Get("contain[permission]") == "" {
			t.Errorf("own-permission query: %v", q)
		}
		out := rec
		if f.own != 0 {
			out.Permission = &api.Permission{Type: f.own}
		}
		ok(w, []api.Resource{out})
	})
	write := func(apply bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			f.writes++
			if refused() {
				reply(w, "error", 403, "You are not authorized to share this resource.", nil)
				return
			}
			var req api.ResourceShareRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Error(err)
			}
			res := api.ResourceShareSimulationResult{}
			for _, p := range req.Permissions {
				if p.IsNew && p.ARO == "User" {
					res.Changes.Added = append(res.Changes.Added,
						api.ResourceShareSimulationChange{User: api.ResourceShareSimulationUser{ID: p.AROForeignKey}})
				}
				if apply {
					f.perms = append(f.perms, p)
				}
			}
			if apply {
				f.secrets = append(f.secrets, req.Secrets...)
			}
			ok(w, res)
		}
	}
	mux.HandleFunc("POST /share/simulate/resource/"+recID+".json", write(false))
	mux.HandleFunc("PUT /share/resource/"+recID+".json", write(true))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request: %s %s", r.Method, r.URL)
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client := func(priv string) *api.Client {
		c, err := api.NewClient(srv.Client(), "test", srv.URL, priv, "test")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c, bob = client(agentPriv), client(bobPriv)
	var err error
	if secretData, err = c.EncryptMessage(secretJSON); err != nil {
		t.Fatal(err)
	}
	return c, bob
}

func perm(aro, id string, level int) api.Permission {
	return api.Permission{ID: "p-" + id, ACO: "Resource", ACOForeignKey: recID, ARO: aro, AROForeignKey: id, Type: level}
}

func TestShareWithOneUser(t *testing.T) {
	f := &fakePassbolt{own: 15, perms: []api.Permission{perm("User", agentID, 15), perm("Group", opsID, 7)}}
	c, bob := f.start(t)
	ctx := context.Background()
	if err := shareResource(ctx, c, recID, "User", "Bob@example.com", 1); err != nil {
		t.Fatal(err)
	}
	if len(f.perms) != 3 || f.level("User", bobID) != 1 || f.level("User", agentID) != 15 || f.level("Group", opsID) != 7 {
		t.Fatalf("permissions: %+v", f.perms)
	}
	if len(f.secrets) != 1 || f.secrets[0].UserID != bobID {
		t.Fatalf("secrets: %+v", f.secrets)
	}
	if got, err := bob.DecryptMessage(f.secrets[0].Data); err != nil || got != secretJSON {
		t.Fatalf("bob reads %q, %v", got, err)
	}

	// Again: nothing is sent.
	before := f.writes
	if err := shareResource(ctx, c, recID, "User", bobID, 1); err != nil || f.writes != before {
		t.Fatalf("second share: %v, %d writes", err, f.writes-before)
	}
}

func TestShareRefusalsChangeNothing(t *testing.T) {
	for _, tc := range []struct {
		name        string
		f           *fakePassbolt
		aro, target string
		want        string
		writes      int
	}{
		{"read access", &fakePassbolt{own: 1, perms: []api.Permission{perm("User", agentID, 1)}},
			"User", "bob@example.com", "You have read access to this record. Only an owner can share it", 0},
		{"update access, a group", &fakePassbolt{own: 7, perms: []api.Permission{perm("User", agentID, 7)}},
			"Group", "Ops", "You have update access to this record. Only an owner can share it", 0},
		{"level unknown: the server's 403", &fakePassbolt{perms: []api.Permission{perm("User", agentID, 1)}},
			"User", "bob@example.com", "Only an owner can share it", 1},
		{"unknown user", &fakePassbolt{own: 15, perms: []api.Permission{perm("User", agentID, 15)}},
			"User", "carol@example.com", "no user", 0},
		{"a user's access is not lowered", &fakePassbolt{own: 15, perms: []api.Permission{perm("User", agentID, 15), perm("User", bobID, 7)}},
			"User", "bob@example.com", "already has update access", 0},
	} {
		c, _ := tc.f.start(t)
		before := len(tc.f.perms)
		err := shareResource(context.Background(), c, recID, tc.aro, tc.target, 1)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
		if tc.f.writes != tc.writes || len(tc.f.perms) != before || len(tc.f.secrets) != 0 {
			t.Errorf("%s: %d writes, permissions %+v", tc.name, tc.f.writes, tc.f.perms)
		}
	}
}

// Ownership through a group counts, and a group share still works.
func TestShareWithGroupAsOwnerThroughAGroup(t *testing.T) {
	f := &fakePassbolt{own: 15, perms: []api.Permission{perm("Group", aliceID, 15), perm("User", agentID, 1)}}
	c, _ := f.start(t)
	if err := shareResource(context.Background(), c, recID, "Group", "Ops", 15); err != nil {
		t.Fatal(err)
	}
	if f.level("Group", opsID) != 15 {
		t.Fatalf("permissions: %+v", f.perms)
	}
}
