// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bradleyfalzon/ghinstallation/v2"
)

func TestOrgFromPath(t *testing.T) {
	tests := []struct {
		path string
		want string
	}{
		{"/tailscale/corp.git/info/refs", "tailscale"},
		{"/borderzero/border0-cli.git/git-upload-pack", "borderzero"},
		{"/TAILSCALE/Corp.git/info/refs", "tailscale"},
		{"/Org-Name/repo.git/info/refs", "org-name"},
		{"/", ""},
		{"", ""},
		{"/onlyone", ""},
		{"noslash", ""},
	}
	for _, tt := range tests {
		got := orgFromPath(tt.path)
		if got != tt.want {
			t.Errorf("orgFromPath(%q) = %q, want %q", tt.path, got, tt.want)
		}
	}
}

// roundTripperFunc adapts a function to http.RoundTripper.
type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestRoundTripChecksHost(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	// Stand-in for the GitHub API, so the transport never reaches the network.
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(map[string]string{"token": "tok"})
	}))
	t.Cleanup(api.Close)
	appsTr := ghinstallation.NewAppsTransportFromPrivateKey(http.DefaultTransport, 1, key)
	appsTr.BaseURL = api.URL
	mt := &multiOrgTransport{
		base:    http.DefaultTransport,
		appsTr:  appsTr,
		orgTr:   map[string]*ghinstallation.Transport{"tailscale": ghinstallation.NewFromAppsTransport(appsTr, 42)},
		orgInst: make(map[string]orgInstall),
		scoped:  make(map[string]*scopedTok),
		repos:   make(map[string]*installRepos),
	}

	tests := []struct {
		name string
		url  string
		ok   bool
	}{
		{"github", "https://github.com/tailscale/corp.git/info/refs", true},
		{"github case", "https://GitHub.com/tailscale/corp.git/info/refs", true},
		{"github with port", "https://github.com:443/tailscale/corp.git/info/refs", false},
		{"lookalike host", "https://github.com.evil.example/tailscale/corp/info/refs", false},
		{"other host", "https://github.com@evil.example/tailscale/corp/info/refs?service=git-upload-pack", false},
		{"http", "http://github.com/tailscale/corp/info/refs", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var called bool
			var gotAuth string
			mt.base = roundTripperFunc(func(req *http.Request) (*http.Response, error) {
				called = true
				gotAuth = req.Header.Get("Authorization")
				return &http.Response{StatusCode: 200, Body: http.NoBody}, nil
			})
			req, err := http.NewRequest(http.MethodGet, tt.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			_, err = mt.RoundTrip(req)
			if tt.ok {
				if err != nil || !called || gotAuth != "Basic eC1hY2Nlc3MtdG9rZW46dG9r" {
					t.Errorf("RoundTrip(%s) err = %v, called = %v, auth = %q; want token sent", tt.url, err, called, gotAuth)
				}
			} else if err == nil || called {
				t.Errorf("RoundTrip(%s) err = %v, called = %v; want refusal", tt.url, err, called)
			}
		})
	}
}

func TestScopedToken(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	var (
		mu       sync.Mutex
		mints    int // scoped token mints
		listings int // installation repo listings
		lastBody map[string]any
		lifetime = time.Hour
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == "POST" && r.URL.Path == "/app/installations/42/access_tokens":
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
				http.Error(w, "missing app JWT", 401)
				return
			}
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			if body["permissions"] == nil {
				// ghinstallation's own unscoped installation token,
				// used to list the installation's repos.
				w.WriteHeader(http.StatusCreated)
				json.NewEncoder(w).Encode(map[string]any{
					"token":      "inst-tok",
					"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
				})
				return
			}
			mints++
			lastBody = body
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]any{
				"token":      fmt.Sprintf("tok-%d", mints),
				"expires_at": time.Now().Add(lifetime).UTC().Format(time.RFC3339),
			})
		case r.Method == "GET" && r.URL.Path == "/installation/repositories":
			if r.Header.Get("Authorization") != "token inst-tok" {
				http.Error(w, "missing installation token", 401)
				return
			}
			listings++
			json.NewEncoder(w).Encode(map[string]any{
				"repositories": []map[string]string{{"name": "corp"}, {"name": "Tailscale"}, {"name": "other"}},
			})
		default:
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, 404)
		}
	}))
	defer ts.Close()

	appsTr := ghinstallation.NewAppsTransportFromPrivateKey(http.DefaultTransport, 1, key)
	appsTr.BaseURL = ts.URL
	mt := &multiOrgTransport{
		appsTr:  appsTr,
		apiBase: ts.URL,
		orgTr:   map[string]*ghinstallation.Transport{"tailscale": ghinstallation.NewFromAppsTransport(appsTr, 42)},
		orgInst: map[string]orgInstall{"tailscale": {id: 42}},
		scoped:  make(map[string]*scopedTok),
		repos:   make(map[string]*installRepos),
	}
	ctx := context.Background()

	// Granted repos the installation can't access ("stale") are
	// dropped, since GitHub would reject the whole token request.
	tok, err := mt.scopedToken(ctx, "tailscale", []string{"Corp", "tailscale", "stale"})
	if err != nil {
		t.Fatal(err)
	}
	if tok != "tok-1" {
		t.Errorf("token = %q; want tok-1", tok)
	}
	wantBody := map[string]any{
		"repositories": []any{"corp", "tailscale"},
		"permissions": map[string]any{
			"actions": "read", "checks": "read", "contents": "read", "issues": "read",
			"members": "read", "metadata": "read", "pull_requests": "read", "statuses": "read",
		},
	}
	if !reflect.DeepEqual(lastBody, wantBody) {
		t.Errorf("request body = %v; want %v", lastBody, wantBody)
	}

	// The same repo set, in any order or case, is served from cache.
	if tok, err := mt.scopedToken(ctx, "tailscale", []string{"tailscale", "corp"}); err != nil || tok != "tok-1" {
		t.Errorf("cached token = %q, %v; want tok-1", tok, err)
	}

	// An unscoped request mints a separate token with no repositories key.
	lifetime = time.Minute // inside the refresh window
	if tok, err := mt.scopedToken(ctx, "tailscale", nil); err != nil || tok != "tok-2" {
		t.Errorf("unscoped token = %q, %v; want tok-2", tok, err)
	}
	if _, ok := lastBody["repositories"]; ok {
		t.Errorf("unscoped request body has repositories: %v", lastBody)
	}

	// A token close to expiry is replaced.
	if tok, err := mt.scopedToken(ctx, "tailscale", nil); err != nil || tok != "tok-3" {
		t.Errorf("refreshed token = %q, %v; want tok-3", tok, err)
	}
	if mints != 3 {
		t.Errorf("mints = %d; want 3", mints)
	}

	// If no requested repos are accessible, fail without minting.
	if tok, err := mt.scopedToken(ctx, "tailscale", []string{"stale", "gone"}); err == nil {
		t.Errorf("inaccessible repos: got token %q; want error", tok)
	}
	if mints != 3 {
		t.Errorf("mints = %d after inaccessible request; want 3", mints)
	}
	if listings != 1 {
		t.Errorf("installation repo listings = %d; want 1 (cached)", listings)
	}
}

func TestScopedKey(t *testing.T) {
	a := scopedKey(42, normalizeRepoNames([]string{"Corp", "tailscale", "corp"}))
	b := scopedKey(42, normalizeRepoNames([]string{"tailscale", "corp"}))
	if a != b || a != "42:corp,tailscale" {
		t.Errorf("keys = %q, %q; want both %q", a, b, "42:corp,tailscale")
	}
	if got := scopedKey(42, normalizeRepoNames(nil)); got != "42:" {
		t.Errorf("unscoped key = %q; want %q", got, "42:")
	}
}

func TestScopedPermissions(t *testing.T) {
	tests := []struct {
		name    string
		granted map[string]string
		want    map[string]string
		wantErr bool
	}{
		{
			name:    "nil granted falls back to all apiReadPermissions",
			granted: nil,
			want:    apiReadPermissions,
		},
		{
			name: "includes members read when granted",
			granted: map[string]string{
				"contents": "read",
				"members":  "read",
				"metadata": "read",
			},
			want: map[string]string{
				"contents": "read",
				"members":  "read",
				"metadata": "read",
			},
		},
		{
			name: "downscopes write and admin to read and drops unknown scopes",
			granted: map[string]string{
				"contents":       "write",
				"members":        "write",
				"pull_requests":  "admin",
				"administration": "write",
			},
			want: map[string]string{
				"contents":      "read",
				"members":       "read",
				"pull_requests": "read",
			},
		},
		{
			name: "omits members when not granted",
			granted: map[string]string{
				"contents": "read",
				"issues":   "read",
				"metadata": "read",
			},
			want: map[string]string{
				"contents": "read",
				"issues":   "read",
				"metadata": "read",
			},
		},
		{
			name:    "non-nil empty map errors",
			granted: map[string]string{},
			wantErr: true,
		},
		{
			name:    "disjoint permissions errors",
			granted: map[string]string{"administration": "write"},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := scopedPermissions(tt.granted)
			if (err != nil) != tt.wantErr {
				t.Fatalf("scopedPermissions(%v) err = %v; wantErr = %v", tt.granted, err, tt.wantErr)
			}
			if !tt.wantErr && !reflect.DeepEqual(got, tt.want) {
				t.Errorf("scopedPermissions(%v) = %v; want %v", tt.granted, got, tt.want)
			}
		})
	}
}

func TestScopedTokenPermissionsByOrg(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	var (
		mu          sync.Mutex
		mints       int
		mintedPerms = map[string]map[string]any{} // path -> last requested permissions
		orgBPerms   = map[string]string{
			"contents": "read",
			"metadata": "read",
		}
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == "GET" && r.URL.Path == "/app/installations":
			json.NewEncoder(w).Encode([]map[string]any{
				{
					"id":      42,
					"account": map[string]string{"login": "OrgA"},
					"permissions": map[string]string{
						"contents":       "read",
						"members":        "write",
						"pull_requests":  "read",
						"administration": "write",
					},
				},
				{
					"id":          99,
					"account":     map[string]string{"login": "orgB"},
					"permissions": orgBPerms,
				},
			})
		case r.Method == "GET" && r.URL.Path == "/orgs/orgb/installation":
			json.NewEncoder(w).Encode(map[string]any{
				"id":          99,
				"permissions": orgBPerms,
			})
		case r.Method == "GET" && r.URL.Path == "/orgs/orgc/installation":
			json.NewEncoder(w).Encode(map[string]any{
				"id":          100,
				"permissions": map[string]string{"administration": "read"},
			})
		case r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/app/installations/") && strings.HasSuffix(r.URL.Path, "/access_tokens"):
			var body map[string]any
			json.NewDecoder(r.Body).Decode(&body)
			if body["permissions"] == nil {
				// ghinstallation requests an unscoped token during startup verification.
				w.WriteHeader(http.StatusCreated)
				json.NewEncoder(w).Encode(map[string]any{
					"token":      "inst-tok",
					"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
				})
				return
			}
			perms, _ := body["permissions"].(map[string]any)
			if len(perms) == 0 {
				t.Errorf("POST %s sent empty permissions map", r.URL.Path)
				http.Error(w, "empty permissions", 422)
				return
			}
			mints++
			mintedPerms[r.URL.Path] = perms
			w.WriteHeader(http.StatusCreated)
			json.NewEncoder(w).Encode(map[string]any{
				"token":      fmt.Sprintf("tok-%d", mints),
				"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			})
		default:
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, 404)
		}
	}))
	defer ts.Close()

	appsTr := ghinstallation.NewAppsTransportFromPrivateKey(http.DefaultTransport, 1, key)
	appsTr.BaseURL = ts.URL
	mt := &multiOrgTransport{
		appsTr:  appsTr,
		apiBase: ts.URL,
		orgTr:   make(map[string]*ghinstallation.Transport),
		orgInst: make(map[string]orgInstall),
		scoped:  make(map[string]*scopedTok),
		repos:   make(map[string]*installRepos),
	}
	ctx := context.Background()

	n, err := mt.discoverAllInstallations(ctx)
	if err != nil {
		t.Fatalf("discoverAllInstallations: %v", err)
	}
	if n != 2 {
		t.Fatalf("discovered %d installations; want 2", n)
	}

	// orgA has members: write, which must be downscoped to members: read.
	if tok, err := mt.scopedToken(ctx, "orga", nil); err != nil || tok != "tok-1" {
		t.Fatalf("orga token = %q, %v; want tok-1", tok, err)
	}
	wantOrgA := map[string]any{"contents": "read", "members": "read", "pull_requests": "read"}
	if got := mintedPerms["/app/installations/42/access_tokens"]; !reflect.DeepEqual(got, wantOrgA) {
		t.Errorf("orga permissions = %v; want %v", got, wantOrgA)
	}

	// orgB lacks members, so its token must omit members and still succeed.
	if tok, err := mt.scopedToken(ctx, "orgb", nil); err != nil || tok != "tok-2" {
		t.Fatalf("orgb token = %q, %v; want tok-2", tok, err)
	}
	wantOrgB := map[string]any{"contents": "read", "metadata": "read"}
	if got := mintedPerms["/app/installations/99/access_tokens"]; !reflect.DeepEqual(got, wantOrgB) {
		t.Errorf("orgb permissions = %v; want %v", got, wantOrgB)
	}

	// orgC has no overlapping permissions and must fail without sending a token request.
	if tok, err := mt.scopedToken(ctx, "orgc", nil); err == nil {
		t.Errorf("orgc token = %q; want error", tok)
	}
	if _, called := mintedPerms["/app/installations/100/access_tokens"]; called {
		t.Errorf("orgc unexpectedly called access_tokens")
	}

	// Direct calls to mintScopedToken with empty permissions must also fail before HTTP.
	if _, _, err := mt.mintScopedToken(ctx, 42, map[string]string{}, nil); err == nil {
		t.Errorf("mintScopedToken with empty perms succeeded; want error")
	}

	// Simulate orgB later accepting members: read and the installation cache expiring.
	mu.Lock()
	orgBPerms = map[string]string{
		"contents": "read",
		"members":  "read",
		"metadata": "read",
	}
	mu.Unlock()
	mt.mu.Lock()
	inst := mt.orgInst["orgb"]
	inst.fetched = time.Now().Add(-installationReposTTL - time.Minute)
	mt.orgInst["orgb"] = inst
	mt.mu.Unlock()

	if tok, err := mt.scopedToken(ctx, "orgb", nil); err != nil || tok != "tok-3" {
		t.Fatalf("refreshed orgb token = %q, %v; want tok-3", tok, err)
	}
	wantOrgBRefreshed := map[string]any{"contents": "read", "members": "read", "metadata": "read"}
	if got := mintedPerms["/app/installations/99/access_tokens"]; !reflect.DeepEqual(got, wantOrgBRefreshed) {
		t.Errorf("refreshed orgb permissions = %v; want %v", got, wantOrgBRefreshed)
	}
}
