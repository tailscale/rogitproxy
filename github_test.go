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
		orgID:   map[string]int64{"tailscale": 42},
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
			"metadata": "read", "pull_requests": "read", "statuses": "read",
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
