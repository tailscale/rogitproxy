// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/bradleyfalzon/ghinstallation/v2"
	"github.com/tailscale/setec/client/setec"
)

var (
	gitHubAppID = flag.Int64("github-app-id", 3091475, "GitHub App ID")
	setecSecret = flag.String("setec-secret", "prod/rogitproxy/github-app-key-pem", "setec secret name for the GitHub App private key")
)

// GitHubAppTransport returns an http.RoundTripper that authenticates
// HTTPS requests to GitHub using a GitHub App installation token as
// basic auth (x-access-token:<token>), which is the format GitHub's
// git smart HTTP endpoints require.
//
// It discovers all installations of the GitHub App at startup and
// caches per-org transports. New org installations are discovered
// lazily on first request.
//
// It reads the private key from ~/keys/rogitproxy.pem on disk,
// falling back to setec if setecURL is non-empty.
//
// It returns the transport and the number of org installations
// discovered at startup.
func GitHubAppTransport(ctx context.Context, setecURL string, setecDo func(*http.Request) (*http.Response, error)) (*multiOrgTransport, error) {
	keyPEM, err := getGitHubAppPrivateKey(ctx, setecURL, setecDo)
	if err != nil {
		return nil, err
	}
	appsTr, err := ghinstallation.NewAppsTransport(http.DefaultTransport, *gitHubAppID, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("creating GitHub app transport: %w", err)
	}

	mt := &multiOrgTransport{
		base:    http.DefaultTransport,
		appsTr:  appsTr,
		orgTr:   make(map[string]*ghinstallation.Transport),
		orgInst: make(map[string]orgInstall),
		scoped:  make(map[string]*scopedTok),
		repos:   make(map[string]*installRepos),
	}

	return mt, nil
}

// orgInstall caches a GitHub App installation's ID and granted permissions.
type orgInstall struct {
	id      int64
	perms   map[string]string // granted permissions from GitHub, e.g. {"contents": "read"}
	fetched time.Time
}

// multiOrgTransport is an http.RoundTripper that routes GitHub API
// requests to the correct GitHub App installation based on the org
// in the request URL path. It caches per-org installation transports
// and lazily discovers new ones on cache miss.
type multiOrgTransport struct {
	base    http.RoundTripper
	appsTr  *ghinstallation.AppsTransport
	apiBase string // optional; GitHub API base URL for minting scoped tokens (default "https://api.github.com")

	mu      sync.RWMutex
	orgTr   map[string]*ghinstallation.Transport // lowercase org -> transport
	orgInst map[string]orgInstall                // lowercase org -> installation ID and granted permissions
	scoped  map[string]*scopedTok                // scopedKey -> read-only scoped token
	repos   map[string]*installRepos             // lowercase org -> repos accessible to its installation
}

func (t *multiOrgTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// Only attach installation token credentials to the git backend host,
	// never a redirected or attacker-controlled host.
	if req.URL.Scheme != "https" || !strings.EqualFold(req.URL.Host, "github.com") {
		return nil, fmt.Errorf("refusing to send GitHub App credentials to %s://%s", req.URL.Scheme, req.URL.Host)
	}
	org := orgFromPath(req.URL.Path)
	if org == "" {
		return nil, fmt.Errorf("cannot determine org from request path %q", req.URL.Path)
	}

	itr, err := t.transportForOrg(req.Context(), org)
	if err != nil {
		return nil, fmt.Errorf("getting transport for org %q: %w", org, err)
	}

	tok, err := itr.Token(req.Context())
	if err != nil {
		return nil, fmt.Errorf("getting GitHub App token for org %q: %w", org, err)
	}
	req = req.Clone(req.Context())
	req.SetBasicAuth("x-access-token", tok)
	return t.base.RoundTrip(req)
}

// orgFromPath extracts the GitHub org from a URL path like
// "/tailscale/corp.git/info/refs". It returns the lowercased org
// name, or "" if the path doesn't contain one.
func orgFromPath(path string) string {
	path = strings.TrimPrefix(path, "/")
	slash := strings.IndexByte(path, '/')
	if slash <= 0 {
		return ""
	}
	return strings.ToLower(path[:slash])
}

// transportForOrg returns a cached ghinstallation.Transport for the
// given org. On cache miss it discovers the installation via the
// GitHub API and caches the result.
func (t *multiOrgTransport) transportForOrg(ctx context.Context, org string) (*ghinstallation.Transport, error) {
	t.mu.RLock()
	itr, ok := t.orgTr[org]
	t.mu.RUnlock()
	if ok {
		return itr, nil
	}

	// On cache miss, discover the installation for this org.
	inst, err := t.findInstallationForOrg(ctx, org)
	if err != nil {
		return nil, err
	}
	itr = ghinstallation.NewFromAppsTransport(t.appsTr, inst.id)
	t.mu.Lock()
	t.orgInst[org] = inst
	// Only store the new transport if we did not lose the race.
	if existing, ok := t.orgTr[org]; !ok {
		t.orgTr[org] = itr
	} else {
		itr = existing
	}
	t.mu.Unlock()
	return itr, nil
}

// installationForOrg returns the GitHub App installation info for the
// given lowercase org. It discovers the installation via the GitHub API
// on cache miss or after installationReposTTL so newly accepted
// permissions take effect without a restart.
func (t *multiOrgTransport) installationForOrg(ctx context.Context, org string) (orgInstall, error) {
	t.mu.RLock()
	inst, ok := t.orgInst[org]
	t.mu.RUnlock()
	if ok && (inst.fetched.IsZero() || time.Since(inst.fetched) < installationReposTTL) {
		return inst, nil
	}
	fresh, err := t.findInstallationForOrg(ctx, org)
	if err != nil {
		if ok {
			log.Printf("ghapi: refreshing installation for %s failed (using cached): %v", org, err)
			return inst, nil
		}
		return orgInstall{}, err
	}
	t.mu.Lock()
	t.orgInst[org] = fresh
	t.mu.Unlock()
	return fresh, nil
}

// apiReadPermissions are the read-only permissions requested for
// downscoped installation tokens used by the GitHub API proxy. They
// cover what a read-only collaborator can see on the website: code,
// Actions runs and logs, checks, commit statuses, issues, pull
// requests (including comments and reviews), and org teams/members.
//
// Each org's token requests the intersection of apiReadPermissions and
// the permissions granted to that org's GitHub App installation, so
// adding a permission here does not break orgs whose admins have not
// accepted it yet.
var apiReadPermissions = map[string]string{
	"actions":       "read",
	"checks":        "read",
	"contents":      "read",
	"issues":        "read",
	"members":       "read",
	"metadata":      "read",
	"pull_requests": "read",
	"statuses":      "read",
}

// scopedPermissions returns the intersection of apiReadPermissions and
// the permissions granted to an installation. Any non-empty granted
// level (such as "write" or "admin") is downscoped to "read". If
// granted is nil, all of apiReadPermissions are requested. It returns
// an error if the intersection is empty, because GitHub treats an empty
// permissions object as requesting all installation permissions.
func scopedPermissions(granted map[string]string) (map[string]string, error) {
	perms := make(map[string]string, len(apiReadPermissions))
	for k, want := range apiReadPermissions {
		if granted == nil || granted[k] != "" {
			perms[k] = want
		}
	}
	if len(perms) == 0 {
		return nil, errors.New("GitHub App installation has none of the required read permissions")
	}
	return perms, nil
}

// scopedTokenRefreshWindow is how long before expiry a cached scoped
// token is replaced. Installation tokens live for one hour.
const scopedTokenRefreshWindow = 5 * time.Minute

// scopedTok is a cached downscoped installation token.
type scopedTok struct {
	mu      sync.Mutex // held while minting, so each key mints at most once at a time
	token   string
	expires time.Time
	perms   map[string]string // permissions the cached token was minted with
}

// scopedToken returns a GitHub App installation token for the given
// lowercase org that has only read-only permissions (the intersection
// of apiReadPermissions and the installation's granted permissions)
// and, if repos is non-empty, can only access the named repos (bare
// repo names without the org prefix).
//
// Tokens are cached per distinct (installation, repo set) pair until
// shortly before they expire or the installation's granted permissions
// change.
//
// It mints tokens with the GitHub API directly rather than via
// ghinstallation's InstallationTokenOptions, as that field's type
// comes from whichever go-github major version the ghinstallation
// selected by the main module uses, which this package can't control
// when built as a dependency.
func (t *multiOrgTransport) scopedToken(ctx context.Context, org string, repos []string) (string, error) {
	inst, err := t.installationForOrg(ctx, org)
	if err != nil {
		return "", err
	}
	perms, err := scopedPermissions(inst.perms)
	if err != nil {
		return "", fmt.Errorf("scoped permissions for org %q: %w", org, err)
	}
	repos = normalizeRepoNames(repos)
	var dropped []string
	if len(repos) > 1 {
		// GitHub rejects the whole token request if any named repo
		// isn't accessible to the installation, so a single stale or
		// mistyped grant would otherwise break every multi-repo
		// (search and GraphQL) request for its holders.
		ok, err := t.installationRepos(ctx, org)
		if err != nil {
			return "", err
		}
		var kept []string
		for _, r := range repos {
			if ok[r] {
				kept = append(kept, r)
			} else {
				dropped = append(dropped, r)
			}
		}
		if len(kept) == 0 {
			return "", fmt.Errorf("none of the requested repos in org %q are accessible to the GitHub App installation", org)
		}
		repos = kept
	}
	key := scopedKey(inst.id, repos)

	t.mu.Lock()
	st, ok := t.scoped[key]
	if !ok {
		st = new(scopedTok)
		t.scoped[key] = st
	}
	t.mu.Unlock()

	st.mu.Lock()
	defer st.mu.Unlock()
	if st.token != "" && time.Until(st.expires) > scopedTokenRefreshWindow && maps.Equal(st.perms, perms) {
		return st.token, nil
	}
	if len(dropped) > 0 {
		log.Printf("ghapi: scoped token for %s omits granted repos not accessible to the GitHub App installation: %v", org, dropped)
	}
	tok, expires, err := t.mintScopedToken(ctx, inst.id, perms, repos)
	if err != nil {
		return "", err
	}
	st.token, st.expires, st.perms = tok, expires, perms
	return tok, nil
}

// installationReposTTL is how long the list of repos accessible to an
// installation is cached.
const installationReposTTL = 10 * time.Minute

// installRepos is a cached set of the repos an installation can access.
type installRepos struct {
	names   map[string]bool // lowercase bare repo names
	fetched time.Time
}

// installationRepos returns the set of lowercase bare repo names that
// the GitHub App installation for org can access. It's cached for
// installationReposTTL.
func (t *multiOrgTransport) installationRepos(ctx context.Context, org string) (map[string]bool, error) {
	t.mu.RLock()
	ir, ok := t.repos[org]
	t.mu.RUnlock()
	if ok && time.Since(ir.fetched) < installationReposTTL {
		return ir.names, nil
	}

	itr, err := t.transportForOrg(ctx, org)
	if err != nil {
		return nil, err
	}
	apiBase := cmp.Or(t.apiBase, "https://api.github.com")
	names := map[string]bool{}
	const perPage = 100
	for page := 1; ; page++ {
		url := fmt.Sprintf("%s/installation/repositories?per_page=%d&page=%d", apiBase, perPage, page)
		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		resp, err := itr.RoundTrip(req)
		if err != nil {
			return nil, fmt.Errorf("listing installation repos for %q: %w", org, err)
		}
		var res struct {
			Repositories []struct {
				Name string `json:"name"`
			} `json:"repositories"`
		}
		if resp.StatusCode != 200 {
			resp.Body.Close()
			return nil, fmt.Errorf("listing installation repos for %q: HTTP %d", org, resp.StatusCode)
		}
		err = json.NewDecoder(resp.Body).Decode(&res)
		resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("decoding installation repos for %q: %w", org, err)
		}
		for _, r := range res.Repositories {
			names[strings.ToLower(r.Name)] = true
		}
		if len(res.Repositories) < perPage {
			break
		}
	}

	t.mu.Lock()
	t.repos[org] = &installRepos{names: names, fetched: time.Now()}
	t.mu.Unlock()
	return names, nil
}

// mintScopedToken creates a new read-only installation token for
// installID with the given non-empty perms, restricted to repos if
// non-empty, using the App JWT.
func (t *multiOrgTransport) mintScopedToken(ctx context.Context, installID int64, perms map[string]string, repos []string) (token string, expires time.Time, err error) {
	if len(perms) == 0 {
		return "", time.Time{}, errors.New("refusing to mint scoped token with empty permissions")
	}
	body, err := json.Marshal(struct {
		Repositories []string          `json:"repositories,omitempty"`
		Permissions  map[string]string `json:"permissions"`
	}{repos, perms})
	if err != nil {
		return "", time.Time{}, err
	}
	apiBase := cmp.Or(t.apiBase, "https://api.github.com")
	url := fmt.Sprintf("%s/app/installations/%d/access_tokens", apiBase, installID)
	req, err := http.NewRequestWithContext(ctx, "POST", url, bytes.NewReader(body))
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.appsTr.RoundTrip(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("creating scoped token: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", time.Time{}, fmt.Errorf("creating scoped token for installation %d: HTTP %d: %s", installID, resp.StatusCode, msg)
	}
	var res struct {
		Token     string    `json:"token"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return "", time.Time{}, fmt.Errorf("decoding scoped token response: %w", err)
	}
	if res.Token == "" {
		return "", time.Time{}, errors.New("empty scoped token in response")
	}
	return res.Token, res.ExpiresAt, nil
}

// normalizeRepoNames returns a sorted, deduplicated, lowercased copy
// of repos.
func normalizeRepoNames(repos []string) []string {
	if len(repos) == 0 {
		return nil
	}
	ret := make([]string, len(repos))
	for i, r := range repos {
		ret[i] = strings.ToLower(r)
	}
	slices.Sort(ret)
	return slices.Compact(ret)
}

// scopedKey returns the scoped token cache key for the given
// installation ID and normalized repo names.
func scopedKey(installID int64, repos []string) string {
	return fmt.Sprintf("%d:%s", installID, strings.Join(repos, ","))
}

// findInstallationForOrg calls GET /orgs/{org}/installation using the
// App JWT to discover the installation ID and granted permissions for
// the given org.
func (t *multiOrgTransport) findInstallationForOrg(ctx context.Context, org string) (orgInstall, error) {
	apiBase := cmp.Or(t.apiBase, "https://api.github.com")
	url := fmt.Sprintf("%s/orgs/%s/installation", apiBase, org)
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return orgInstall{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := t.appsTr.RoundTrip(req)
	if err != nil {
		return orgInstall{}, fmt.Errorf("GitHub API request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return orgInstall{}, fmt.Errorf("GitHub App not installed on org %q (HTTP %d)", org, resp.StatusCode)
	}
	var result struct {
		ID          int64             `json:"id"`
		Permissions map[string]string `json:"permissions"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return orgInstall{}, fmt.Errorf("decoding installation response: %w", err)
	}
	if result.ID == 0 {
		return orgInstall{}, fmt.Errorf("no installation ID returned for org %q", org)
	}
	return orgInstall{
		id:      result.ID,
		perms:   result.Permissions,
		fetched: time.Now(),
	}, nil
}

// discoverAllInstallations calls GET /app/installations to enumerate
// all installations of the GitHub App and pre-populates the org cache.
// It returns the number of installations found.
func (t *multiOrgTransport) discoverAllInstallations(ctx context.Context) (int, error) {
	apiBase := cmp.Or(t.apiBase, "https://api.github.com")
	url := apiBase + "/app/installations?per_page=100"
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := t.appsTr.RoundTrip(req)
	if err != nil {
		return 0, fmt.Errorf("listing installations: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, fmt.Errorf("listing installations: HTTP %d", resp.StatusCode)
	}

	var installations []struct {
		ID      int64 `json:"id"`
		Account struct {
			Login string `json:"login"`
		} `json:"account"`
		Permissions map[string]string `json:"permissions"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&installations); err != nil {
		return 0, fmt.Errorf("decoding installations: %w", err)
	}

	var verified bool
	for _, inst := range installations {
		org := strings.ToLower(inst.Account.Login)
		if org == "" {
			continue
		}
		itr := ghinstallation.NewFromAppsTransport(t.appsTr, inst.ID)

		// Verify we can get a token for at least one installation.
		if !verified {
			if _, err := itr.Token(ctx); err != nil {
				return 0, fmt.Errorf("getting initial token for org %q (installation %d): %w", org, inst.ID, err)
			}
			verified = true
		}

		t.mu.Lock()
		t.orgTr[org] = itr
		t.orgInst[org] = orgInstall{
			id:      inst.ID,
			perms:   inst.Permissions,
			fetched: time.Now(),
		}
		t.mu.Unlock()
	}
	return len(installations), nil
}

func getGitHubAppPrivateKeyFromDisk() (_ []byte, ok bool) {
	if home, err := os.UserHomeDir(); err == nil {
		if pem, err := os.ReadFile(filepath.Join(home, "keys", "rogitproxy.pem")); err == nil {
			return pem, true
		}
	}
	return nil, false
}

func getGitHubAppPrivateKey(ctx context.Context, setecURL string, setecDo func(*http.Request) (*http.Response, error)) ([]byte, error) {
	if pem, ok := getGitHubAppPrivateKeyFromDisk(); ok {
		return pem, nil
	}

	if setecURL != "" {
		sc := setec.Client{
			Server: setecURL,
			DoHTTP: setecDo,
		}
		ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		v, err := sc.Get(ctx, *setecSecret)
		if err != nil {
			return nil, fmt.Errorf("setec: %w", err)
		}
		return v.Value, nil
	}

	return nil, fmt.Errorf("no GitHub App private key found (tried ~/keys/rogitproxy.pem; set --setec-url to use setec)")
}
