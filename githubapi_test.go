// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"tailscale.com/client/tailscale/apitype"
)

// tokenCall records a call to APIProxy.Token.
type tokenCall struct {
	org   string
	repos []string
}

// apiTestEnv is a test APIProxy in front of a fake upstream GitHub API.
type apiTestEnv struct {
	proxy    *httptest.Server
	upstream *httptest.Server
	blob     *httptest.Server // redirect target, like Actions log storage

	mu         sync.Mutex
	failOrgs   map[string]bool // orgs whose token requests fail
	tokenCalls []tokenCall
	upReqs     []*http.Request // requests seen by upstream
	blobReqs   []*http.Request // requests seen by blob
}

func newAPITestEnv(t *testing.T, who *apitype.WhoIsResponse) *apiTestEnv {
	t.Helper()
	e := &apiTestEnv{}

	e.blob = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.blobReqs = append(e.blobReqs, r.Clone(context.Background()))
		e.mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "log line with "+e.upstream.URL+"/ untouched\n")
	}))
	t.Cleanup(e.blob.Close)

	e.upstream = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.upReqs = append(e.upReqs, r.Clone(context.Background()))
		e.mu.Unlock()
		base := "http://" + r.Host
		switch {
		case r.URL.Path == "/graphql":
			body, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			fmt.Fprintf(w, `{"data":{"echo":%q}}`, body)
		case strings.HasSuffix(r.URL.Path, "/logs"):
			http.Redirect(w, r, e.blob.URL+"/signed?sig=abc", http.StatusFound)
		default:
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			// GitHub paginates repo resources by numeric repo ID.
			w.Header().Set("Link", fmt.Sprintf(`<%s/repositories/177498194/pulls?page=2>; rel="next"`, base))
			w.Header().Set("X-RateLimit-Remaining", "4999")
			w.Header().Set("Set-Cookie", "secret=1")
			fmt.Fprintf(w, `{"url":"%s/repos/tailscale/corp/pulls/1","html_url":"https://github.com/tailscale/corp/pull/1","path":%q,"query":%q}`,
				base, r.URL.Path, r.URL.RawQuery)
		}
	}))
	t.Cleanup(e.upstream.Close)

	p := &APIProxy{
		Upstream: e.upstream.URL,
		Token: func(ctx context.Context, org string, repos []string) (string, error) {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.tokenCalls = append(e.tokenCalls, tokenCall{org, slices.Clone(repos)})
			if e.failOrgs[org] {
				return "", fmt.Errorf("installation for %s lacks permissions", org)
			}
			return "scoped-token", nil
		},
		Logf: t.Logf,
	}
	if who != nil {
		p.RequireGrants = true
		p.WhoIs = func(ctx context.Context, remoteAddr string) (*apitype.WhoIsResponse, error) {
			return who, nil
		}
	}
	mux := http.NewServeMux()
	p.Register(mux)
	e.proxy = httptest.NewServer(mux)
	t.Cleanup(e.proxy.Close)
	return e
}

func (e *apiTestEnv) do(t *testing.T, method, path, body string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, e.proxy.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "token client-token")
	req.Header.Set("Cookie", "client=1")
	req.Header.Set("Accept", "application/vnd.github+json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return res, string(b)
}

func corpWho() *apitype.WhoIsResponse {
	return makeWho(
		grantValue{Repos: []string{"tailscale/corp", "tailscale/tailscale"}, Access: AccessPull},
		grantValue{Repos: []string{"other/thing"}, Access: AccessPull},
	)
}

func TestAPIProxyREST(t *testing.T) {
	e := newAPITestEnv(t, corpWho())

	res, body := e.do(t, "GET", "/api/v3/repos/tailscale/corp/pulls?state=open&per_page=5", "")
	if res.StatusCode != 200 {
		t.Fatalf("status = %d; body: %s", res.StatusCode, body)
	}

	var got struct {
		URL     string `json:"url"`
		HTMLURL string `json:"html_url"`
		Path    string `json:"path"`
		Query   string `json:"query"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("decoding %q: %v", body, err)
	}
	if want := e.proxy.URL + "/api/v3/repos/tailscale/corp/pulls/1"; got.URL != want {
		t.Errorf("url = %q; want rewritten %q", got.URL, want)
	}
	if want := "https://github.com/tailscale/corp/pull/1"; got.HTMLURL != want {
		t.Errorf("html_url = %q; want unchanged %q", got.HTMLURL, want)
	}
	if got.Path != "/repos/tailscale/corp/pulls" {
		t.Errorf("upstream path = %q", got.Path)
	}
	if got.Query != "state=open&per_page=5" {
		t.Errorf("upstream query = %q", got.Query)
	}
	if want := fmt.Sprintf(`<%s/api/v3/repos/tailscale/corp/pulls?page=2>; rel="next"`, e.proxy.URL); res.Header.Get("Link") != want {
		t.Errorf("Link = %q; want %q", res.Header.Get("Link"), want)
	}
	if res.Header.Get("X-Ratelimit-Remaining") != "4999" {
		t.Errorf("rate limit header not forwarded")
	}
	if res.Header.Get("Set-Cookie") != "" {
		t.Errorf("Set-Cookie forwarded")
	}

	up := e.upReqs[0]
	if got, want := up.Header.Get("Authorization"), "Bearer scoped-token"; got != want {
		t.Errorf("upstream Authorization = %q; want %q", got, want)
	}
	if up.Header.Get("Cookie") != "" {
		t.Errorf("client Cookie forwarded upstream")
	}
	if up.Header.Get("Accept") != "application/vnd.github+json" {
		t.Errorf("Accept not forwarded")
	}
	if want := []tokenCall{{"tailscale", []string{"corp"}}}; !slices.EqualFunc(e.tokenCalls, want, tokenCallEqual) {
		t.Errorf("token calls = %v; want %v", e.tokenCalls, want)
	}
}

func tokenCallEqual(a, b tokenCall) bool {
	return a.org == b.org && slices.Equal(a.repos, b.repos)
}

func TestAPIProxyRESTDenied(t *testing.T) {
	e := newAPITestEnv(t, corpWho())
	tests := []struct {
		method, path string
		want         int
	}{
		{"POST", "/api/v3/repos/tailscale/corp/issues/1/comments", 405},
		{"PATCH", "/api/v3/repos/tailscale/corp/pulls/1", 405},
		{"PUT", "/api/v3/repos/tailscale/corp/pulls/1/merge", 405},
		{"DELETE", "/api/v3/repos/tailscale/corp", 405},
		{"GET", "/api/v3/repos/tailscale/secret/pulls", 403},
		{"GET", "/api/v3/repos/tailscale", 404},
		{"GET", "/api/v3/user", 404},
		{"GET", "/api/v3/orgs/tailscale/members", 404},
		{"GET", "/api/v3/search/users?q=foo", 404},
		{"GET", "/api/v3/search/issues/extra?q=foo", 404},
		{"POST", "/api/v3/search/issues?q=foo", 405},
		{"GET", "/api/v3/repos/tailscale/corp%2F..%2Fsecret/pulls", 400},
		{"GET", "/api/v3/repos/tailscale/co%72p/pulls", 400},
	}
	for _, tt := range tests {
		res, body := e.do(t, tt.method, tt.path, "")
		if res.StatusCode != tt.want {
			t.Errorf("%s %s = %d; want %d; body: %s", tt.method, tt.path, res.StatusCode, tt.want, body)
		}
	}
	if len(e.upReqs) != 0 {
		t.Errorf("upstream saw %d requests; want 0", len(e.upReqs))
	}
}

func TestAPIProxyRESTNoWhoIs(t *testing.T) {
	e := newAPITestEnv(t, corpWho())
	// Simulate a WhoIs failure by making the proxy require grants with
	// no WhoIs function configured.
	p := &APIProxy{Upstream: e.upstream.URL, RequireGrants: true, Logf: t.Logf}
	mux := http.NewServeMux()
	p.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	res, err := http.Get(srv.URL + "/api/v3/repos/tailscale/corp/pulls")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 403 {
		t.Errorf("status = %d; want 403", res.StatusCode)
	}
}

func TestAPIProxyRedirectDropsToken(t *testing.T) {
	e := newAPITestEnv(t, corpWho())
	res, body := e.do(t, "GET", "/api/v3/repos/tailscale/corp/actions/jobs/123/logs", "")
	if res.StatusCode != 200 {
		t.Fatalf("status = %d; body: %s", res.StatusCode, body)
	}
	// Non-JSON bodies are passed through without URL rewriting.
	if want := "log line with " + e.upstream.URL + "/ untouched\n"; body != want {
		t.Errorf("body = %q; want %q", body, want)
	}
	if len(e.blobReqs) != 1 {
		t.Fatalf("blob saw %d requests; want 1", len(e.blobReqs))
	}
	if got := e.blobReqs[0].Header.Get("Authorization"); got != "" {
		t.Errorf("token leaked to redirect target: Authorization = %q", got)
	}
}

func TestAPIProxyMeta(t *testing.T) {
	e := newAPITestEnv(t, corpWho())
	res, body := e.do(t, "GET", "/api/v3/meta", "")
	if res.StatusCode != 200 {
		t.Fatalf("status = %d", res.StatusCode)
	}
	var meta struct {
		InstalledVersion string `json:"installed_version"`
	}
	if err := json.Unmarshal([]byte(body), &meta); err != nil || meta.InstalledVersion == "" {
		t.Errorf("bad meta %q: %v", body, err)
	}
}

func graphQLBody(query string, vars map[string]any) string {
	b, _ := json.Marshal(map[string]any{"query": query, "variables": vars})
	return string(b)
}

func TestAPIProxyGraphQL(t *testing.T) {
	const prQuery = `query PullRequestStatusChecks($owner: String!, $repo: String!, $number: Int!) {
		repository(owner: $owner, name: $repo) { pullRequest(number: $number) { title } }
	}`

	tests := []struct {
		name      string
		body      string
		want      int
		wantToken *tokenCall
	}{
		{
			name:      "query with owner",
			body:      graphQLBody(prQuery, map[string]any{"owner": "Tailscale", "repo": "corp", "number": 1}),
			want:      200,
			wantToken: &tokenCall{"tailscale", []string{"corp", "tailscale"}},
		},
		{
			name:      "query with other owner",
			body:      graphQLBody(prQuery, map[string]any{"owner": "other", "repo": "thing", "number": 1}),
			want:      200,
			wantToken: &tokenCall{"other", []string{"thing"}},
		},
		{
			name:      "query without owner uses org with most grants",
			body:      graphQLBody(`query { Issue: __type(name: "Issue") { fields { name } } }`, nil),
			want:      200,
			wantToken: &tokenCall{"tailscale", []string{"corp", "tailscale"}},
		},
		{
			name: "query for ungranted org",
			body: graphQLBody(prQuery, map[string]any{"owner": "evil", "repo": "x", "number": 1}),
			want: 403,
		},
		{
			name: "mutation",
			body: graphQLBody(`mutation { addComment(input: {subjectId: "x", body: "hi"}) { clientMutationId } }`, nil),
			want: 403,
		},
		{
			name: "query then mutation",
			body: graphQLBody(`query A { viewer { login } } mutation B { addStar(input: {starrableId: "x"}) { clientMutationId } }`, nil),
			want: 403,
		},
		{
			name: "subscription",
			body: graphQLBody(`subscription { foo }`, nil),
			want: 403,
		},
		{
			name: "garbage",
			body: graphQLBody(`not graphql {{{`, nil),
			want: 403,
		},
		{
			name: "invalid json",
			body: `{`,
			want: 400,
		},
		{
			// Go's struct decoding matches keys case-insensitively, but
			// GitHub doesn't. We must check the exact "query" key.
			name: "mutation in query key, decoy in Query key",
			body: `{"query":"mutation { addComment(input: {subjectId: \"x\", body: \"hi\"}) { clientMutationId } }","Query":"query { viewer { login } }"}`,
			want: 403,
		},
		{
			name: "duplicate query keys, mutation last",
			body: `{"query":"query { viewer { login } }","query":"mutation { addStar(input: {starrableId: \"x\"}) { clientMutationId } }"}`,
			want: 403,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newAPITestEnv(t, corpWho())
			res, body := e.do(t, "POST", "/api/graphql", tt.body)
			if res.StatusCode != tt.want {
				t.Fatalf("status = %d; want %d; body: %s", res.StatusCode, tt.want, body)
			}
			if tt.wantToken == nil {
				if len(e.upReqs) != 0 || len(e.tokenCalls) != 0 {
					t.Errorf("upstream requests = %d, token calls = %d; want 0", len(e.upReqs), len(e.tokenCalls))
				}
				return
			}
			if !slices.EqualFunc(e.tokenCalls, []tokenCall{*tt.wantToken}, tokenCallEqual) {
				t.Errorf("token calls = %v; want %v", e.tokenCalls, *tt.wantToken)
			}
			if !strings.Contains(body, `"echo"`) {
				t.Errorf("unexpected body %q", body)
			}
			if got := e.upReqs[0].Header.Get("Authorization"); got != "Bearer scoped-token" {
				t.Errorf("upstream Authorization = %q", got)
			}
		})
	}

	t.Run("GET", func(t *testing.T) {
		e := newAPITestEnv(t, corpWho())
		res, _ := e.do(t, "GET", "/api/graphql", "")
		if res.StatusCode != 405 {
			t.Errorf("status = %d; want 405", res.StatusCode)
		}
	})
}

func TestAPIProxyDevMode(t *testing.T) {
	e := newAPITestEnv(t, nil) // no grants enforced

	res, body := e.do(t, "GET", "/api/v3/repos/tailscale/anything/pulls", "")
	if res.StatusCode != 200 {
		t.Fatalf("REST status = %d; body: %s", res.StatusCode, body)
	}
	res, body = e.do(t, "POST", "/api/graphql", graphQLBody(`query { viewer { login } }`, map[string]any{"owner": "tailscale"}))
	if res.StatusCode != 200 {
		t.Fatalf("GraphQL status = %d; body: %s", res.StatusCode, body)
	}
	res, _ = e.do(t, "POST", "/api/graphql", graphQLBody(`query { viewer { login } }`, nil))
	if res.StatusCode != 403 {
		t.Errorf("GraphQL without owner status = %d; want 403", res.StatusCode)
	}
	want := []tokenCall{{"tailscale", []string{"anything"}}, {"tailscale", nil}}
	if !slices.EqualFunc(e.tokenCalls, want, tokenCallEqual) {
		t.Errorf("token calls = %v; want %v", e.tokenCalls, want)
	}
	res, _ = e.do(t, "POST", "/api/v3/repos/tailscale/anything/issues", "{}")
	if res.StatusCode != 405 {
		t.Errorf("POST in dev mode status = %d; want 405", res.StatusCode)
	}
}

func TestAPIProxyGraphQLForwardsCanonicalBody(t *testing.T) {
	e := newAPITestEnv(t, corpWho())
	// A mutation hidden under a differently-cased key must not reach
	// upstream, even though the "query" key itself is a valid query.
	body := `{"Query":"mutation { addComment(input: {subjectId: \"x\", body: \"hi\"}) { clientMutationId } }",` +
		`"query":"query($owner: String!) { viewer { login } }","variables":{"owner":"tailscale","n":12345678901234567890},"extra":1}`
	res, got := e.do(t, "POST", "/api/graphql", body)
	if res.StatusCode != 200 {
		t.Fatalf("status = %d; body: %s", res.StatusCode, got)
	}
	var resp struct {
		Data struct {
			Echo string `json:"echo"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(got), &resp); err != nil {
		t.Fatal(err)
	}
	want := `{"query":"query($owner: String!) { viewer { login } }","variables":{"n":12345678901234567890,"owner":"tailscale"}}`
	if resp.Data.Echo != want {
		t.Errorf("upstream body = %s; want %s", resp.Data.Echo, want)
	}
}

func TestAPIProxySearch(t *testing.T) {
	tests := []struct {
		name      string
		path      string
		want      int
		wantToken *tokenCall
		wantQuery string // upstream raw query, if non-empty
	}{
		{
			name:      "repo qualifier",
			path:      "/api/v3/search/issues?q=repo:tailscale/corp+is:open&per_page=30",
			want:      200,
			wantToken: &tokenCall{"tailscale", []string{"corp", "tailscale"}},
			wantQuery: "per_page=30&q=repo%3Atailscale%2Fcorp+is%3Aopen",
		},
		{
			name:      "gh OR group",
			path:      "/api/v3/search/issues?q=" + url.QueryEscape("(repo:Tailscale/corp OR repo:tailscale/tailscale) is:pr"),
			want:      200,
			wantToken: &tokenCall{"tailscale", []string{"corp", "tailscale"}},
		},
		{
			name:      "org qualifier",
			path:      "/api/v3/search/code?q=foo+org:other",
			want:      200,
			wantToken: &tokenCall{"other", []string{"thing"}},
		},
		{
			name:      "user qualifier",
			path:      "/api/v3/search/commits?q=fix+user:tailscale",
			want:      200,
			wantToken: &tokenCall{"tailscale", []string{"corp", "tailscale"}},
		},
		{
			name:      "no qualifier uses org with most grants",
			path:      "/api/v3/search/repositories?q=foo",
			want:      200,
			wantToken: &tokenCall{"tailscale", []string{"corp", "tailscale"}},
		},
		{
			name: "multiple orgs",
			path: "/api/v3/search/issues?q=repo:tailscale/corp+repo:other/thing",
			want: 400,
		},
		{
			name: "ungranted org",
			path: "/api/v3/search/issues?q=org:evil",
			want: 403,
		},
		{
			name: "no q",
			path: "/api/v3/search/issues",
			want: 400,
		},
		{
			name: "duplicate q",
			path: "/api/v3/search/issues?q=org:tailscale&q=org:evil",
			want: 400,
		},
		{
			name: "semicolon",
			path: "/api/v3/search/issues?q=org:tailscale;q=org:evil",
			want: 400,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newAPITestEnv(t, corpWho())
			res, body := e.do(t, "GET", tt.path, "")
			if res.StatusCode != tt.want {
				t.Fatalf("status = %d; want %d; body: %s", res.StatusCode, tt.want, body)
			}
			if tt.wantToken == nil {
				if len(e.upReqs) != 0 || len(e.tokenCalls) != 0 {
					t.Errorf("upstream requests = %d, token calls = %d; want 0", len(e.upReqs), len(e.tokenCalls))
				}
				return
			}
			if !slices.EqualFunc(e.tokenCalls, []tokenCall{*tt.wantToken}, tokenCallEqual) {
				t.Errorf("token calls = %v; want %v", e.tokenCalls, *tt.wantToken)
			}
			if tt.wantQuery != "" && e.upReqs[0].URL.RawQuery != tt.wantQuery {
				t.Errorf("upstream query = %q; want %q", e.upReqs[0].URL.RawQuery, tt.wantQuery)
			}
		})
	}
}

func TestAPIProxyOwnerlessFallback(t *testing.T) {
	ownerless := graphQLBody(`query { Issue: __type(name: "Issue") { fields { name } } }`, nil)
	withOwner := graphQLBody(`query($owner: String!) { viewer { login } }`, map[string]any{"owner": "tailscale"})

	// If the preferred org's token fails (e.g. its installation hasn't
	// accepted new permissions), owner-less requests use the next org.
	e := newAPITestEnv(t, corpWho())
	e.failOrgs = map[string]bool{"tailscale": true}
	res, body := e.do(t, "POST", "/api/graphql", ownerless)
	if res.StatusCode != 200 {
		t.Fatalf("owner-less status = %d; body: %s", res.StatusCode, body)
	}
	want := []tokenCall{{"tailscale", []string{"corp", "tailscale"}}, {"other", []string{"thing"}}}
	if !slices.EqualFunc(e.tokenCalls, want, tokenCallEqual) {
		t.Errorf("token calls = %v; want %v", e.tokenCalls, want)
	}

	// But a request naming that org doesn't fall back to another org.
	e.tokenCalls = nil
	res, _ = e.do(t, "POST", "/api/graphql", withOwner)
	if res.StatusCode != 502 {
		t.Errorf("explicit owner status = %d; want 502", res.StatusCode)
	}
	if len(e.tokenCalls) != 1 {
		t.Errorf("explicit owner token calls = %v; want 1", e.tokenCalls)
	}

	// If every org fails, the request fails.
	e.failOrgs["other"] = true
	res, _ = e.do(t, "POST", "/api/graphql", ownerless)
	if res.StatusCode != 502 {
		t.Errorf("all-failing status = %d; want 502", res.StatusCode)
	}
}

func TestSearchOwner(t *testing.T) {
	tests := []struct {
		q       string
		want    string
		wantErr bool
	}{
		{"is:open", "", false},
		{"repo:Tailscale/corp is:open", "tailscale", false},
		{"(repo:tailscale/corp OR repo:tailscale/tailscale)", "tailscale", false},
		{`org:"other" foo`, "other", false},
		{"OWNER:other", "other", false},
		{"-repo:evil/x repo:tailscale/corp", "tailscale", false}, // negated qualifiers don't scope
		{"foorepo:evil/x", "", false},
		{"repo:tailscale/corp org:other", "", true},
	}
	for _, tt := range tests {
		got, err := searchOwner(tt.q)
		if got != tt.want || (err != nil) != tt.wantErr {
			t.Errorf("searchOwner(%q) = %q, %v; want %q, err=%v", tt.q, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestAPIProxySecureHeaders(t *testing.T) {
	e := newAPITestEnv(t, corpWho())
	for _, tt := range []struct{ method, path string }{
		{"GET", "/api/v3/repos/tailscale/corp/pulls"},               // proxied JSON
		{"GET", "/api/v3/repos/tailscale/corp/actions/jobs/1/logs"}, // proxied text
		{"GET", "/api/v3/repos/tailscale/secret/pulls"},             // error
		{"GET", "/api/v3/meta"},
		{"POST", "/api/graphql"},
	} {
		res, _ := e.do(t, tt.method, tt.path, "")
		if got := res.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s %s: X-Content-Type-Options = %q", tt.method, tt.path, got)
		}
		if got := res.Header.Get("Content-Security-Policy"); !strings.Contains(got, "default-src 'none'") {
			t.Errorf("%s %s: Content-Security-Policy = %q", tt.method, tt.path, got)
		}
	}
}

func TestHTTPSOnlyAPI(t *testing.T) {
	var reached []string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = append(reached, r.URL.Path)
	})
	h := httpsOnlyAPI(next)
	for _, tt := range []struct {
		path    string
		tls     bool
		wantErr bool
	}{
		{"/", false, false},
		{"/debug/vars", false, false},
		{"/api/v3/repos/tailscale/corp", false, true},
		{"/api/graphql", false, true},
		{"/api/v3/repos/tailscale/corp", true, false},
		{"/api/graphql", true, false},
	} {
		reached = nil
		req := httptest.NewRequest("GET", "http://rogitproxy"+tt.path, nil)
		if tt.tls {
			req.TLS = &tls.ConnectionState{}
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if gotErr := len(reached) == 0; gotErr != tt.wantErr {
			t.Errorf("%s (tls=%v): rejected = %v; want %v", tt.path, tt.tls, gotErr, tt.wantErr)
		}
		if tt.wantErr && !strings.Contains(rec.Body.String(), "https://rogitproxy"+tt.path) {
			t.Errorf("%s: error %q doesn't point at HTTPS", tt.path, rec.Body.String())
		}
	}
}
