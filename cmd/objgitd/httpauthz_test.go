package main

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-git/go-billy/v6/memfs"
	"github.com/tigrisdata/objgit/internal/auth"
	"github.com/tigrisdata/objgit/internal/httpauthz"
	"github.com/tigrisdata/objgit/internal/repofs"
)

// TestSmartHTTPRemoteAuthorizer runs the smart-HTTP handler with an
// httpauthz.Client as the authorizer. The endpoint allows reads and rejects
// writes until the test flips it, so the same daemon must deny a push and then
// accept the retry without any restart or transport-level change.
func TestSmartHTTPRemoteAuthorizer(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	var allowWrite atomic.Bool
	authzSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Objgit-Operation") == "write" && !allowWrite.Load() {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(authzSrv.Close)

	authz, err := httpauthz.New(authzSrv.URL, httpauthz.Options{Timeout: time.Second, Mode: httpauthz.ModeJSON})
	if err != nil {
		t.Fatalf("httpauthz.New: %v", err)
	}

	// Seed the repository through a permissive daemon over a shared store.
	mb := newMemBase()
	seed := httptest.NewServer((&daemon{
		sysFS:    memfs.New(),
		resolver: repofs.BucketResolver{Base: mb},
		authz:    auth.AllowAnonymous{AllowWrite: true},
	}).httpHandler())
	t.Cleanup(seed.Close)

	work := seedRepo(t)
	if out, err := tryGit(work, "push", seed.URL+"/acme/test.git", "main"); err != nil {
		t.Fatalf("seed push failed: %v\n%s", err, out)
	}

	srv := httptest.NewServer((&daemon{
		sysFS:    memfs.New(),
		resolver: repofs.BucketResolver{Base: mb},
		authz:    authz,
	}).httpHandler())
	t.Cleanup(srv.Close)

	dst := t.TempDir()
	if out, err := tryGit(dst, "clone", srv.URL+"/acme/test.git", "cloned"); err != nil {
		t.Fatalf("clone should be allowed by the endpoint: %v\n%s", err, out)
	}

	cloned := filepath.Join(dst, "cloned")
	runGit(t, cloned, "checkout", "-B", "feature")
	runGit(t, cloned, "commit", "--allow-empty", "-m", "remote authz")

	if out, err := tryGit(cloned, "push", srv.URL+"/acme/test.git", "feature"); err == nil {
		t.Fatalf("push should be denied by the endpoint\n%s", out)
	}

	allowWrite.Store(true)
	if out, err := tryGit(cloned, "push", srv.URL+"/acme/test.git", "feature"); err != nil {
		t.Fatalf("push should be allowed after the endpoint changes: %v\n%s", err, out)
	}
}

// TestSmartHTTPRemoteAuthorizerChallenges verifies that a 401 from the endpoint
// becomes an HTTP authentication challenge, which is what makes a client ask
// for credentials instead of failing outright.
func TestSmartHTTPRemoteAuthorizerChallenges(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	authzSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(authzSrv.Close)

	authz, err := httpauthz.New(authzSrv.URL, httpauthz.Options{Timeout: time.Second, Mode: httpauthz.ModeJSON})
	if err != nil {
		t.Fatalf("httpauthz.New: %v", err)
	}

	srv := httptest.NewServer((&daemon{
		sysFS:    memfs.New(),
		resolver: repofs.BucketResolver{Base: newMemBase()},
		authz:    authz,
	}).httpHandler())
	t.Cleanup(srv.Close)

	resp, err := http.Get(srv.URL + "/acme/test.git/info/refs?service=git-upload-pack")
	if err != nil {
		t.Fatalf("GET info/refs: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("status = %d, want %d", resp.StatusCode, http.StatusUnauthorized)
	}
	if got := resp.Header.Get("WWW-Authenticate"); !strings.Contains(got, "Basic") {
		t.Errorf("WWW-Authenticate = %q, want a Basic challenge", got)
	}
}

// TestSmartHTTPRelayBasic drives the relay mode with a real git client and an
// upstream that speaks plain HTTP Basic: it compares the forwarded header with
// the credential it expects and enforces repository policy from the
// X-Objgit-* headers, exactly as an htpasswd or LDAP front end would.
func TestSmartHTTPRelayBasic(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	const (
		user     = "alice"
		password = "hunter2"
	)
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+password))

	authzSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A standard Basic-protected endpoint reads nothing but the header.
		if r.Header.Get("Authorization") != wantAuth {
			w.Header().Set("WWW-Authenticate", `Basic realm="authz"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		// Policy lives upstream too: this credential may only touch acme/*.
		if !strings.HasPrefix(r.Header.Get("X-Objgit-Repo"), "acme/") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(authzSrv.Close)

	authz, err := httpauthz.New(authzSrv.URL, httpauthz.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("httpauthz.New: %v", err)
	}

	mb := newMemBase()
	seed := httptest.NewServer((&daemon{
		sysFS:    memfs.New(),
		resolver: repofs.BucketResolver{Base: mb},
		authz:    auth.AllowAnonymous{AllowWrite: true},
	}).httpHandler())
	t.Cleanup(seed.Close)

	work := seedRepo(t)
	if out, err := tryGit(work, "push", seed.URL+"/acme/test.git", "main"); err != nil {
		t.Fatalf("seed push failed: %v\n%s", err, out)
	}

	srv := httptest.NewServer((&daemon{
		sysFS:    memfs.New(),
		resolver: repofs.BucketResolver{Base: mb},
		authz:    authz,
	}).httpHandler())
	t.Cleanup(srv.Close)

	dst := t.TempDir()
	authed := strings.Replace(srv.URL, "http://", "http://"+user+":"+password+"@", 1)
	if out, err := tryGit(dst, "clone", authed+"/acme/test.git", "cloned"); err != nil {
		t.Fatalf("clone relayed through a Basic endpoint failed: %v\n%s", err, out)
	}

	cloned := filepath.Join(dst, "cloned")
	runGit(t, cloned, "checkout", "-B", "feature")
	runGit(t, cloned, "commit", "--allow-empty", "-m", "relay basic")
	if out, err := tryGit(cloned, "push", authed+"/acme/test.git", "feature"); err != nil {
		t.Fatalf("push relayed through a Basic endpoint failed: %v\n%s", err, out)
	}

	// A repository outside acme/ is 403 even with the right password, because
	// the upstream said so.
	if out, err := tryGit(dst, "clone", authed+"/other/test.git", "denied"); err == nil {
		t.Fatalf("clone outside the upstream policy succeeded\n%s", out)
	}
}

// TestSmartHTTPRelayForwardsClientHeaders proves the fix end to end: a real git
// client's headers reach the auth endpoint in relay mode, not just
// Authorization, so an SSO cookie or a proxy header can decide the request.
func TestSmartHTTPRelayForwardsClientHeaders(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	var (
		mu         sync.Mutex
		seenCookie string
		seenAgent  string
	)
	authzSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		if c := r.Header.Get("Cookie"); c != "" {
			seenCookie = c
		}
		if a := r.Header.Get("User-Agent"); strings.HasPrefix(a, "git/") {
			seenAgent = a
		}
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(authzSrv.Close)

	authz, err := httpauthz.New(authzSrv.URL, httpauthz.Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("httpauthz.New: %v", err)
	}

	mb := newMemBase()
	seed := httptest.NewServer((&daemon{
		sysFS:    memfs.New(),
		resolver: repofs.BucketResolver{Base: mb},
		authz:    auth.AllowAnonymous{AllowWrite: true},
	}).httpHandler())
	t.Cleanup(seed.Close)

	work := seedRepo(t)
	if out, err := tryGit(work, "push", seed.URL+"/acme/test.git", "main"); err != nil {
		t.Fatalf("seed push failed: %v\n%s", err, out)
	}

	srv := httptest.NewServer((&daemon{
		sysFS:    memfs.New(),
		resolver: repofs.BucketResolver{Base: mb},
		authz:    authz,
	}).httpHandler())
	t.Cleanup(srv.Close)

	dst := t.TempDir()
	cookie := "sso_session=test-cookie"
	if out, err := tryGit(dst,
		"-c", "http.extraHeader=Cookie: "+cookie,
		"clone", srv.URL+"/acme/test.git", "cloned",
	); err != nil {
		t.Fatalf("clone failed: %v\n%s", err, out)
	}

	mu.Lock()
	defer mu.Unlock()
	if seenCookie != cookie {
		t.Errorf("auth endpoint saw Cookie %q, want %q", seenCookie, cookie)
	}
	if seenAgent == "" {
		t.Error("auth endpoint saw no git User-Agent; headers were not forwarded")
	}
}
