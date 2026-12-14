package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-billy/v6/memfs"
	"golang.org/x/crypto/bcrypt"

	"github.com/tigrisdata/objgit/internal/auth"
	"github.com/tigrisdata/objgit/internal/basicauth"
	"github.com/tigrisdata/objgit/internal/repofs"
)

// writeCredentialsFile renders a credentials file with one bcrypt user for each
// login in users, plus tokens. It returns the file's path.
func writeCredentialsFile(t *testing.T, users map[string]string, tokens []basicauth.Token) string {
	t.Helper()

	file := basicauth.File{}
	for login, password := range users {
		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
		if err != nil {
			t.Fatalf("hash password for %s: %v", login, err)
		}
		file.Users = append(file.Users, basicauth.User{
			Login:        login,
			PasswordHash: string(hash),
			Read:         []string{"*"},
			Write:        []string{"*"},
		})
	}
	file.Tokens = tokens

	body, err := json.Marshal(file)
	if err != nil {
		t.Fatalf("marshal credentials: %v", err)
	}
	path := filepath.Join(t.TempDir(), "credentials.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write credentials file: %v", err)
	}
	return path
}

// newBasicAuthServer seeds acme/test through a permissive daemon, then serves
// the same store through an authorizer built from opts.
func newBasicAuthServer(t *testing.T, opts authOptions) (string, *memBase) {
	t.Helper()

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

	authz, err := buildAuthorizer(opts)
	if err != nil {
		t.Fatalf("buildAuthorizer: %v", err)
	}
	srv := httptest.NewServer((&daemon{
		sysFS:    memfs.New(),
		resolver: repofs.BucketResolver{Base: mb},
		authz:    authz,
	}).httpHandler())
	t.Cleanup(srv.Close)
	return srv.URL, mb
}

// withUserInfo puts a credential into an http:// URL, which is how both git
// and curl express HTTP Basic auth.
func withUserInfo(rawURL, user, password string) string {
	return strings.Replace(rawURL, "http://", "http://"+user+":"+password+"@", 1)
}

// TestHTTPBasicPasswordPush covers the standard Basic case: a username and a
// password verified against bcrypt, used by a real git client.
func TestHTTPBasicPasswordPush(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	remote, _ := newBasicAuthServer(t, authOptions{
		credentialsFile: writeCredentialsFile(t, map[string]string{"alice": "hunter2"}, nil),
		timeout:         time.Second,
	})

	dst := t.TempDir()
	authed := withUserInfo(remote, "alice", "hunter2")
	if out, err := tryGit(dst, "clone", authed+"/acme/test.git", "cloned"); err != nil {
		t.Fatalf("clone with a valid password failed: %v\n%s", err, out)
	}

	cloned := filepath.Join(dst, "cloned")
	runGit(t, cloned, "checkout", "-B", "feature")
	runGit(t, cloned, "commit", "--allow-empty", "-m", "basic auth")
	if out, err := tryGit(cloned, "push", authed+"/acme/test.git", "feature"); err != nil {
		t.Fatalf("push with a valid password failed: %v\n%s", err, out)
	}
}

// TestHTTPBasicWrongPasswordChallenges verifies that a wrong password is
// Unauthenticated, which the HTTP transport renders as a Basic challenge so the
// client asks again instead of reporting a hard failure.
func TestHTTPBasicWrongPasswordChallenges(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	remote, _ := newBasicAuthServer(t, authOptions{
		credentialsFile: writeCredentialsFile(t, map[string]string{"alice": "hunter2"}, nil),
		timeout:         time.Second,
	})

	dst := t.TempDir()
	out, err := tryGit(dst, "clone", withUserInfo(remote, "alice", "wrong")+"/acme/test.git", "cloned")
	if err == nil {
		t.Fatalf("clone with a wrong password succeeded\n%s", out)
	}

	// Without a credential at all, the first response must carry a challenge.
	resp, err := http.Get(remote + "/acme/test.git/info/refs?service=git-upload-pack")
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

// TestHTTPTokenPush covers the GitHub-style flow: a personal access token in
// the password position, with any username (here "x-access-token"), and the
// same token as the URL username with an empty password.
func TestHTTPTokenPush(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	const token = "objgit_pat_test_token_0001"
	remote, _ := newBasicAuthServer(t, authOptions{
		credentialsFile: writeCredentialsFile(t, nil, []basicauth.Token{{
			Login:  "ci",
			Name:   "pipeline",
			SHA256: basicauth.HashToken(token),
			Read:   []string{"*"},
			Write:  []string{"acme/*"},
		}}),
		timeout: time.Second,
	})

	for i, tt := range []struct {
		name string
		url  string
	}{
		{name: "token as password beside x-access-token", url: withUserInfo(remote, "x-access-token", token)},
		{name: "token as password beside the owner login", url: withUserInfo(remote, "ci", token)},
		{name: "token as username", url: strings.Replace(remote, "http://", "http://"+token+"@", 1)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Each subtest pushes its own branch: they share one repository.
			branch := fmt.Sprintf("feature-%d", i)
			dst := t.TempDir()
			if out, err := tryGit(dst, "clone", tt.url+"/acme/test.git", "cloned"); err != nil {
				t.Fatalf("clone with a token failed: %v\n%s", err, out)
			}
			cloned := filepath.Join(dst, "cloned")
			runGit(t, cloned, "checkout", "-B", branch)
			runGit(t, cloned, "commit", "--allow-empty", "-m", "token auth")
			if out, err := tryGit(cloned, "push", tt.url+"/acme/test.git", branch); err != nil {
				t.Fatalf("push with a token failed: %v\n%s", err, out)
			}
		})
	}
}

// TestHTTPTokenScopeDenied verifies that a read-only token is denied a push
// with 403 rather than a 401, because git-lfs (and git's credential helper)
// would otherwise ask for a password forever.
func TestHTTPTokenScopeDenied(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	const token = "objgit_pat_readonly_token"
	remote, _ := newBasicAuthServer(t, authOptions{
		credentialsFile: writeCredentialsFile(t, nil, []basicauth.Token{{
			Login:  "reader",
			Name:   "read-only",
			SHA256: basicauth.HashToken(token),
			Read:   []string{"*"},
		}}),
		timeout: time.Second,
	})

	dst := t.TempDir()
	authed := withUserInfo(remote, "x-access-token", token)
	if out, err := tryGit(dst, "clone", authed+"/acme/test.git", "cloned"); err != nil {
		t.Fatalf("read-only token should still clone: %v\n%s", err, out)
	}

	cloned := filepath.Join(dst, "cloned")
	runGit(t, cloned, "checkout", "-B", "feature")
	runGit(t, cloned, "commit", "--allow-empty", "-m", "read-only")

	out, err := tryGit(cloned, "push", authed+"/acme/test.git", "feature")
	if err == nil {
		t.Fatalf("read-only token was allowed to push\n%s", out)
	}
	if !strings.Contains(out, "403") {
		t.Errorf("push output does not mention 403:\n%s", out)
	}
}

// TestHTTPBearerTokenPush verifies that a token sent as
// "Authorization: Bearer <token>" (rather than as a Basic password) is
// accepted, which is what http.extraHeader and most language clients produce.
func TestHTTPBearerTokenPush(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	const token = "objgit_pat_bearer"
	remote, _ := newBasicAuthServer(t, authOptions{
		credentialsFile: writeCredentialsFile(t, nil, []basicauth.Token{{
			Login:  "ci",
			Name:   "bearer",
			SHA256: basicauth.HashToken(token),
			Read:   []string{"*"},
			Write:  []string{"*"},
		}}),
		timeout: time.Second,
	})

	dst := t.TempDir()
	// -c http.extraHeader applies to every request git makes, including the
	// advertisement and each negotiation round.
	extra := []string{"-c", "http.extraHeader=Authorization: Bearer " + token}
	if out, err := tryGit(dst, append(extra, "clone", remote+"/acme/test.git", "cloned")...); err != nil {
		t.Fatalf("clone with a bearer token failed: %v\n%s", err, out)
	}
	cloned := filepath.Join(dst, "cloned")
	runGit(t, cloned, "checkout", "-B", "bearer")
	runGit(t, cloned, "commit", "--allow-empty", "-m", "bearer")
	if out, err := tryGit(cloned, append(extra, "push", remote+"/acme/test.git", "bearer")...); err != nil {
		t.Fatalf("push with a bearer token failed: %v\n%s", err, out)
	}
}
