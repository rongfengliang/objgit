package httpauthz

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/tigrisdata/objgit/internal/auth"
)

// newTestClient points a JSON-mode Client at ts. The body-shape tests use this
// because relay mode carries no body; TestRelay* covers that mode.
func newTestClient(t *testing.T, ts *httptest.Server, token string, timeout time.Duration) *Client {
	t.Helper()
	c, err := New(ts.URL, Options{Token: token, Timeout: timeout, Mode: ModeJSON})
	if err != nil {
		t.Fatalf("New(%q): %v", ts.URL, err)
	}
	return c
}

func TestAuthorizeDecisions(t *testing.T) {
	tests := []struct {
		name   string
		status int
		want   auth.Decision
	}{
		{name: "200 is allow", status: http.StatusOK, want: auth.Allow},
		{name: "204 is allow", status: http.StatusNoContent, want: auth.Allow},
		{name: "401 is unauthenticated", status: http.StatusUnauthorized, want: auth.Unauthenticated},
		{name: "403 is deny", status: http.StatusForbidden, want: auth.Deny},
		{name: "429 fails closed", status: http.StatusTooManyRequests, want: auth.Deny},
		{name: "500 fails closed", status: http.StatusInternalServerError, want: auth.Deny},
		{name: "redirect is not followed", status: http.StatusFound, want: auth.Deny},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tt.status == http.StatusFound {
					w.Header().Set("Location", "https://example.com/elsewhere")
				}
				w.WriteHeader(tt.status)
			}))
			t.Cleanup(ts.Close)

			got := newTestClient(t, ts, "", time.Second).Authorize(context.Background(), auth.Request{
				Repo: "acme/widgets", Operation: auth.Read, Cred: auth.Anonymous{}, Transport: "http",
			})
			if got != tt.want {
				t.Errorf("Authorize() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAuthorizeRequestShape(t *testing.T) {
	var (
		gotMethod  string
		gotPath    string
		gotHeaders http.Header
		gotBody    requestBody
	)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotHeaders = r.Header.Clone()
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		if err := json.Unmarshal(raw, &gotBody); err != nil {
			t.Errorf("decode body %q: %v", raw, err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(ts.Close)

	c := newTestClient(t, ts, "s3cret-token", time.Second)
	if got := c.Authorize(context.Background(), auth.Request{
		Repo:      "acme/widgets",
		Operation: auth.Write,
		Cred:      auth.BasicAuth{Username: "alice", Password: "hunter2"},
		Transport: "http",
	}); got != auth.Allow {
		t.Fatalf("Authorize() = %v, want %v", got, auth.Allow)
	}

	if gotMethod != http.MethodPost {
		t.Errorf("method = %q, want POST", gotMethod)
	}
	if gotPath != "/" {
		t.Errorf("path = %q, want /", gotPath)
	}
	if got := gotHeaders.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q, want application/json", got)
	}
	if got := gotHeaders.Get("Authorization"); got != "Bearer s3cret-token" {
		t.Errorf("Authorization = %q, want the bearer token", got)
	}
	if got := gotHeaders.Get("X-Objgit-Operation"); got != "write" {
		t.Errorf("X-Objgit-Operation = %q, want write", got)
	}
	if got := gotHeaders.Get("X-Objgit-Transport"); got != "http" {
		t.Errorf("X-Objgit-Transport = %q, want http", got)
	}

	want := requestBody{
		Repo:      "acme/widgets",
		Operation: "write",
		Transport: "http",
		Credential: credentialDTO{
			Kind:     "basic",
			Username: "alice",
			Password: "hunter2",
		},
	}
	if gotBody != want {
		t.Errorf("body = %+v, want %+v", gotBody, want)
	}
}

func TestAuthorizeCredentials(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sshKey, err := gossh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}

	tests := []struct {
		name string
		cred auth.Credential
		want credentialDTO
	}{
		{
			name: "anonymous",
			cred: auth.Anonymous{},
			want: credentialDTO{Kind: "anonymous"},
		},
		{
			name: "nil is anonymous",
			cred: nil,
			want: credentialDTO{Kind: "anonymous"},
		},
		{
			name: "basic",
			cred: auth.BasicAuth{Username: "bob", Password: "pw"},
			want: credentialDTO{Kind: "basic", Username: "bob", Password: "pw"},
		},
		{
			name: "public key",
			cred: auth.PublicKey{Key: sshKey},
			want: credentialDTO{
				Kind:        "public-key",
				Fingerprint: gossh.FingerprintSHA256(sshKey),
				PublicKey:   strings.TrimSpace(string(gossh.MarshalAuthorizedKey(sshKey))),
				KeyType:     sshKey.Type(),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got credentialDTO
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body requestBody
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Errorf("decode body: %v", err)
				}
				got = body.Credential
			}))
			t.Cleanup(ts.Close)

			newTestClient(t, ts, "", time.Second).Authorize(context.Background(), auth.Request{
				Repo: "acme/widgets", Operation: auth.Read, Cred: tt.cred, Transport: "ssh",
			})

			if got != tt.want {
				t.Errorf("credential = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestAuthorizeFailsClosed(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(300 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(ts.Close)

		start := time.Now()
		got := newTestClient(t, ts, "", 50*time.Millisecond).Authorize(context.Background(), auth.Request{
			Repo: "acme/widgets", Operation: auth.Read, Cred: auth.Anonymous{}, Transport: "http",
		})
		if got != auth.Deny {
			t.Errorf("Authorize() = %v, want %v", got, auth.Deny)
		}
		if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
			t.Errorf("Authorize() took %v, want it bounded by the client timeout", elapsed)
		}
	})

	t.Run("canceled context", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(ts.Close)

		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		got := newTestClient(t, ts, "", time.Second).Authorize(ctx, auth.Request{
			Repo: "acme/widgets", Operation: auth.Read, Cred: auth.Anonymous{}, Transport: "http",
		})
		if got != auth.Deny {
			t.Errorf("Authorize() = %v, want %v", got, auth.Deny)
		}
	})

	t.Run("unreachable endpoint", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		url := ts.URL
		ts.Close() // the port is now closed

		c, err := New(url, Options{Timeout: time.Second})
		if err != nil {
			t.Fatalf("New(%q): %v", url, err)
		}
		got := c.Authorize(context.Background(), auth.Request{
			Repo: "acme/widgets", Operation: auth.Read, Cred: auth.Anonymous{}, Transport: "http",
		})
		if got != auth.Deny {
			t.Errorf("Authorize() = %v, want %v", got, auth.Deny)
		}
	})
}

func TestNewValidatesEndpoint(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		wantErr  bool
	}{
		{name: "https", endpoint: "https://authz.example.com/check", wantErr: false},
		{name: "https with port", endpoint: "https://authz.example.com:8443/check", wantErr: false},
		{name: "loopback http", endpoint: "http://127.0.0.1:9000/check", wantErr: false},
		{name: "localhost http", endpoint: "http://localhost:9000/check", wantErr: false},
		{name: "ipv6 loopback http", endpoint: "http://[::1]:9000/check", wantErr: false},
		{name: "plain http to a remote host", endpoint: "http://authz.example.com/check", wantErr: true},
		{name: "unparsable", endpoint: "://nope", wantErr: true},
		{name: "missing host", endpoint: "https:///check", wantErr: true},
		{name: "user info", endpoint: "https://user:pass@authz.example.com/check", wantErr: true},
		{name: "fragment", endpoint: "https://authz.example.com/check#x", wantErr: true},
		{name: "unsupported scheme", endpoint: "ftp://authz.example.com/check", wantErr: true},
		{name: "empty", endpoint: "", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := New(tt.endpoint, Options{}); (err != nil) != tt.wantErr {
				t.Errorf("New(%q) error = %v, wantErr %v", tt.endpoint, err, tt.wantErr)
			}
		})
	}
}

func TestNewDefaultTimeout(t *testing.T) {
	c, err := New("https://authz.example.com/check", Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if c.http.Timeout != DefaultTimeout {
		t.Errorf("timeout = %v, want %v", c.http.Timeout, DefaultTimeout)
	}
	if c.http.CheckRedirect == nil {
		t.Error("CheckRedirect = nil, want a redirect refusal")
	}
}

// TestRelayForwardsAuthorization covers the mode where the endpoint speaks
// standard HTTP authentication: the client's own header is forwarded, the
// method is GET, there is no body, and the repository/operation travel as
// headers so the endpoint can still enforce per-repository policy.
func TestRelayForwardsAuthorization(t *testing.T) {
	tests := []struct {
		name       string
		cred       auth.Credential
		wantAuth   string
		wantStatus int
		want       auth.Decision
	}{
		{
			name:       "basic is forwarded verbatim",
			cred:       auth.BasicAuth{Username: "alice", Password: "hunter2"},
			wantAuth:   "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:hunter2")),
			wantStatus: http.StatusOK,
			want:       auth.Allow,
		},
		{
			name:       "bearer is forwarded verbatim",
			cred:       auth.Bearer{Token: "objgit_pat_x"},
			wantAuth:   "Bearer objgit_pat_x",
			wantStatus: http.StatusOK,
			want:       auth.Allow,
		},
		{
			name:       "anonymous sends no Authorization header",
			cred:       auth.Anonymous{},
			wantAuth:   "",
			wantStatus: http.StatusUnauthorized,
			want:       auth.Unauthenticated,
		},
		{
			name:       "upstream 401 challenges",
			cred:       auth.BasicAuth{Username: "alice", Password: "wrong"},
			wantAuth:   "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:wrong")),
			wantStatus: http.StatusUnauthorized,
			want:       auth.Unauthenticated,
		},
		{
			name:       "upstream 403 denies",
			cred:       auth.BasicAuth{Username: "alice", Password: "hunter2"},
			wantAuth:   "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:hunter2")),
			wantStatus: http.StatusForbidden,
			want:       auth.Deny,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var (
				gotMethod string
				gotAuth   string
				gotRepo   string
				gotOp     string
				gotTrns   string
				gotBody   []byte
			)
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotMethod = r.Method
				gotAuth = r.Header.Get("Authorization")
				gotRepo = r.Header.Get("X-Objgit-Repo")
				gotOp = r.Header.Get("X-Objgit-Operation")
				gotTrns = r.Header.Get("X-Objgit-Transport")
				gotBody, _ = io.ReadAll(r.Body)
				w.WriteHeader(tt.wantStatus)
			}))
			t.Cleanup(ts.Close)

			c, err := New(ts.URL, Options{Timeout: time.Second}) // zero Mode is relay
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			got := c.Authorize(context.Background(), auth.Request{
				Repo: "acme/widgets", Operation: auth.Write, Cred: tt.cred, Transport: "http",
			})
			if got != tt.want {
				t.Errorf("Authorize() = %v, want %v", got, tt.want)
			}
			if gotMethod != http.MethodGet {
				t.Errorf("method = %q, want GET", gotMethod)
			}
			if gotAuth != tt.wantAuth {
				t.Errorf("Authorization = %q, want %q", gotAuth, tt.wantAuth)
			}
			if gotRepo != "acme/widgets" {
				t.Errorf("X-Objgit-Repo = %q, want acme/widgets", gotRepo)
			}
			if gotOp != "write" {
				t.Errorf("X-Objgit-Operation = %q, want write", gotOp)
			}
			if gotTrns != "http" {
				t.Errorf("X-Objgit-Transport = %q, want http", gotTrns)
			}
			if len(gotBody) != 0 {
				t.Errorf("body = %q, want none", gotBody)
			}
		})
	}
}

// TestRelayServiceTokenHeader verifies that the daemon's own token does not
// overwrite the client's Authorization header, which is the credential the
// endpoint must verify.
func TestRelayServiceTokenHeader(t *testing.T) {
	var gotAuth, gotService string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotService = r.Header.Get("X-Objgit-Service-Token")
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(ts.Close)

	c, err := New(ts.URL, Options{Token: "service-secret", Timeout: time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_ = c.Authorize(context.Background(), auth.Request{
		Repo: "acme/widgets", Operation: auth.Read,
		Cred: auth.BasicAuth{Username: "alice", Password: "hunter2"}, Transport: "http",
	})

	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:hunter2"))
	if gotAuth != wantAuth {
		t.Errorf("Authorization = %q, want the client credential %q", gotAuth, wantAuth)
	}
	if gotService != "service-secret" {
		t.Errorf("X-Objgit-Service-Token = %q, want service-secret", gotService)
	}
}

// TestRelaySSHKeyHeaders covers the credential that has no HTTP form: the key
// fingerprint travels as a header, and an endpoint that only understands Basic
// simply answers 401.
func TestRelaySSHKeyHeaders(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	sshKey, err := gossh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}

	var gotAuth, gotFingerprint, gotKeyType string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotFingerprint = r.Header.Get("X-Objgit-SSH-Fingerprint")
		gotKeyType = r.Header.Get("X-Objgit-SSH-Key-Type")
		w.WriteHeader(http.StatusUnauthorized)
	}))
	t.Cleanup(ts.Close)

	c, err := New(ts.URL, Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got := c.Authorize(context.Background(), auth.Request{
		Repo: "acme/widgets", Operation: auth.Read,
		Cred: auth.PublicKey{Key: sshKey}, Transport: "ssh",
	})
	if got != auth.Unauthenticated {
		t.Errorf("Authorize() = %v, want %v", got, auth.Unauthenticated)
	}
	if gotAuth != "" {
		t.Errorf("Authorization = %q, want none for an SSH key", gotAuth)
	}
	if gotFingerprint != gossh.FingerprintSHA256(sshKey) {
		t.Errorf("X-Objgit-SSH-Fingerprint = %q, want %q", gotFingerprint, gossh.FingerprintSHA256(sshKey))
	}
	if gotKeyType != sshKey.Type() {
		t.Errorf("X-Objgit-SSH-Key-Type = %q, want %q", gotKeyType, sshKey.Type())
	}
}

func TestParseMode(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    Mode
		wantErr bool
	}{
		{name: "empty is relay", raw: "", want: ModeRelay},
		{name: "relay", raw: "relay", want: ModeRelay},
		{name: "json", raw: "json", want: ModeJSON},
		{name: "case-insensitive", raw: "JSON", want: ModeJSON},
		{name: "unknown", raw: "oauth", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseMode(tt.raw)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParseMode(%q) error = %v, wantErr %v", tt.raw, err, tt.wantErr)
			}
			if err == nil && got != tt.want {
				t.Errorf("ParseMode(%q) = %v, want %v", tt.raw, got, tt.want)
			}
		})
	}
}

// TestJSONModeStillSendsBearerServiceToken pins the difference between the two
// modes for -auth-token.
func TestJSONModeStillSendsBearerServiceToken(t *testing.T) {
	var gotAuth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(ts.Close)

	c, err := New(ts.URL, Options{Token: "service-secret", Timeout: time.Second, Mode: ModeJSON})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_ = c.Authorize(context.Background(), auth.Request{
		Repo: "acme/widgets", Operation: auth.Read,
		Cred: auth.BasicAuth{Username: "alice", Password: "hunter2"}, Transport: "http",
	})
	if gotAuth != "Bearer service-secret" {
		t.Errorf("Authorization = %q, want the service bearer token", gotAuth)
	}
}

// TestRelayForwardsClientHeaders covers the gap that made relay mode unusable
// for an SSO gateway: only Authorization used to arrive. The default set now
// carries the client's other headers, minus hop-by-hop ones, minus the ones
// objgit sets itself, and minus anything a client could use to spoof them.
func TestRelayForwardsClientHeaders(t *testing.T) {
	src := http.Header{}
	src.Set("User-Agent", "git/2.45.0")
	src.Set("Cookie", "sso_session=abc123")
	src.Set("X-Forwarded-For", "203.0.113.7")
	src.Set("X-Forwarded-Proto", "https")
	src.Set("Git-Protocol", "version=2")
	src.Set("Content-Type", "application/x-git-receive-pack-request")
	src.Set("Content-Length", "512")
	src.Set("Connection", "keep-alive")
	src.Set("Te", "trailers")
	src.Set("Proxy-Authorization", "Basic cHJveHk=")
	src.Set("Authorization", "Basic c3Bvb2Y=")         // must be replaced, not relayed
	src.Set("X-Objgit-Repo", "admin/all")              // must be overwritten
	src.Set("X-Objgit-Service-Token", "guessed")       // must never be relayed
	src.Set("X-Objgit-SSH-Fingerprint", "SHA256:fake") // same

	var got http.Header
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(ts.Close)

	c, err := New(ts.URL, Options{Timeout: time.Second, Token: "service-secret"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	_ = c.Authorize(context.Background(), auth.Request{
		Repo: "acme/widgets", Operation: auth.Write,
		Cred: auth.BasicAuth{Username: "alice", Password: "hunter2"}, Transport: "http",
		Header: src,
	})

	for _, name := range []string{"User-Agent", "Cookie", "X-Forwarded-For", "X-Forwarded-Proto", "Git-Protocol"} {
		if got.Get(name) != src.Get(name) {
			t.Errorf("%s = %q, want %q", name, got.Get(name), src.Get(name))
		}
	}
	for _, name := range []string{"Content-Type", "Content-Length", "Connection", "Te", "Proxy-Authorization"} {
		if v := got.Get(name); v != "" {
			t.Errorf("%s = %q, want it dropped", name, v)
		}
	}

	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:hunter2"))
	if got.Get("Authorization") != wantAuth {
		t.Errorf("Authorization = %q, want the client credential %q", got.Get("Authorization"), wantAuth)
	}
	if got.Get("X-Objgit-Repo") != "acme/widgets" {
		t.Errorf("X-Objgit-Repo = %q, want acme/widgets", got.Get("X-Objgit-Repo"))
	}
	if got.Get("X-Objgit-Service-Token") != "service-secret" {
		t.Errorf("X-Objgit-Service-Token = %q, want service-secret", got.Get("X-Objgit-Service-Token"))
	}
	if v := got.Get("X-Objgit-SSH-Fingerprint"); v != "" {
		t.Errorf("X-Objgit-SSH-Fingerprint = %q, want the client's value dropped", v)
	}
}

// gone marks a header whose value must not be the client's. The Go HTTP client
// supplies its own User-Agent when the request sets none, so the assertion is
// "the client's value did not survive" rather than "the header is absent".
const gone = "\x00dropped"

func TestRelayForwardHeadersAllowlist(t *testing.T) {
	src := http.Header{}
	src.Set("User-Agent", "git/2.45.0")
	src.Set("Cookie", "sso_session=abc123")
	src.Set("X-Forwarded-For", "203.0.113.7")

	tests := []struct {
		name    string
		forward []string
		want    map[string]string // header -> expected value; empty means dropped
	}{
		{
			name:    "empty keeps the default set",
			forward: nil,
			want: map[string]string{
				"User-Agent":      "git/2.45.0",
				"Cookie":          "sso_session=abc123",
				"X-Forwarded-For": "203.0.113.7",
			},
		},
		{
			name:    "allowlist keeps only what it names",
			forward: []string{"cookie", "X-Forwarded-For"},
			want: map[string]string{
				"User-Agent":      gone,
				"Cookie":          "sso_session=abc123",
				"X-Forwarded-For": "203.0.113.7",
			},
		},
		{
			name:    "none forwards nothing",
			forward: []string{"none"},
			want: map[string]string{
				"User-Agent":      gone,
				"Cookie":          "",
				"X-Forwarded-For": "",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got http.Header
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = r.Header.Clone()
				w.WriteHeader(http.StatusNoContent)
			}))
			t.Cleanup(ts.Close)

			c, err := New(ts.URL, Options{Timeout: time.Second, ForwardHeaders: tt.forward})
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			_ = c.Authorize(context.Background(), auth.Request{
				Repo: "acme/widgets", Operation: auth.Read,
				Cred: auth.Anonymous{}, Transport: "http", Header: src,
			})

			for name, want := range tt.want {
				gotValue := got.Get(name)
				if want == gone {
					// The Go client fills in its own User-Agent when one is
					// not set, so the assertion is that the client's value did
					// not survive, not that the header is absent.
					if gotValue == src.Get(name) {
						t.Errorf("%s = %q, want the client's value dropped", name, gotValue)
					}
					continue
				}
				if gotValue != want {
					t.Errorf("%s = %q, want %q", name, gotValue, want)
				}
			}
		})
	}
}

// TestRelayWithoutClientHeaders covers a transport with no HTTP request, which
// is the SSH case: nothing is forwarded and the call still works.
func TestRelayWithoutClientHeaders(t *testing.T) {
	var gotAuth string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(ts.Close)

	c, err := New(ts.URL, Options{Timeout: time.Second})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := c.Authorize(context.Background(), auth.Request{
		Repo: "acme/widgets", Operation: auth.Read,
		Cred: auth.BasicAuth{Username: "alice", Password: "hunter2"}, Transport: "ssh",
	}); got != auth.Allow {
		t.Fatalf("Authorize() = %v, want %v", got, auth.Allow)
	}
	if want := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:hunter2")); gotAuth != want {
		t.Errorf("Authorization = %q, want %q", gotAuth, want)
	}
}
