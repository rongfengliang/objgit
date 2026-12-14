package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tigrisdata/objgit/internal/auth"
)

// TestMetricsMuxHealthz covers the health endpoint of the metrics listener.
// GET /healthz answers 200 with an ok body for probes. Other methods are
// rejected. /metrics keeps serving the scrape endpoint beside it.
func TestMetricsMuxHealthz(t *testing.T) {
	ts := httptest.NewServer(newMetricsMux())
	t.Cleanup(ts.Close)

	for _, tt := range []struct {
		name       string
		method     string
		path       string
		wantStatus int
		wantBody   string
	}{
		{
			name:       "GET /healthz answers 200 ok",
			method:     http.MethodGet,
			path:       "/healthz",
			wantStatus: http.StatusOK,
			wantBody:   "ok\n",
		},
		{
			name:       "POST /healthz is not allowed",
			method:     http.MethodPost,
			path:       "/healthz",
			wantStatus: http.StatusMethodNotAllowed,
		},
		{
			name:       "GET /metrics still serves the scrape endpoint",
			method:     http.MethodGet,
			path:       "/metrics",
			wantStatus: http.StatusOK,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequest(tt.method, ts.URL+tt.path, nil)
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != tt.wantStatus {
				t.Errorf("status = %d, want %d", resp.StatusCode, tt.wantStatus)
			}
			if tt.wantBody == "" {
				return
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("ReadAll: %v", err)
			}
			if string(body) != tt.wantBody {
				t.Errorf("body = %q, want %q", body, tt.wantBody)
			}
		})
	}
}

// TestPathStyleFor pins the addressing default. A custom endpoint means a
// local or third-party store, where path style is the only thing that
// reliably works; Tigris itself keeps virtual-host addressing, and an
// explicit -s3-path-style=false is always honored.
func TestPathStyleFor(t *testing.T) {
	for _, tt := range []struct {
		name     string
		endpoint string
		path     bool
		explicit bool
		want     bool
	}{
		{name: "default Tigris keeps virtual host", want: false},
		{name: "custom endpoint defaults to path style", endpoint: "http://127.0.0.1:9000", want: true},
		{name: "explicit false opts out", endpoint: "http://127.0.0.1:9000", explicit: true, want: false},
		{name: "explicit true wins", endpoint: "http://127.0.0.1:9000", path: true, explicit: true, want: true},
		{name: "path style without endpoint is honored", path: true, want: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := pathStyleFor(tt.endpoint, tt.path, tt.explicit); got != tt.want {
				t.Fatalf("pathStyleFor(%q, %v, %v) = %v, want %v", tt.endpoint, tt.path, tt.explicit, got, tt.want)
			}
		})
	}
}

// TestCheckS3Endpoint pins the bucket-endpoint rejection. A bucket-scoped
// endpoint makes the SDK double the bucket, and some stores (Aliyun OSS)
// then answer LIST with 404 NoSuchKey, which reads as an empty pack index.
func TestCheckS3Endpoint(t *testing.T) {
	for _, tt := range []struct {
		name     string
		bucket   string
		endpoint string
		wantErr  bool
	}{
		{name: "tigris default"},
		{name: "minio loopback", bucket: "objgit", endpoint: "http://127.0.0.1:9000"},
		{name: "service endpoint", bucket: "objgit", endpoint: "https://oss-cn-beijing.aliyuncs.com"},
		{name: "service name without dots", bucket: "objgit", endpoint: "http://minio:9000"},
		{name: "bucket endpoint", bucket: "mys3git", endpoint: "https://mys3git.oss-cn-beijing.aliyuncs.com", wantErr: true},
		{name: "bucket endpoint with port", bucket: "mys3git", endpoint: "https://mys3git.s3.example.com:9000", wantErr: true},
		{name: "longer bucket name is not a prefix match", bucket: "mys3", endpoint: "https://mys3git.example.com"},
		{name: "no host", bucket: "objgit", endpoint: "not a url", wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := checkS3Endpoint(tt.bucket, tt.endpoint)
			if gotErr := err != nil; gotErr != tt.wantErr {
				t.Fatalf("checkS3Endpoint(%q, %q) = %v, wantErr %v", tt.bucket, tt.endpoint, err, tt.wantErr)
			}
		})
	}
}

// TestCheckStrayArgs pins the guard against flag parsing stopping early,
// which is what `-s3-path-style false` silently does.
func TestCheckStrayArgs(t *testing.T) {
	if err := checkStrayArgs(nil); err != nil {
		t.Fatalf("no args: %v", err)
	}
	err := checkStrayArgs([]string{"false", "-s3-endpoint", "https://example.com"})
	if err == nil {
		t.Fatal("stray args were accepted")
	}
	if !strings.Contains(err.Error(), "-s3-path-style=false") {
		t.Errorf("error %q does not name the fix", err)
	}
}

// TestBuildAuthorizer pins which authorizer each configuration selects and
// that the two configurable ones are rejected or chained as documented.
func TestBuildAuthorizer(t *testing.T) {
	ctx := context.Background()

	t.Run("no configuration keeps the built-in authorizer", func(t *testing.T) {
		tests := []struct {
			name      string
			allowPush bool
			op        auth.Operation
			want      auth.Decision
		}{
			{name: "read always allowed", op: auth.Read, want: auth.Allow},
			{name: "write needs -allow-push", op: auth.Write, want: auth.Deny},
			{name: "write allowed with -allow-push", allowPush: true, op: auth.Write, want: auth.Allow},
			{name: "admin always allowed", op: auth.Admin, want: auth.Allow},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				a, err := buildAuthorizer(authOptions{timeout: time.Second, allowPush: tt.allowPush})
				if err != nil {
					t.Fatalf("buildAuthorizer: %v", err)
				}
				req := auth.Request{Repo: "acme/widgets", Operation: tt.op, Cred: auth.Anonymous{}, Transport: "http"}
				if got := a.Authorize(ctx, req); got != tt.want {
					t.Errorf("Authorize() = %v, want %v", got, tt.want)
				}
			})
		}
	})

	t.Run("plain http to a remote host is refused", func(t *testing.T) {
		_, err := buildAuthorizer(authOptions{url: "http://authz.example.com/check", timeout: time.Second})
		if err == nil {
			t.Fatal("buildAuthorizer accepted a cleartext remote endpoint")
		}
	})

	t.Run("remote url uses the endpoint", func(t *testing.T) {
		var hits int
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits++
			if r.Header.Get("X-Objgit-Operation") == "write" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(ts.Close)

		// -allow-push must not matter once a real authorizer is configured.
		a, err := buildAuthorizer(authOptions{url: ts.URL, timeout: time.Second, allowPush: true})
		if err != nil {
			t.Fatalf("buildAuthorizer: %v", err)
		}
		read := auth.Request{Repo: "acme/widgets", Operation: auth.Read, Cred: auth.Anonymous{}, Transport: "http"}
		if got := a.Authorize(ctx, read); got != auth.Allow {
			t.Errorf("read decision = %v, want %v", got, auth.Allow)
		}
		write := auth.Request{Repo: "acme/widgets", Operation: auth.Write, Cred: auth.Anonymous{}, Transport: "http"}
		if got := a.Authorize(ctx, write); got != auth.Deny {
			t.Errorf("write decision = %v, want %v", got, auth.Deny)
		}
		if hits != 2 {
			t.Errorf("endpoint hits = %d, want 2", hits)
		}
	})

	t.Run("credentials file uses local basic auth", func(t *testing.T) {
		file := writeCredentialsFile(t, map[string]string{"alice": "hunter2"}, nil)
		a, err := buildAuthorizer(authOptions{credentialsFile: file, timeout: time.Second})
		if err != nil {
			t.Fatalf("buildAuthorizer: %v", err)
		}
		good := auth.Request{
			Repo: "acme/widgets", Operation: auth.Write,
			Cred: auth.BasicAuth{Username: "alice", Password: "hunter2"}, Transport: "http",
		}
		if got := a.Authorize(ctx, good); got != auth.Allow {
			t.Errorf("valid password = %v, want %v", got, auth.Allow)
		}
		bad := auth.Request{
			Repo: "acme/widgets", Operation: auth.Read,
			Cred: auth.BasicAuth{Username: "alice", Password: "wrong"}, Transport: "http",
		}
		if got := a.Authorize(ctx, bad); got != auth.Unauthenticated {
			t.Errorf("wrong password = %v, want %v", got, auth.Unauthenticated)
		}
	})
}

// TestBuildAuthorizerRelayMode pins that the default mode forwards the client's
// Authorization header, which is what makes a plain Basic-protected service
// usable without any objgit-specific contract.
func TestBuildAuthorizerRelayMode(t *testing.T) {
	const wantAuth = "Basic YWxpY2U6aHVudGVyMg==" // alice:hunter2

	var gotAuth, gotRepo string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotRepo = r.Header.Get("X-Objgit-Repo")
		if gotAuth != wantAuth {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(ts.Close)

	a, err := buildAuthorizer(authOptions{url: ts.URL, timeout: time.Second})
	if err != nil {
		t.Fatalf("buildAuthorizer: %v", err)
	}
	req := auth.Request{
		Repo: "acme/widgets", Operation: auth.Read,
		Cred: auth.BasicAuth{Username: "alice", Password: "hunter2"}, Transport: "http",
	}
	if got := a.Authorize(context.Background(), req); got != auth.Allow {
		t.Errorf("Authorize() = %v, want %v", got, auth.Allow)
	}
	if gotAuth != wantAuth {
		t.Errorf("forwarded Authorization = %q, want %q", gotAuth, wantAuth)
	}
	if gotRepo != "acme/widgets" {
		t.Errorf("forwarded X-Objgit-Repo = %q, want acme/widgets", gotRepo)
	}
}
