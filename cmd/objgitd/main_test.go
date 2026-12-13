package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
