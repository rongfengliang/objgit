package basicauth

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/tigrisdata/objgit/internal/auth"
)

// writeFile marshals f into a temporary file and returns its path.
func writeFile(t *testing.T, f File) string {
	t.Helper()
	body, err := json.Marshal(f)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	path := filepath.Join(t.TempDir(), "credentials.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	return path
}

// hash returns a bcrypt hash at the cheapest cost, so tests stay fast.
func hash(t *testing.T, password string) string {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	return string(h)
}

const (
	pat       = "objgit_pat_alpha"
	patRO     = "objgit_pat_readonly"
	patExpiry = "objgit_pat_expired"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	return loadStore(t, File{
		Users: []User{{
			Login:        "alice",
			PasswordHash: hash(t, "hunter2"),
			Read:         []string{"acme/*"},
			Write:        []string{"acme/*"},
		}, {
			Login:        "root",
			PasswordHash: hash(t, "t00r"),
			Admin:        true,
		}},
		Tokens: []Token{{
			Login:  "ci",
			Name:   "rw",
			SHA256: HashToken(pat),
			Read:   []string{"*"},
			Write:  []string{"acme/*"},
		}, {
			Login:  "ci",
			Name:   "read-only",
			SHA256: HashToken(patRO),
			Read:   []string{"*"},
		}, {
			Login:     "ci",
			Name:      "expired",
			SHA256:    HashToken(patExpiry),
			Read:      []string{"*"},
			Write:     []string{"*"},
			ExpiresAt: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339),
		}},
	})
}

func loadStore(t *testing.T, f File) *Store {
	t.Helper()
	s, err := Load(writeFile(t, f))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	return s
}

func TestAuthorize(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()

	tests := []struct {
		name string
		req  auth.Request
		want auth.Decision
	}{
		{
			name: "valid password reads",
			req:  auth.Request{Repo: "acme/widgets", Operation: auth.Read, Cred: auth.BasicAuth{Username: "alice", Password: "hunter2"}},
			want: auth.Allow,
		},
		{
			name: "valid password writes",
			req:  auth.Request{Repo: "acme/widgets", Operation: auth.Write, Cred: auth.BasicAuth{Username: "alice", Password: "hunter2"}},
			want: auth.Allow,
		},
		{
			name: "login is case-insensitive",
			req:  auth.Request{Repo: "acme/widgets", Operation: auth.Read, Cred: auth.BasicAuth{Username: "ALICE", Password: "hunter2"}},
			want: auth.Allow,
		},
		{
			name: "password valid but repo outside the grant",
			req:  auth.Request{Repo: "other/widgets", Operation: auth.Read, Cred: auth.BasicAuth{Username: "alice", Password: "hunter2"}},
			want: auth.Deny,
		},
		{
			name: "wrong password asks again",
			req:  auth.Request{Repo: "acme/widgets", Operation: auth.Read, Cred: auth.BasicAuth{Username: "alice", Password: "nope"}},
			want: auth.Unauthenticated,
		},
		{
			name: "unknown user asks again",
			req:  auth.Request{Repo: "acme/widgets", Operation: auth.Read, Cred: auth.BasicAuth{Username: "mallory", Password: "hunter2"}},
			want: auth.Unauthenticated,
		},
		{
			name: "empty username and password asks again",
			req:  auth.Request{Repo: "acme/widgets", Operation: auth.Read, Cred: auth.BasicAuth{}},
			want: auth.Unauthenticated,
		},
		{
			name: "anonymous is not allowed",
			req:  auth.Request{Repo: "acme/widgets", Operation: auth.Read, Cred: auth.Anonymous{}},
			want: auth.Unauthenticated,
		},
		{
			name: "nil credential is anonymous",
			req:  auth.Request{Repo: "acme/widgets", Operation: auth.Read, Cred: nil},
			want: auth.Unauthenticated,
		},
		{
			name: "public key is not this store's credential",
			req:  auth.Request{Repo: "acme/widgets", Operation: auth.Read, Cred: auth.PublicKey{Key: nil}},
			want: auth.Unauthenticated,
		},
		{
			name: "admin user reads admin",
			req:  auth.Request{Repo: "acme/widgets", Operation: auth.Admin, Cred: auth.BasicAuth{Username: "root", Password: "t00r"}},
			want: auth.Allow,
		},
		{
			name: "non-admin user cannot read admin",
			req:  auth.Request{Repo: "acme/widgets", Operation: auth.Admin, Cred: auth.BasicAuth{Username: "alice", Password: "hunter2"}},
			want: auth.Deny,
		},
		{
			name: "admin user reaches every repo",
			req:  auth.Request{Repo: "any/repo", Operation: auth.Write, Cred: auth.BasicAuth{Username: "root", Password: "t00r"}},
			want: auth.Allow,
		},
		{
			name: "token as password beside x-access-token",
			req:  auth.Request{Repo: "acme/widgets", Operation: auth.Write, Cred: auth.BasicAuth{Username: "x-access-token", Password: pat}},
			want: auth.Allow,
		},
		{
			name: "token as password beside an unrelated username",
			req:  auth.Request{Repo: "acme/widgets", Operation: auth.Read, Cred: auth.BasicAuth{Username: "whoever", Password: pat}},
			want: auth.Allow,
		},
		{
			name: "token as username with no password",
			req:  auth.Request{Repo: "acme/widgets", Operation: auth.Read, Cred: auth.BasicAuth{Username: pat}},
			want: auth.Allow,
		},
		{
			name: "token write outside its pattern",
			req:  auth.Request{Repo: "other/widgets", Operation: auth.Write, Cred: auth.BasicAuth{Username: "git", Password: pat}},
			want: auth.Deny,
		},
		{
			name: "read-only token cannot write",
			req:  auth.Request{Repo: "acme/widgets", Operation: auth.Write, Cred: auth.BasicAuth{Username: "git", Password: patRO}},
			want: auth.Deny,
		},
		{
			name: "read-only token can read any repo",
			req:  auth.Request{Repo: "other/widgets", Operation: auth.Read, Cred: auth.BasicAuth{Username: "git", Password: patRO}},
			want: auth.Allow,
		},
		{
			name: "non-admin token cannot read admin",
			req:  auth.Request{Repo: "acme/widgets", Operation: auth.Admin, Cred: auth.BasicAuth{Username: "git", Password: pat}},
			want: auth.Deny,
		},
		{
			name: "expired token asks for a new credential",
			req:  auth.Request{Repo: "acme/widgets", Operation: auth.Read, Cred: auth.BasicAuth{Username: "git", Password: patExpiry}},
			want: auth.Unauthenticated,
		},
		{
			name: "unknown token is a wrong password",
			req:  auth.Request{Repo: "acme/widgets", Operation: auth.Read, Cred: auth.BasicAuth{Username: "git", Password: "objgit_pat_missing"}},
			want: auth.Unauthenticated,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.req.Transport = "http"
			if got := s.Authorize(ctx, tt.req); got != tt.want {
				t.Errorf("Authorize() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAnonymousOnlyFile(t *testing.T) {
	s := loadStore(t, File{AnonymousRead: true})
	if got := s.Authorize(context.Background(), auth.Request{Repo: "acme/widgets", Operation: auth.Read, Cred: auth.Anonymous{}}); got != auth.Allow {
		t.Errorf("anonymous read = %v, want %v", got, auth.Allow)
	}
}

func TestAnonymousRead(t *testing.T) {
	s := loadStore(t, File{
		AnonymousRead: true,
		Users:         []User{{Login: "alice", PasswordHash: hash(t, "hunter2"), Read: []string{"*"}}},
	})
	ctx := context.Background()

	if got := s.Authorize(ctx, auth.Request{Repo: "acme/widgets", Operation: auth.Read, Cred: auth.Anonymous{}}); got != auth.Allow {
		t.Errorf("anonymous read = %v, want %v", got, auth.Allow)
	}
	if got := s.Authorize(ctx, auth.Request{Repo: "acme/widgets", Operation: auth.Write, Cred: auth.Anonymous{}}); got != auth.Unauthenticated {
		t.Errorf("anonymous write = %v, want %v", got, auth.Unauthenticated)
	}
	if got := s.Authorize(ctx, auth.Request{Repo: "acme/widgets", Operation: auth.Admin, Cred: auth.Anonymous{}}); got != auth.Unauthenticated {
		t.Errorf("anonymous admin = %v, want %v", got, auth.Unauthenticated)
	}
}

func TestLoadRejectsBadFiles(t *testing.T) {
	good := hash(t, "pw")
	tests := []struct {
		name string
		file File
	}{
		{name: "no users and no tokens", file: File{}},
		{name: "user without a login", file: File{Users: []User{{PasswordHash: good}}}},
		{name: "user without a hash", file: File{Users: []User{{Login: "alice"}}}},
		{name: "user with an invalid hash", file: File{Users: []User{{Login: "alice", PasswordHash: "not-bcrypt"}}}},
		{name: "duplicate login", file: File{Users: []User{{Login: "alice", PasswordHash: good}, {Login: "Alice", PasswordHash: good}}}},
		{name: "bad read pattern", file: File{Users: []User{{Login: "alice", PasswordHash: good, Read: []string{"["}}}}},
		{name: "empty write pattern", file: File{Users: []User{{Login: "alice", PasswordHash: good, Write: []string{""}}}}},
		{name: "token without a login", file: File{Tokens: []Token{{SHA256: HashToken(pat)}}}},
		{name: "token with a short digest", file: File{Tokens: []Token{{Login: "ci", SHA256: "abc"}}}},
		{name: "token with a non-hex digest", file: File{Tokens: []Token{{Login: "ci", SHA256: string(make([]byte, 0)) + "z" + HashToken(pat)[1:]}}}},
		{name: "duplicate token digest", file: File{Tokens: []Token{{Login: "ci", SHA256: HashToken(pat)}, {Login: "ci2", SHA256: HashToken(pat)}}}},
		{name: "token with a bad expiry", file: File{Tokens: []Token{{Login: "ci", SHA256: HashToken(pat), ExpiresAt: "tomorrow"}}}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Load(writeFile(t, tt.file)); err == nil {
				t.Fatal("Load accepted an invalid credentials file")
			}
		})
	}
}

func TestLoadRejectsUnknownFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credentials.json")
	if err := os.WriteFile(path, []byte(`{"users":[{"login":"alice","passwd_hash":"x"}]}`), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load accepted an unknown field")
	}
}

func TestLoadRejectsTrailingData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "credentials.json")
	body := `{"users":[{"login":"alice","password_hash":"` + hash(t, "pw") + `"}]} {"x":1}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load accepted trailing data")
	}
}

func TestLoadReadsDigestWithPrefix(t *testing.T) {
	s := loadStore(t, File{Tokens: []Token{{
		Login:  "ci",
		Name:   "prefixed",
		SHA256: "sha256:" + HashToken(pat),
		Read:   []string{"*"},
	}}})
	req := auth.Request{Repo: "acme/widgets", Operation: auth.Read, Cred: auth.BasicAuth{Username: "git", Password: pat}}
	if got := s.Authorize(context.Background(), req); got != auth.Allow {
		t.Errorf("Authorize() = %v, want %v", got, auth.Allow)
	}
}

func TestMatches(t *testing.T) {
	tests := []struct {
		name     string
		patterns []string
		repo     string
		want     bool
	}{
		{name: "no patterns", repo: "acme/widgets", want: false},
		{name: "star matches everything", patterns: []string{"*"}, repo: "acme/widgets", want: true},
		{name: "org glob", patterns: []string{"acme/*"}, repo: "acme/widgets", want: true},
		{name: "org glob does not cross orgs", patterns: []string{"acme/*"}, repo: "other/widgets", want: false},
		{name: "exact", patterns: []string{"acme/widgets"}, repo: "acme/widgets", want: true},
		{name: "exact is case-sensitive", patterns: []string{"acme/widgets"}, repo: "Acme/widgets", want: false},
		{name: "middle wildcard", patterns: []string{"acme/wid*"}, repo: "acme/widgets", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := matches(tt.patterns, tt.repo); got != tt.want {
				t.Errorf("matches(%v, %q) = %v, want %v", tt.patterns, tt.repo, got, tt.want)
			}
		})
	}
}

func TestHashToken(t *testing.T) {
	got := HashToken("abc")
	want := "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	if got != want {
		t.Errorf("HashToken(abc) = %q, want %q", got, want)
	}
}
