// Package basicauth verifies HTTP Basic credentials against a JSON file of
// users and personal access tokens. It implements auth.Authorizer, so it plugs
// into the one authorization seam that every transport already calls.
//
// It covers the two ways a git client sends credentials over HTTP:
//
//   - A username and password, verified against a bcrypt hash.
//   - A personal access token, sent as the password (with any username, which
//     is what GitHub accepts: the login, "git", "x-access-token", or "oauth2"),
//     or as the username with an empty password, which is what a URL of the
//     form https://<token>@host/repo.git produces.
//
// Scopes are per token (or per user) and per repository, so a read-only token
// can clone but not push. Admin is separate: it is what the webhook settings
// commands ask for.
package basicauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/tigrisdata/objgit/internal/auth"
)

// maxFileBytes caps the credentials file. A user store with a thousand tokens
// is well under this; anything larger is a mistake, and reading it whole keeps
// the hot path free of I/O.
const maxFileBytes = 1 << 20

// dummyHash equalizes the cost of an unknown login with a wrong password, so
// the response time does not reveal whether a login exists. It is a bcrypt
// hash at the default cost, of a password nothing can supply.
const dummyHash = "$2a$10$GpWTbI0YtILPqgvknOdFsuNBwI4hpXBrJV90iojP9fOu5A7SQz/0W"

// File is the on-disk form. Unknown fields are rejected, so a typo such as
// "passwd_hash" fails at startup instead of silently disabling a user.
type File struct {
	// AnonymousRead allows Read to clients that present nothing. A
	// credential file turns authentication on, so this has to be asked for.
	AnonymousRead bool    `json:"anonymous_read"`
	Users         []User  `json:"users"`
	Tokens        []Token `json:"tokens"`
}

// User is a login with a bcrypt password hash.
type User struct {
	Login        string   `json:"login"`
	PasswordHash string   `json:"password_hash"`
	Admin        bool     `json:"admin"`
	Read         []string `json:"read"`
	Write        []string `json:"write"`
}

// Token is a personal access token. The file holds its SHA-256, never the
// token, so a leaked credentials file does not yield usable credentials.
type Token struct {
	Login     string   `json:"login"`
	Name      string   `json:"name"`
	SHA256    string   `json:"sha256"`
	Admin     bool     `json:"admin"`
	Read      []string `json:"read"`
	Write     []string `json:"write"`
	ExpiresAt string   `json:"expires_at"` // RFC 3339; empty never expires
}

// grant is one identity's permissions, shared by users and tokens.
type grant struct {
	admin bool
	read  []string
	write []string
}

// tokenEntry is a parsed Token, with the digest already decoded.
type tokenEntry struct {
	grant
	digest    [sha256.Size]byte
	expiresAt time.Time
}

// Store answers decisions from an in-memory snapshot of the credentials file.
// It is immutable after Load and safe for concurrent use.
type Store struct {
	anonymousRead bool
	users         map[string]userEntry
	tokens        map[[sha256.Size]byte]tokenEntry
}

type userEntry struct {
	grant
	passwordHash []byte
}

var _ auth.Authorizer = (*Store)(nil)

// Load reads and validates a credentials file. Validation is eager on purpose:
// a malformed hash or repo pattern stops the daemon at startup rather than
// turning into a puzzling denial on the first push.
func Load(filename string) (*Store, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, fmt.Errorf("open credentials file: %w", err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read credentials file %s: %w", filename, err)
	}
	if len(data) > maxFileBytes {
		return nil, fmt.Errorf("credentials file %s exceeds 1 MiB", filename)
	}

	var file File
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("decode credentials file %s: %w", filename, err)
	}
	if err := dec.Decode(new(struct{})); err != io.EOF {
		return nil, fmt.Errorf("credentials file %s has trailing data", filename)
	}

	s := &Store{
		anonymousRead: file.AnonymousRead,
		users:         make(map[string]userEntry, len(file.Users)),
		tokens:        make(map[[sha256.Size]byte]tokenEntry, len(file.Tokens)),
	}
	for i, u := range file.Users {
		login := strings.ToLower(strings.TrimSpace(u.Login))
		if login == "" {
			return nil, fmt.Errorf("credentials file %s: users[%d] has no login", filename, i)
		}
		if _, dup := s.users[login]; dup {
			return nil, fmt.Errorf("credentials file %s: duplicate login %q", filename, login)
		}
		if u.PasswordHash == "" {
			return nil, fmt.Errorf("credentials file %s: user %q has no password_hash", filename, login)
		}
		if _, err := bcrypt.Cost([]byte(u.PasswordHash)); err != nil {
			return nil, fmt.Errorf("credentials file %s: user %q has an invalid bcrypt hash: %w", filename, login, err)
		}
		if err := validatePatterns("user "+login, u.Read, u.Write); err != nil {
			return nil, fmt.Errorf("credentials file %s: %w", filename, err)
		}
		s.users[login] = userEntry{
			grant:        grant{admin: u.Admin, read: u.Read, write: u.Write},
			passwordHash: []byte(u.PasswordHash),
		}
	}

	for i, t := range file.Tokens {
		login := strings.ToLower(strings.TrimSpace(t.Login))
		if login == "" {
			return nil, fmt.Errorf("credentials file %s: tokens[%d] has no login", filename, i)
		}
		digest, err := parseDigest(t.SHA256)
		if err != nil {
			return nil, fmt.Errorf("credentials file %s: token %q: %w", filename, t.Name, err)
		}
		if _, dup := s.tokens[digest]; dup {
			return nil, fmt.Errorf("credentials file %s: duplicate token digest for %q", filename, t.Name)
		}
		var expires time.Time
		if t.ExpiresAt != "" {
			expires, err = time.Parse(time.RFC3339, t.ExpiresAt)
			if err != nil {
				return nil, fmt.Errorf("credentials file %s: token %q has an invalid expires_at: %w", filename, t.Name, err)
			}
		}
		if err := validatePatterns("token "+t.Name, t.Read, t.Write); err != nil {
			return nil, fmt.Errorf("credentials file %s: %w", filename, err)
		}
		s.tokens[digest] = tokenEntry{
			grant:     grant{admin: t.Admin, read: t.Read, write: t.Write},
			digest:    digest,
			expiresAt: expires,
		}
	}

	if len(s.users) == 0 && len(s.tokens) == 0 && !s.anonymousRead {
		return nil, fmt.Errorf("credentials file %s defines no users, no tokens, and does not allow anonymous reads", filename)
	}
	return s, nil
}

// Authorize verifies the credential and applies the grant.
//
// The decisions are chosen so every transport renders them the way git
// expects: Unauthenticated when the credential is missing, unknown, or a
// wrong secret (HTTP challenges again, which is what makes git ask for a
// password), and Deny when the identity is known but not allowed (HTTP 403,
// which git-lfs must not treat as "ask again").
func (s *Store) Authorize(_ context.Context, req auth.Request) auth.Decision {
	switch c := req.Cred.(type) {
	case nil:
		return s.anonymous(req.Operation)
	case auth.Anonymous:
		return s.anonymous(req.Operation)
	case auth.BasicAuth:
		return s.authorizeBasic(c, req)
	case auth.Bearer:
		// Authorization: Bearer <token> is the same secret in a different
		// envelope, so it takes the same path.
		if tok, ok := s.lookupToken(c.Token); ok {
			return tok.decide(req.Operation, req.Repo)
		}
		return auth.Unauthenticated
	default:
		// Public keys are not this store's credential. Unauthenticated tells a
		// caller that this authorizer cannot decide, so a chain can fall
		// through to one that can.
		return auth.Unauthenticated
	}
}

func (s *Store) anonymous(op auth.Operation) auth.Decision {
	if s.anonymousRead && op == auth.Read {
		return auth.Allow
	}
	return auth.Unauthenticated
}

// authorizeBasic tries a token first, then a password. The token path is a
// single SHA-256 and a map probe, and a token may arrive with any username, so
// it cannot collide with the user lookup in a way that matters.
func (s *Store) authorizeBasic(c auth.BasicAuth, req auth.Request) auth.Decision {
	// A token beats a password. A password that happens to equal a configured
	// token is therefore unusable as a password.
	if tok, ok := s.lookupToken(c.Password); ok {
		return tok.decide(req.Operation, req.Repo)
	}
	// https://<token>@host/repo.git arrives as the username with no password.
	if c.Password == "" {
		if tok, ok := s.lookupToken(c.Username); ok {
			return tok.decide(req.Operation, req.Repo)
		}
	}

	login := strings.ToLower(strings.TrimSpace(c.Username))
	u, ok := s.users[login]
	if !ok {
		// Equalize the timing of "no such user" and "wrong password".
		_ = bcrypt.CompareHashAndPassword([]byte(dummyHash), []byte(c.Password))
		return auth.Unauthenticated
	}
	if err := bcrypt.CompareHashAndPassword(u.passwordHash, []byte(c.Password)); err != nil {
		return auth.Unauthenticated
	}
	return u.decide(req.Operation, req.Repo)
}

// lookupToken matches a secret against the stored digests. Hashing the input
// keeps the comparison uniform: an attacker cannot tell a near-miss from a
// token that does not exist, because both are one SHA-256 and one map probe.
func (s *Store) lookupToken(secret string) (tokenEntry, bool) {
	if secret == "" {
		return tokenEntry{}, false
	}
	sum := sha256.Sum256([]byte(secret))
	tok, ok := s.tokens[sum]
	if !ok {
		return tokenEntry{}, false
	}
	// Map lookup already matched the digest; the constant-time compare is a
	// second, cheap guard against a future change that weakens the key.
	if subtle.ConstantTimeCompare(tok.digest[:], sum[:]) != 1 {
		return tokenEntry{}, false
	}
	return tok, true
}

func (g grant) decide(op auth.Operation, repo string) auth.Decision {
	switch op {
	case auth.Read:
		if g.admin || matches(g.read, repo) {
			return auth.Allow
		}
		return auth.Deny
	case auth.Write:
		if g.admin || matches(g.write, repo) {
			return auth.Allow
		}
		return auth.Deny
	case auth.Admin:
		if g.admin {
			return auth.Allow
		}
		return auth.Deny
	default:
		return auth.Deny
	}
}

func (t tokenEntry) decide(op auth.Operation, repo string) auth.Decision {
	if !t.expiresAt.IsZero() && !time.Now().Before(t.expiresAt) {
		// An expired token is a credential that must be replaced, so the
		// client is asked to authenticate again rather than told "forbidden".
		return auth.Unauthenticated
	}
	return t.grant.decide(op, repo)
}

// matches reports whether repo is covered by patterns. "*" alone means every
// repository; every other pattern is a path.Match against the canonical
// "org/name" form, so "acme/*" covers one organization.
func matches(patterns []string, repo string) bool {
	for _, p := range patterns {
		if p == "*" {
			return true
		}
		if ok, err := path.Match(p, repo); err == nil && ok {
			return true
		}
	}
	return false
}

// validatePatterns rejects a malformed glob at load time.
func validatePatterns(who string, lists ...[]string) error {
	for _, list := range lists {
		for _, p := range list {
			if p == "" {
				return fmt.Errorf("%s has an empty repository pattern", who)
			}
			if p == "*" {
				continue
			}
			if _, err := path.Match(p, "org/repo"); err != nil {
				return fmt.Errorf("%s has an invalid repository pattern %q: %w", who, p, err)
			}
		}
	}
	return nil
}

func parseDigest(raw string) ([sha256.Size]byte, error) {
	var out [sha256.Size]byte
	raw = strings.ToLower(strings.TrimSpace(raw))
	raw = strings.TrimPrefix(raw, "sha256:")
	if len(raw) != hex.EncodedLen(sha256.Size) {
		return out, errors.New("sha256 must be 64 hex characters")
	}
	if _, err := hex.Decode(out[:], []byte(raw)); err != nil {
		return out, fmt.Errorf("sha256 is not hex: %w", err)
	}
	return out, nil
}

// HashToken returns the value Token.SHA256 needs for a raw token, so an
// operator or a provisioning script does not have to remember the encoding.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
