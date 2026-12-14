package auth

import (
	"context"
	"encoding/base64"
	"net/http"

	gossh "golang.org/x/crypto/ssh"
)

// Operation is the access a request needs. Git upload services use Read,
// receive-pack uses Write, and the webhook settings query uses Admin.
type Operation int

const (
	Read Operation = iota
	Write
	Admin
)

// String renders the operation for logs and metrics.
func (o Operation) String() string {
	switch o {
	case Read:
		return "read"
	case Write:
		return "write"
	case Admin:
		return "admin"
	default:
		return "unknown"
	}
}

// Credential is what the client presented. Exactly one concrete type per
// scheme; a transport constructs the variant it can produce, or Anonymous.
type Credential interface{ isCredential() }

// Anonymous is "no credential presented" (git://, or HTTP/SSH with none).
type Anonymous struct{}

// PublicKey is an SSH public key. Uses x/crypto/ssh's type (gliderlabs/ssh
// keys satisfy it) so this package stays free of the SSH server library.
type PublicKey struct{ Key gossh.PublicKey }

// BasicAuth is an HTTP Basic credential. Unvalidated — the Authorizer owns the
// user store.
type BasicAuth struct{ Username, Password string }

// Bearer is an HTTP Authorization: Bearer credential, which is how a token is
// sent outside git's own Basic-only prompt.
type Bearer struct{ Token string }

func (Anonymous) isCredential() {}
func (PublicKey) isCredential() {}
func (BasicAuth) isCredential() {}
func (Bearer) isCredential()    {}

// AuthorizationHeader renders a credential as the value of an HTTP
// Authorization header, for authorizers that relay it upstream instead of
// interpreting it. ok is false when the scheme has no HTTP form, which is the
// case for an SSH public key and for no credential at all.
func AuthorizationHeader(cred Credential) (string, bool) {
	switch c := cred.(type) {
	case BasicAuth:
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(c.Username+":"+c.Password)), true
	case Bearer:
		return "Bearer " + c.Token, true
	default:
		return "", false
	}
}

// Request is a transport-neutral authorization request.
type Request struct {
	Repo      string
	Operation Operation
	Cred      Credential
	Transport string // "git", "ssh", "http" — for policy/logging
	// Header holds the client's HTTP request headers, or nil on a transport
	// that has none. It exists so an Authorizer can relay context the
	// credential alone does not carry, such as a cookie from an SSO gateway
	// or X-Forwarded-For. An Authorizer must treat it as read-only.
	Header http.Header
}

// Decision is the outcome. Unauthenticated is the seam that lets HTTP issue a
// 401 challenge; SSH and git:// treat it as Deny.
type Decision int

const (
	Deny Decision = iota
	Allow
	Unauthenticated
)

// String renders the decision for logs and metrics.
func (d Decision) String() string {
	switch d {
	case Deny:
		return "deny"
	case Allow:
		return "allow"
	case Unauthenticated:
		return "unauthenticated"
	default:
		return "unknown"
	}
}

// Authorizer decides whether a request may proceed. This is the seam a real
// authn/authz layer plugs into later.
type Authorizer interface {
	Authorize(ctx context.Context, req Request) Decision
}

// AllowAnonymous is the permissive default: read and admin for everyone, write
// only when AllowWrite is set. It ignores the credential entirely and never
// returns Unauthenticated.
//
// TODO: Admin is granted to everyone as a temporary measure. This exposes
// every repository's webhook signing secret to any client. Replace it with an
// ACL-backed authorizer.
type AllowAnonymous struct{ AllowWrite bool }

func (a AllowAnonymous) Authorize(_ context.Context, req Request) Decision {
	switch req.Operation {
	case Read:
		return Allow
	case Write:
		if a.AllowWrite {
			return Allow
		}
		return Deny
	case Admin:
		return Allow
	default:
		return Deny
	}
}

// Chain tries its authorizers in order and returns the first decision that is
// not Unauthenticated. Unauthenticated is the only value that means "this
// authorizer cannot decide", so it is the one that falls through: a local
// credential store that does not know an SSH key passes the request to an
// endpoint that might.
//
// The order matters. A Deny from an authorizer that recognized the identity is
// final, which is what stops a local "this user has no access" from being
// overruled by a remote "the credential is unknown to me".
type Chain []Authorizer

var _ Authorizer = Chain(nil)

func (c Chain) Authorize(ctx context.Context, req Request) Decision {
	for _, a := range c {
		if a == nil {
			continue
		}
		if d := a.Authorize(ctx, req); d != Unauthenticated {
			return d
		}
	}
	return Unauthenticated
}
