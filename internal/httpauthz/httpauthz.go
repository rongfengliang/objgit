// Package httpauthz decides authorization by calling an external HTTP
// service. It implements auth.Authorizer, so every transport that already
// funnels through the auth seam uses it without changes.
//
// Two protocols are supported, and the response status means the same thing
// in both:
//
//	2xx  Allow
//	401  Unauthenticated (HTTP answers 401 and challenges for credentials)
//	403  Deny
//	any other status, a transport error, or a timeout  Deny
//
// ModeRelay keeps the credential where an HTTP service expects it. The
// client's own Authorization header is forwarded unchanged, so the endpoint
// can be anything that speaks standard HTTP Basic (htpasswd, LDAP-backed
// basic auth, a registry, an auth gateway) and needs no objgit tooling:
//
//	GET <endpoint>
//	Authorization: Basic <base64(user:password)>   (or Bearer <token>)
//	X-Objgit-Repo: acme/widgets
//	X-Objgit-Operation: write
//	X-Objgit-Transport: http
//
// ModeJSON wraps the same facts in a body instead, which lets the endpoint
// answer with policy rather than a password check:
//
//	POST <endpoint>
//	{"repo":..., "operation":..., "transport":..., "credential":{...}}
//
// A call that cannot be completed fails closed in both modes: a broken
// authorizer never turns into an open door. The client never retries and
// never follows redirects.
package httpauthz

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/tigrisdata/objgit/internal/auth"
	"github.com/tigrisdata/objgit/internal/metrics"
)

// DefaultTimeout bounds one authorization call when New gets a non-positive
// timeout. Authorization sits in front of every git request, so a slow
// endpoint must not hold a clone open.
const DefaultTimeout = 5 * time.Second

// maxResponseBytes caps how much of the response body is drained. The
// decision is the status code, so the body is never used.
const maxResponseBytes = 4096

// Mode selects how a credential reaches the endpoint.
type Mode string

const (
	// ModeRelay forwards the client's Authorization header unchanged, so the
	// endpoint authenticates with standard HTTP semantics and needs no
	// knowledge of objgit.
	ModeRelay Mode = "relay"
	// ModeJSON sends the credential in a JSON body, so the endpoint can apply
	// policy to the repository and operation as data.
	ModeJSON Mode = "json"
)

// ParseMode maps a flag value to a Mode. An empty value is ModeRelay.
func ParseMode(raw string) (Mode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(ModeRelay):
		return ModeRelay, nil
	case string(ModeJSON):
		return ModeJSON, nil
	default:
		return "", fmt.Errorf("unknown authorization mode %q; use %q or %q", raw, ModeRelay, ModeJSON)
	}
}

// Options configures a Client.
type Options struct {
	// Token authenticates objgitd to the endpoint. ModeRelay sends it as
	// X-Objgit-Service-Token because Authorization carries the client's
	// credential; ModeJSON sends it as a bearer credential.
	Token string
	// Timeout bounds one call; zero uses DefaultTimeout.
	Timeout time.Duration
	// Mode zero means ModeRelay.
	Mode Mode
	// ForwardHeaders restricts which client headers ModeRelay retransmits.
	// Empty forwards the default set: everything except hop-by-hop headers
	// and anything that would let a client spoof objgit's own headers. The
	// single value "none" forwards nothing.
	ForwardHeaders []string
}

// Client calls one HTTP authorization endpoint. It is safe for concurrent
// use and holds no per-request state.
type Client struct {
	url   string
	token string
	mode  Mode
	// forward is the allowlist from Options.ForwardHeaders. nil means the
	// default set; an empty non-nil map means "forward nothing", which is what
	// the value "none" selects.
	forward map[string]bool
	http    *http.Client
}

var _ auth.Authorizer = (*Client)(nil)

// New builds a Client for endpoint. The endpoint must be HTTPS; plain HTTP is
// accepted only for a loopback host. The request carries the client's
// credential, so cleartext to anywhere else is refused at startup rather than
// leaked on every push.
func New(endpoint string, opts Options) (*Client, error) {
	u, err := validateURL(endpoint)
	if err != nil {
		return nil, err
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	mode := opts.Mode
	if mode == "" {
		mode = ModeRelay
	}

	// No proxy: the endpoint is part of the trust boundary, and an
	// environment-configured proxy would receive the credentials.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.MaxIdleConnsPerHost = 4

	return &Client{
		url:     u.String(),
		token:   opts.Token,
		mode:    mode,
		forward: headerAllowlist(opts.ForwardHeaders),
		http: &http.Client{
			Timeout:   timeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

// requestBody is the wire form of one authorization question.
type requestBody struct {
	Repo       string        `json:"repo"`
	Operation  string        `json:"operation"`
	Transport  string        `json:"transport"`
	Credential credentialDTO `json:"credential"`
}

// credentialDTO is Credential flattened into JSON. Exactly one kind is set;
// the unused fields stay empty and are omitted.
type credentialDTO struct {
	Kind        string `json:"kind"`
	Username    string `json:"username,omitempty"`
	Password    string `json:"password,omitempty"`
	Token       string `json:"token,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	PublicKey   string `json:"public_key,omitempty"`
	KeyType     string `json:"key_type,omitempty"`
}

// Authorize asks the endpoint and maps its answer to a Decision. Every path
// that is not an explicit 2xx is a denial; see the package documentation.
func (c *Client) Authorize(ctx context.Context, req auth.Request) auth.Decision {
	var (
		httpReq *http.Request
		err     error
	)
	if c.mode == ModeJSON {
		httpReq, err = c.jsonRequest(ctx, req)
	} else {
		httpReq, err = c.relayRequest(ctx, req)
	}
	if err != nil {
		// Requests are built from strings only, so this cannot happen. Deny
		// rather than panic if it ever does.
		slog.Error("http authz: create request", "repo", req.Repo, "mode", string(c.mode), "err", err)
		metrics.ObserveAuthRemoteFailure("request")
		return auth.Deny
	}

	resp, err := c.http.Do(httpReq)
	if err != nil {
		reason := "transport"
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			reason = "timeout"
		case errors.Is(err, context.Canceled):
			reason = "canceled"
		}
		slog.Warn("http authz: request failed, denying",
			"repo", req.Repo,
			"operation", req.Operation.String(),
			"transport", req.Transport,
			"reason", reason,
			"err", unwrapURLError(err),
		)
		metrics.ObserveAuthRemoteFailure(reason)
		return auth.Deny
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return auth.Allow
	case resp.StatusCode == http.StatusUnauthorized:
		return auth.Unauthenticated
	case resp.StatusCode == http.StatusForbidden:
		return auth.Deny
	default:
		slog.Warn("http authz: unexpected status, denying",
			"repo", req.Repo,
			"operation", req.Operation.String(),
			"transport", req.Transport,
			"status", resp.StatusCode,
		)
		metrics.ObserveAuthRemoteFailure("status")
		return auth.Deny
	}
}

// relayRequest forwards the client's credential to a service that speaks
// standard HTTP authentication. The Authorization header is the credential
// itself, so an htpasswd, LDAP, or registry-style endpoint needs no objgit
// specific contract. The repository and operation travel as headers, which
// lets the same endpoint enforce per-repository policy.
func (c *Client) relayRequest(ctx context.Context, req auth.Request) (*http.Request, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		return nil, err
	}
	// The client's headers first, so the credential and the X-Objgit-* facts
	// below always win over anything a client tried to spoof.
	c.forwardHeaders(httpReq.Header, req.Header)
	if header, ok := auth.AuthorizationHeader(req.Cred); ok {
		httpReq.Header.Set("Authorization", header)
	}
	c.setIdentityHeaders(httpReq, req)
	if c.token != "" {
		// Authorization carries the client's credential, so the service token
		// moves to its own header.
		httpReq.Header.Set("X-Objgit-Service-Token", c.token)
	}
	return httpReq, nil
}

// jsonRequest is the body-carrying mode, for an endpoint that decides policy
// rather than checking a password.
func (c *Client) jsonRequest(ctx context.Context, req auth.Request) (*http.Request, error) {
	body, err := json.Marshal(requestBody{
		Repo:       req.Repo,
		Operation:  req.Operation.String(),
		Transport:  req.Transport,
		Credential: credentialFor(req.Cred),
	})
	if err != nil {
		return nil, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json")
	c.setIdentityHeaders(httpReq, req)
	if c.token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.token)
	}
	return httpReq, nil
}

// setIdentityHeaders sends the question's non-secret facts. They are headers
// in both modes so an endpoint can log or decide on them without parsing a
// body.
func (c *Client) setIdentityHeaders(httpReq *http.Request, req auth.Request) {
	httpReq.Header.Set("X-Objgit-Repo", req.Repo)
	httpReq.Header.Set("X-Objgit-Operation", req.Operation.String())
	httpReq.Header.Set("X-Objgit-Transport", req.Transport)
	// An SSH key has no HTTP Authorization form. The fingerprint lets an
	// endpoint that supports it decide anyway; one that only understands
	// Basic answers 401, which is the same as "cannot authenticate".
	if k, ok := req.Cred.(auth.PublicKey); ok && k.Key != nil {
		httpReq.Header.Set("X-Objgit-SSH-Fingerprint", gossh.FingerprintSHA256(k.Key))
		httpReq.Header.Set("X-Objgit-SSH-Key-Type", k.Key.Type())
	}
}

// neverForward are headers that must not reach the endpoint from the client.
// Hop-by-hop headers describe a connection that does not exist for the relay
// request, the framing headers would contradict the empty GET body, and the
// X-Objgit-* namespace is objgit's own.
var neverForward = map[string]bool{
	"Host":                true,
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Connection":    true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
	"Content-Length":      true,
	"Content-Type":        true,
	"Expect":              true,
}

// headerAllowlist turns Options.ForwardHeaders into the map the client uses.
// A nil map means the default set; an empty map means nothing is forwarded.
func headerAllowlist(names []string) map[string]bool {
	if len(names) == 0 {
		return nil
	}
	if len(names) == 1 && strings.EqualFold(strings.TrimSpace(names[0]), "none") {
		return map[string]bool{}
	}
	allow := make(map[string]bool, len(names))
	for _, n := range names {
		if n = strings.ToLower(strings.TrimSpace(n)); n != "" {
			allow[n] = true
		}
	}
	return allow
}

// forwardHeaders copies the client's headers into dst under the allowlist and
// the denylist. A nil source is a transport with no HTTP request, which is the
// SSH case.
func (c *Client) forwardHeaders(dst, src http.Header) {
	for name, values := range src {
		if !c.forwardable(name) {
			continue
		}
		dst[name] = append([]string(nil), values...)
	}
}

func (c *Client) forwardable(name string) bool {
	lower := strings.ToLower(name)
	if neverForward[http.CanonicalHeaderKey(name)] || strings.HasPrefix(lower, "x-objgit-") {
		return false
	}
	if c.forward == nil {
		return true
	}
	return c.forward[lower]
}

// unwrapURLError drops the *url.Error wrapper, whose Error text embeds the
// full endpoint URL. The callback never logs a password, but the URL itself
// can carry a token in its query string and does not belong in logs.
func unwrapURLError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}

// credentialFor flattens the sealed auth.Credential sum type. A nil
// Credential is treated as anonymous.
func credentialFor(cred auth.Credential) credentialDTO {
	switch c := cred.(type) {
	case auth.BasicAuth:
		return credentialDTO{Kind: "basic", Username: c.Username, Password: c.Password}
	case auth.Bearer:
		return credentialDTO{Kind: "bearer", Token: c.Token}
	case auth.PublicKey:
		if c.Key == nil {
			return credentialDTO{Kind: "anonymous"}
		}
		return credentialDTO{
			Kind:        "public-key",
			Fingerprint: gossh.FingerprintSHA256(c.Key),
			PublicKey:   strings.TrimSpace(string(gossh.MarshalAuthorizedKey(c.Key))),
			KeyType:     c.Key.Type(),
		}
	default:
		return credentialDTO{Kind: "anonymous"}
	}
}

// validateURL accepts an absolute http(s) URL with a host and no user info or
// fragment, and requires HTTPS unless the host is loopback.
func validateURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("invalid authorization URL")
	}
	if u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return nil, fmt.Errorf("authorization URL %q must have a host and no user info or fragment", raw)
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && loopbackHost(u.Hostname())) {
		return nil, fmt.Errorf("authorization URL %q must use HTTPS; HTTP is allowed only for loopback", raw)
	}
	return u, nil
}

func loopbackHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}
