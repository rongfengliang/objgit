---
title: "Authorization"
---

# Authorization

Clients authenticate the way they always do against a git HTTP remote: standard
HTTP Basic, or a token in the password position (the GitHub pattern, which
`git` handles as Basic too). `objgitd` never verifies that credential itself
unless you ask it to; it forwards the question to an HTTP service you control.

By default nothing is checked: reads and `Admin` are open, and writes need
`-allow-push`. Each of the two flags below replaces that default, and they can
be combined.

| Flag                | Who decides                                                     |
| ------------------- | --------------------------------------------------------------- |
| `-auth-url`         | An HTTP service. This is the normal deployment.                  |
| `-auth-credentials` | A local JSON file, for a deployment with no identity service.    |

Either flag makes `-allow-push` inert; the startup log says so. The decision
applies to every transport — smart HTTP, SSH, Git LFS, the branch API, and the
webhook settings commands — because they all call the same seam. See
[../architecture/auth.md](../architecture/auth.md) for the implementation.

## The HTTP authentication mode (relay)

This is what `-auth-mode=relay` does, and it is the default.

```sh
./objgitd -bucket "$BUCKET" \
  -auth-url https://auth.example.com/verify \
  -auth-timeout 3s
```

For every decision, `objgitd` sends one `GET` to that URL with the client's own
`Authorization` header, unchanged:

```http
GET /verify HTTP/1.1
Authorization: Basic YWxpY2U6aHVudGVyMg==
Cookie: sso_session=abc123
User-Agent: git/2.45.0
X-Forwarded-For: 203.0.113.7
X-Objgit-Repo: acme/widgets
X-Objgit-Operation: write
X-Objgit-Transport: http
```

A token sent by the client arrives the same way: as
`Authorization: Basic base64("x-access-token:<token>")` from git's prompt, or
as `Authorization: Bearer <token>` when the client sets it explicitly. Both are
forwarded byte for byte, which is the point of this mode: the endpoint validates
them with whatever it already speaks.

The client's other headers are forwarded too, which is what an SSO gateway,
a `X-Forwarded-*`-based policy, or a cookie check needs. Four things are
always dropped, because relaying them would be wrong or unsafe:

| Dropped                                | Why                                                        |
| -------------------------------------- | ---------------------------------------------------------- |
| `Host`, `Connection`, `Keep-Alive`, `Te`, `Trailer`, `Transfer-Encoding`, `Upgrade`, `Proxy-Connection` | Hop-by-hop; they describe the client connection, not the auth call. |
| `Content-Length`, `Content-Type`, `Expect` | The auth call is a bodyless `GET`; the originals describe a git RPC body. |
| `Proxy-Authorization`                  | Belongs to a proxy, never to the endpoint.                 |
| `X-Objgit-*`                           | objgit's own namespace; the values below are authoritative. |

`Authorization` is replaced, not relayed: it is rebuilt from the parsed
credential so the endpoint sees exactly the scheme objgitd recognized.

The endpoint answers with a status only:

| Status | Decision          | What the client sees                |
| ------ | ----------------- | ----------------------------------- |
| `2xx`  | `Allow`           | The request proceeds.               |
| `401`  | `Unauthenticated` | `401` with a Basic challenge, so git asks again. |
| `403`  | `Deny`            | `403`; a push is refused outright.  |
| anything else, or no answer within `-auth-timeout` | `Deny` | Fail closed. |

Nothing else is required: no JSON, no objgit-specific contract. Any service
that can check an `Authorization` header works. That includes an nginx
`auth_request` subrequest in front of an htpasswd file or an LDAP bind, a small
Go or Python handler, or an existing registry's `/v2/` endpoint.

### Per-repository policy

`X-Objgit-Repo`, `X-Objgit-Operation`, and `X-Objgit-Transport` let the same
endpoint decide scope as well as identity:

- `X-Objgit-Repo` is the canonical `org/name`.
- `X-Objgit-Operation` is `read` (clone, fetch, LFS download), `write` (push,
  branch creation, LFS upload, `ssh sh`), or `admin` (the webhook settings
  routes).
- `X-Objgit-Transport` is `http` or `ssh`.

An endpoint that only authenticates can ignore them. An endpoint that does
authorization compares them against its own ACL, and answers `403` when the
identity is fine but the repository or operation is not.

A minimal endpoint that does both:

```go
func verify(w http.ResponseWriter, r *http.Request) {
	user, pass, ok := r.BasicAuth()
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if !authenticate(user, pass) { // htpasswd, LDAP, database, ...
		w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if !allowed(user, r.Header.Get("X-Objgit-Repo"), r.Header.Get("X-Objgit-Operation")) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
```

### What a real client sends

```sh
git clone https://alice:hunter2@git.example.com/acme/widgets.git
git clone https://x-access-token:$TOKEN@git.example.com/acme/widgets.git
git -c 'http.extraHeader=Authorization: Bearer '"$TOKEN" \
  clone https://git.example.com/acme/widgets.git
```

All three reach the endpoint with the credential intact. `objgitd` adds
nothing, strips nothing, and does not attempt to verify the secret.

### SSH keys

An SSH client has no HTTP header to relay. The key travels as
`X-Objgit-SSH-Fingerprint` (SHA256) and `X-Objgit-SSH-Key-Type`, with no
`Authorization` header. An endpoint that understands keys can decide on the
fingerprint; a Basic-only endpoint answers `401`, which denies the SSH command.
Use the `json` mode or the local file if SSH must be authorized explicitly.

### Choosing which headers to forward

Forwarding everything except the lists above is the default. To narrow it,
name the headers you want:

```sh
# Only the SSO cookie and the proxy headers; the credential still goes.
./objgitd -bucket "$BUCKET" \
  -auth-url https://auth.example.com/verify \
  -auth-forward-headers 'Cookie,X-Forwarded-For,X-Forwarded-Proto'

# Nothing but the credential and the X-Objgit-* facts.
./objgitd -bucket "$BUCKET" -auth-url https://auth.example.com/verify \
  -auth-forward-headers none
```

The allowlist is case-insensitive, and the four always-dropped groups stay
dropped even if a name appears in it. `-auth-forward-headers` has no effect in
`json` mode, where the only client input is the body.

### Overwriting the daemon token

`-auth-token` lets `objgitd` prove to the endpoint that the request came from a
known daemon. `Authorization` already carries the client's credential, so in
this mode the token is sent as `X-Objgit-Service-Token` instead. An endpoint
that does not need it can ignore the header.

## The JSON mode

`-auth-mode=json` changes the question from "is this credential valid" to "what
is this identity allowed to do". The endpoint receives one `POST` with a body:

```http
POST /authorize HTTP/1.1
Content-Type: application/json
Authorization: Bearer <auth-token>
X-Objgit-Operation: write
X-Objgit-Transport: ssh

{
  "repo": "acme/widgets",
  "operation": "write",
  "transport": "ssh",
  "credential": {
    "kind": "public-key",
    "fingerprint": "SHA256:8fJ1...",
    "public_key": "ssh-ed25519 AAAAC3Nza... alice@example.com",
    "key_type": "ssh-ed25519"
  }
}
```

`credential.kind` is one of:

| Kind         | Fields                                     |
| ------------ | ------------------------------------------ |
| `anonymous`  | none                                       |
| `basic`      | `username`, `password`                     |
| `bearer`     | `token`                                    |
| `public-key` | `fingerprint`, `public_key`, `key_type`    |

The response is interpreted exactly as in relay mode. This mode is what you
want when the endpoint is a policy engine, when SSH keys must be decided
explicitly, or when the endpoint cannot consume an `Authorization` header.

`-auth-token` is sent as `Authorization: Bearer <token>` here, because the
client credential is in the body.

## Flags

| Flag                | Environment        | Default | Meaning                                                        |
| ------------------- | ------------------ | ------- | -------------------------------------------------------------- |
| `-auth-url`         | `AUTH_URL`         | empty   | Endpoint that answers every decision.                          |
| `-auth-mode`        | `AUTH_MODE`        | `relay` | `relay` forwards the client's header; `json` sends a body.     |
| `-auth-forward-headers` | `AUTH_FORWARD_HEADERS` | empty | Relay only: comma-separated client headers to resend, or `none`. Empty forwards the default set. |
| `-auth-token`       | `AUTH_TOKEN`       | empty   | Authenticates objgitd to the endpoint.                         |
| `-auth-timeout`     | `AUTH_TIMEOUT`     | `5s`    | Wall-clock limit for one call. A slow or dead endpoint denies. |
| `-auth-credentials` | `AUTH_CREDENTIALS` | empty   | Local JSON user store; replaces or backs up `-auth-url`.        |

Prefer the environment variables or `.env` for the token: a flag is visible in
the process list to every local user.

`-auth-url` must be HTTPS. Plain HTTP is accepted only for `localhost` or a
loopback address, which is what the tests use.

## The local file, when there is no identity service

`-auth-credentials` points at a JSON file that `objgitd` reads at startup. It
verifies Basic passwords against bcrypt and tokens against SHA-256 digests:

```json
{
  "anonymous_read": false,
  "users": [
    {"login": "alice", "password_hash": "$2b$10$...", "read": ["acme/*"], "write": ["acme/*"]},
    {"login": "ops",   "password_hash": "$2b$10$...", "admin": true}
  ],
  "tokens": [
    {"login": "ci", "name": "pipeline", "sha256": "9f2c...64 hex...",
     "read": ["*"], "write": ["acme/widgets"], "expires_at": "2027-01-01T00:00:00Z"}
  ]
}
```

| Field                   | Meaning                                                                  |
| ----------------------- | ------------------------------------------------------------------------ |
| `anonymous_read`        | Allow `Read` with no credential. Default `false`.                        |
| `users[].login`         | Username, compared case-insensitively.                                   |
| `users[].password_hash` | bcrypt hash. Required.                                                   |
| `users[].admin`         | Allow the `Admin` operation on every repository.                         |
| `users[].read`          | Repository patterns the user may read.                                   |
| `users[].write`         | Repository patterns the user may write.                                  |
| `tokens[].sha256`       | SHA-256 of the token, hex, optionally prefixed `sha256:`.                |
| `tokens[].expires_at`   | RFC 3339. Empty never expires.                                           |

Unknown fields are rejected, so a typo fails at startup rather than silently
disabling a user.

Patterns: `"*"` alone matches every repository; everything else is a
`path.Match` against `org/name`, so `"acme/*"` covers one organization. A user
or token with no patterns has no access.

Generate a password hash with `htpasswd -nbB alice 'pw'` (copy the part after
the colon) and a token digest with:

```sh
printf '%s' "$TOKEN" | shasum -a 256
```

`printf` without a newline matters: the digest covers the exact bytes the
client sends.

This store also accepts `Authorization: Bearer <token>`, so a token can be sent
either way. It authorizes HTTP Basic only; an SSH key is not its credential, so
it returns `Unauthenticated` and the chain moves on.

## Using both

Both flags together build a chain: the local file is asked first, then the
endpoint. `Unauthenticated` means "this authorizer cannot decide", so it falls
through; `Allow` and `Deny` are final.

```sh
./objgitd -bucket "$BUCKET" \
  -auth-credentials /etc/objgit/credentials.json \
  -auth-url https://auth.example.com/verify
```

This is the useful combination for a mixed fleet: the file answers for its
passwords and tokens (with their repository patterns), SSH keys and any unknown
login fall through to the HTTP endpoint, and a local `Deny` is never overruled.

## Cost and metrics

There is no cache. A smart-HTTP clone authorizes on `GET /info/refs` and on
each negotiation round; an SSH session authorizes once per command. Keep the
endpoint close, and keep `-auth-timeout` short.

The daemon records:

- `objgit_auth_requests_total{transport,operation,decision}`
- `objgit_auth_request_duration_seconds{transport}`
- `objgit_auth_remote_failures_total{reason}`

`reason="status"` means the endpoint answered with an unexpected status.
`reason="transport"`, `"timeout"`, or `"canceled"` means the request never
reached a decision, which is the series to alert on.

## Security notes

- In relay mode the endpoint receives the client's credential verbatim,
  including passwords. Give it the same trust you give the bucket credentials.
- The daemon does not use `HTTP_PROXY` for this call; the endpoint is part of
  the trust boundary and a proxy would see the credentials.
- Redirects are not followed, so a misconfigured endpoint cannot bounce a
  request (and its credentials) somewhere else.
- A `401` from the endpoint becomes a `401` to the client. If you use that
  status for "bad service token" instead of "bad user credential", clients will
  prompt for a password that can never work. Use `403` for that case.
- Restrict `admin`. It exposes and changes each repository's webhook signing
  secret.
