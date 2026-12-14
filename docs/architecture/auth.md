---
title: "The auth seam (`internal/auth`)"
---

# The auth seam (`internal/auth`)

Every transport authorizes through one interface. A real authentication and
authorization layer can therefore drop in later, with no change to transport
code.

`internal/auth` is transport-neutral on purpose. It imports `context` and
`golang.org/x/crypto/ssh`, which supplies the public-key wire type. It does
not import gliderlabs/ssh or go-git.

## The interface

The whole seam is one method:

```go
Authorizer.Authorize(ctx, auth.Request) auth.Decision
```

`auth.Request` carries four fields:

| Field        | Meaning                      |
| ------------ | ---------------------------- |
| `Repo`       | The repository path.         |
| `Operation`  | `Read`, `Write`, or `Admin`. |
| `Credential` | What the client presented.   |
| `Transport`  | Which transport asked.       |

## Credential

`Credential` is a sum type. An unexported method seals it, so no other package
can add a case.

| Case                            | Source                                          |
| ------------------------------- | ----------------------------------------------- |
| `Anonymous{}`                   | git://, or HTTP and SSH with nothing presented. |
| `PublicKey{Key}`                | SSH.                                            |
| `BasicAuth{Username, Password}` | HTTP `Authorization: Basic`.                    |
| `Bearer{Token}`                 | HTTP `Authorization: Bearer`.                   |

`Request.Header` carries the client's HTTP headers, and is nil on SSH. It is
there so an authorizer can relay context the credential does not carry: an SSO
cookie, `X-Forwarded-For`, or a gateway's own header. The field is a plain
`http.Header` and an authorizer must not mutate it.

CAUTION: `BasicAuth` and `Bearer` are unvalidated. The `Authorizer` owns the
user store, so the `Authorizer` must check the secret itself.

`AuthorizationHeader(cred)` renders a credential as an HTTP header value. It is
what lets an authorizer relay the client's credential to another HTTP service
instead of interpreting it, and it is the only place that knows how each case
spells itself on the wire.

## Decision

`Decision` is `Allow`, `Deny`, or `Unauthenticated`.

`Unauthenticated` is the seam that lets HTTP send a `401 WWW-Authenticate`
challenge. SSH and git:// treat every value other than `Allow` as a denial.

## What a transport does

Each transport has three jobs and no more:

1. It collects the credential.
2. It maps the git service to an `Operation`, through the shared
   `operationFor` helper.
3. It renders the `Decision` in its own dialect.

The dialects differ: a pktline error for git://, a `401` or a `403` for HTTP,
and stderr plus a non-zero exit status for SSH.

## The built-in default

`auth.AllowAnonymous{AllowWrite}` allows read for everyone. It allows write
only when `AllowWrite` is set. For now, it also allows `Admin` for everyone.
The webhook-settings commands request `Admin`: the queries over HTTP and SSH,
and `objgit-webhook-set` over SSH. Thus, any client can read the raw signing
secret of every repository, and change its settings. This is a
temporary measure until an ACL-backed authorizer replaces it.

`main.go` wires it as `AllowAnonymous{AllowWrite: *allowPush}`. The
`-allow-push` flag is therefore configuration for this default, and not a
field on `daemon`.

## The remote HTTP authorizer (`internal/httpauthz`)

`httpauthz.Client` is the second implementation, and the default one for a
deployment that already has an identity service. It has two modes, chosen by
`-auth-mode`.

### `relay`: standard HTTP authentication

This is the mode to use when the upstream speaks ordinary HTTP authentication.
The client's own header is forwarded unchanged, so the endpoint can be an
htpasswd file behind nginx, an LDAP-backed Basic verifier, a registry, or an
auth gateway — nothing needs to know about objgit:

```text
GET <auth-url>
Authorization: Basic <base64(user:password)>      (or Bearer <token>)
Cookie: <client cookie>                           (forwarded by default)
User-Agent: <client user agent>
X-Forwarded-For: <client value>
X-Objgit-Repo: acme/widgets
X-Objgit-Operation: write
X-Objgit-Transport: http
X-Objgit-Service-Token: <auth-token>              (when configured)
```

The method is `GET` and there is no body, which is what an `auth_request`-style
subrequest expects.

The client's headers are copied through, because an endpoint that sits behind
an SSO gateway or a proxy needs its cookie or its `X-Forwarded-*` header, and
because "relay" that carries only `Authorization` is not usable for those
setups. `forwardHeaders` copies `Request.Header` and then three rules win:

- A fixed denylist drops hop-by-hop headers, the framing headers of the
  original body (`Content-Length`, `Content-Type`, `Expect`),
  `Proxy-Authorization`, and everything under `X-Objgit-`.
- `Authorization` is rebuilt from the parsed credential, so a client cannot
  smuggle a scheme objgitd did not recognize.
- `X-Objgit-Repo`, `-Operation`, `-Transport`, `-Service-Token`, and the SSH
  fingerprint headers are set last, so a client cannot spoof them.

`-auth-forward-headers` narrows the copy to an allowlist, or to nothing with
the value `none`. The denylist still applies, so the flag can only reduce what
is sent. The repository and operation travel as headers so the same
endpoint can still enforce per-repository policy; an endpoint that only checks
passwords ignores them.

`-auth-token` moves to `X-Objgit-Service-Token` in this mode because
`Authorization` already carries the client's credential.

An SSH public key has no HTTP Authorization form. It travels as
`X-Objgit-SSH-Fingerprint` and `X-Objgit-SSH-Key-Type` with no
`Authorization` header, so a Basic-only endpoint answers `401` — the same
outcome as "this service cannot authenticate that credential".

### `json`: policy in a body

The endpoint gets the question as data instead, which is what a policy engine
or an ACL service wants:

```text
POST <auth-url>
Content-Type: application/json
Authorization: Bearer <auth-token>                (when configured)
X-Objgit-Repo / X-Objgit-Operation / X-Objgit-Transport

{
  "repo": "acme/widgets",
  "operation": "write",
  "transport": "ssh",
  "credential": {
    "kind": "public-key",
    "fingerprint": "SHA256:...",
    "public_key": "ssh-ed25519 AAAA...",
    "key_type": "ssh-ed25519"
  }
}
```

`credential.kind` is `anonymous`, `basic` (with `username` and `password`),
`bearer` (with `token`), or `public-key`.

### The response, in both modes

The response status is the decision:

| Status          | Decision          | Rendered as                            |
| --------------- | ----------------- | -------------------------------------- |
| `2xx`           | `Allow`           | The request proceeds.                  |
| `401`           | `Unauthenticated` | HTTP sends a Basic challenge; SSH and LFS deny. |
| `403`           | `Deny`            | `403` over HTTP, stderr over SSH.      |
| anything else, a transport error, or a timeout | `Deny` | Fail closed. |

The client never retries, never follows a redirect, and never reads the body
beyond a small drain. `-auth-timeout` bounds one call, and it must stay well
under a client's patience: every HTTP negotiation round and every SSH command
pays it once.

Configuration is four flags, each with the usual `flagenv` fallback:
`-auth-url` (`AUTH_URL`), `-auth-mode` (`AUTH_MODE`), `-auth-token`
(`AUTH_TOKEN`), and `-auth-timeout` (`AUTH_TIMEOUT`).

Two consequences are worth naming:

- The endpoint sees every credential, including HTTP Basic passwords and SSH
  public keys. Run it on a trusted network, and keep it on HTTPS: `New`
  refuses plain HTTP for any host that is not loopback.
- `Admin` is no longer granted to everyone once `-auth-url` is set. The
  webhook settings routes and `objgit-webhook-set` ask the endpoint like any
  other operation, so an ACL that omits `admin` closes the secret leak the
  `AllowAnonymous` TODO describes.

A failed call is counted twice: `objgit_auth_requests_total{decision="deny"}`
records the decision, and
`objgit_auth_remote_failures_total{reason}` separates "the endpoint said no"
(`status`) from "we could not ask" (`transport`, `timeout`, `canceled`,
`encode`, `request`). Alert on the second series: it means authorization is
failing closed for reasons the endpoint never saw.

## The local credential store (`internal/basicauth`)

`basicauth.Store` is the third implementation, and the one that needs no
external service. It authorizes HTTP Basic against a JSON file chosen by
`-auth-credentials` (`AUTH_CREDENTIALS`):

- Users carry a bcrypt hash. `bcrypt.CompareHashAndPassword` is the check, and
  an unknown login pays a dummy compare at the same cost so the response time
  does not disclose which logins exist.
- Tokens carry the SHA-256 of the secret, never the secret. A presented
  password is hashed once and matched in a map, which is why the token path is
  constant-time in the sense that matters: a near miss is indistinguishable
  from a token that is not configured.
- Grants are `read`/`write` repository patterns plus `admin`. `"*"` alone
  means every repository; everything else is `path.Match` on `org/name`.
- A bearer token (`Authorization: Bearer`) is the same secret in a different
  envelope, so it takes the same lookup.
- The token path runs before the password path and accepts any username. That
  is what makes `https://x-access-token:<token>@host`, `https://<login>:<token>@host`,
  and `https://<token>@host` all work, matching GitHub's HTTP behavior.

The package maps outcomes to the decisions the transports already render:
a missing, unknown, or wrong secret is `Unauthenticated` (HTTP challenges
again), an expired token is `Unauthenticated`, and a known identity without
the required grant is `Deny` (403, so git-lfs does not loop on a password
prompt). A public key is `Unauthenticated` because this store has no keys to
check.

## Combining them: `auth.Chain`

`auth.Chain` tries its authorizers in order and returns the first decision
that is not `Unauthenticated`. That value is the only one that means "cannot
decide", so it is the only one that falls through.

`buildAuthorizer` in `main.go` builds the chain from the two flags: neither
gives `AllowAnonymous`, one alone is the whole authorizer, and both give
`basicauth` followed by `httpauthz`. With `-auth-mode=relay` the split is
natural: the file answers for the passwords it holds, and every SSH key and
unknown login falls through to a Basic endpoint.

The order makes a local `Deny` final, so a user who exists locally without the
repository grant is not overruled by a remote service that has never heard of
them.


