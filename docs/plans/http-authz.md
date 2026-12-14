---
title: "Plan: authorization against a remote HTTP endpoint"
---

# Plan: authorization against a remote HTTP endpoint

## Context

Every transport already funnels through one interface
(`internal/auth.Authorizer`), but the only implementation is
`AllowAnonymous`. It allows reads and `Admin` for everyone, and writes only
under `-allow-push`. `Admin` exposes each repository's webhook signing secret,
and there is no way to plug in a user store without changing code.

The seam was built for exactly this: `Request` carries the repository,
operation, transport, and the credential; `Decision` carries allow, deny, or
"authenticate". A deployment should therefore be able to choose a real
authorizer without a transport knowing.

## Decisions

- **A separate package, `internal/httpauthz`.** It implements
  `auth.Authorizer`, imports only `internal/auth`, `internal/metrics`, and
  `x/crypto/ssh`, and stays out of `internal/auth` so the seam keeps no HTTP
  client of its own.
- **Two modes, because the endpoint's job differs.** `relay` forwards the
  client's own `Authorization` header, so the endpoint is any service that
  already speaks standard HTTP Basic or Bearer — no objgit-specific contract.
  `json` sends the credential in a body, for a policy endpoint. `relay` is the
  default because "authenticate with Basic, decide elsewhere" is the common
  request; `json` is what handles SSH keys and per-operation policy as data.
- **The response status is the decision, in both modes.** `2xx` allows, `401`
  is `Unauthenticated`, `403` is `Deny`, and every other status or a transport
  error is `Deny`.
- **The question travels as headers too.** `X-Objgit-Repo`,
  `X-Objgit-Operation`, and `X-Objgit-Transport` are set in both modes, so a
  relay-mode endpoint can enforce per-repository policy without parsing
  anything.
- **Relay forwards the client's headers, not just the credential.** Relaying
  only `Authorization` made the mode unusable behind an SSO gateway or a proxy,
  which decide from a cookie or `X-Forwarded-For`. `auth.Request.Header` carries
  them, a denylist removes hop-by-hop and framing headers plus the `X-Objgit-*`
  namespace, and `-auth-forward-headers` narrows the set further.
- **Fail closed.** A timeout, a refused connection, a 5xx, or a redirect all
  deny. `CheckRedirect` returns `http.ErrUseLastResponse`, so a misconfigured
  endpoint cannot bounce credentials elsewhere.
- **No proxy.** `transport.Proxy = nil`: the endpoint is inside the trust
  boundary, and an environment proxy would receive the client's password.
- **HTTPS, or plain HTTP only to loopback.** `New` refuses anything else at
  startup, the same posture as `internal/webhook`.
- **One flag is the switch.** `-auth-url` set means remote decisions;
  `-auth-token` and `-auth-timeout` configure the call. An empty URL keeps
  `AllowAnonymous{AllowWrite: *allowPush}`, so existing deployments are
  unchanged. `-allow-push` is ignored (and logged as ignored) once the URL is
  set.
- **No cache.** A smart-HTTP clone authorizes on `info/refs` and each
  negotiation round; an SSH command once. Caching would blur revocation, and
  the endpoint is expected to be local. The latency is visible in
  `objgit_auth_request_duration_seconds`.
- **One new metric, `objgit_auth_remote_failures_total{reason}`.** The
  decision counters already cover allow/deny; this separates "the endpoint
  said no" (`status`) from "we could not ask" (`transport`, `timeout`,
  `canceled`, `encode`, `request`), which is the series an operator alerts on.

## The wire contract

Relay mode, one call per decision:

```http
GET <auth-url>
Authorization: Basic <client credential, forwarded>
Cookie: <client cookie, forwarded by default>
User-Agent: <client user agent, forwarded by default>
X-Objgit-Repo: acme/widgets
X-Objgit-Operation: write
X-Objgit-Transport: http
X-Objgit-Service-Token: <auth-token>
```

JSON mode:

```json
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

Request headers: `Content-Type: application/json`,
`X-Objgit-Operation`, `X-Objgit-Transport`, and `Authorization: Bearer` when
a token is configured. The credential variants are `anonymous`, `basic`
(`username`, `password`), and `public-key` (`fingerprint`, `public_key`,
`key_type`).

Passwords are forwarded because transports cannot validate them; the endpoint
owns the user store. They are never logged, and the `url.Error` wrapper is
unwrapped before logging so a token in the endpoint's query string stays out
of the logs too.

## Where the changes go

| Path                                   | Change                                                     |
| -------------------------------------- | ---------------------------------------------------------- |
| `internal/httpauthz/httpauthz.go`      | `Client`, `Options`, `Mode`, `New`, `Authorize`, URL validation. |
| `internal/httpauthz/httpauthz_test.go` | Decision mapping, payload shape, fail-closed paths.        |
| `internal/metrics/metrics.go`          | `authRemoteFailures`, `ObserveAuthRemoteFailure`.          |
| `cmd/objgitd/main.go`                  | `-auth-*` flags, `buildAuthorizer`, daemon wiring.         |
| `cmd/objgitd/main_test.go`             | Flag-to-implementation selection.                          |
| `cmd/objgitd/httpauthz_test.go`        | End-to-end smart HTTP: deny a push, then allow it; a 401 becomes a challenge; a real git client through a relay endpoint. |

Transports are untouched: HTTP, SSH, LFS, the branch API, and the webhook
settings commands all keep calling `d.authorize`.

## Verification

```sh
go build ./...
go test ./internal/httpauthz/
go test -run TestSmartHTTPRemoteAuthorizer ./cmd/objgitd/
```

`TestSmartHTTPRemoteAuthorizer` seeds a repository through a permissive
daemon, serves it through a remote authorizer that denies writes, asserts the
push fails, flips the endpoint, and asserts the same process then accepts the
push. `TestSmartHTTPRemoteAuthorizerChallenges` asserts a `401` from the
endpoint reaches the client as `WWW-Authenticate: Basic`.
`TestSmartHTTPRelayBasic` does the same through a relay endpoint that compares
the forwarded `Authorization` header and applies `X-Objgit-Repo` policy.

The Kubernetes hook test and `internal/wasmbin` need the Git LFS `.wasm`
artifacts from `bin/`; they fail without `git lfs pull` and are unrelated.

## Follow-ups

- A positive cache with a short TTL, if endpoint latency shows up in clones.
- Bearer credentials from the client (not just the endpoint token), which
  needs a new `auth.Credential` case inside `internal/auth`.
- LFS over SSH mints no token today; a real deployment needs the
  `git-lfs-authenticate` response to carry one.
