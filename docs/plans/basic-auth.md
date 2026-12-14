---
title: "Plan: local HTTP Basic credentials and personal access tokens"
---

# Plan: local HTTP Basic credentials and personal access tokens

## Context

`-auth-url` (see [http-authz.md](http-authz.md)) delegates every decision to an
external service. That is the right shape for an organization with an existing
identity provider, and the wrong shape for a deployment that just wants a
password and a token in a file.

The seam already accepts an HTTP Basic credential and already renders the
three decisions the way git and git-lfs expect. What is missing is an
implementation that can verify a password and a token without an external
dependency, and a way to run it beside the endpoint.

## Decisions

- **A third package, `internal/basicauth`.** It reads one JSON file, validates
  it eagerly, and keeps an immutable in-memory snapshot. Like `httpauthz`, it
  imports only `internal/auth` and `x/crypto/bcrypt`, so the transports stay
  untouched.
- **bcrypt for passwords, SHA-256 for tokens.** A password hash is slow on
  purpose; a token is a high-entropy secret, so a single SHA-256 plus a map
  lookup is the right cost. The file carries only hashes, so leaking it does
  not leak usable credentials.
- **An unknown login pays a dummy bcrypt compare.** Without it, "no such user"
  answers in microseconds and "wrong password" in tens of milliseconds, which
  is a user-enumeration oracle.
- **Tokens are checked before passwords, and any username is accepted.** This
  is what makes `x-access-token`, `oauth2`, `git`, the owner login, and the
  token-as-username URL all work. GitHub behaves the same way, and git users
  copy that habit.
- **Grants are per-repository patterns plus `admin`.** `"*"` is a whole-fleet
  grant; everything else is `path.Match` on the canonical `org/name`. A user
  with no patterns has no access, which is the safe default.
- **Decision mapping matches the transports.** Missing/unknown/wrong/expired
  is `Unauthenticated` so HTTP challenges and git asks again; a known identity
  without the grant is `Deny` so git-lfs gets its 403 and stops asking for a
  password. A public key is `Unauthenticated` because this store has none.
- **`auth.Chain` for the two together.** `Unauthenticated` is already the
  "cannot decide" value, so the chain is six lines: first non-unauthenticated
  wins. Local first means a local `Deny` is final.
- **One flag is the switch.** `-auth-credentials` (`AUTH_CREDENTIALS`) with no
  URL is the local store alone; both flags chain `basicauth` then `httpauthz`.
  `-allow-push` stays valid only while neither is set.

## Where the changes go

| Path                                  | Change                                                        |
| ------------------------------------- | ------------------------------------------------------------- |
| `internal/basicauth/basicauth.go`     | `File`, `Store`, `Load`, `Authorize`, `HashToken`, patterns.   |
| `internal/auth/auth.go`               | `Chain`, with the fall-through rule documented on the type.    |
| `cmd/objgitd/main.go`                 | `-auth-credentials`, `authOptions`, `buildAuthorizer` chaining. |
| `internal/basicauth/basicauth_test.go` | Decisions, load validation, pattern matching, `HashToken`.    |
| `internal/auth/auth_test.go`          | `Chain` fall-through and stop-at-first-decider.               |
| `cmd/objgitd/main_test.go`            | Which authorizer each flag combination selects.               |
| `cmd/objgitd/basicauth_test.go`       | Real git: password clone/push, wrong password challenge, token flows, scope 403. |

## Verification

```sh
go build ./...
go test ./internal/basicauth/ ./internal/auth/ ./internal/httpauthz/
go test -run 'TestBuildAuthorizer|TestHTTPBasic|TestHTTPToken' ./cmd/objgitd/
```

The integration tests seed a repository through a permissive daemon and then
serve it with a credentials file, so they exercise the real HTTP transport,
`r.BasicAuth()`, the challenge rendering, and a real git client. The token
test pushes one branch per subtest because the subtests share a repository.

## Follow-ups

- Live reload on `SIGHUP`, or a bucket object instead of a file, so a token
  can be rotated without a restart.
- Token creation and revocation over the admin API, which would also remove
  the `HashToken` step from the operator's hands.
- SSH key grants in the same file, which needs a key parser before
  `basicauth` can stop returning `Unauthenticated` for `auth.PublicKey`.
