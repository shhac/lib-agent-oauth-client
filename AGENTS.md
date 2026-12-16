# lib-agent-oauth-client

Client-side OAuth 2.0 / OpenID Connect for the `agent-*` family: a CLI logging
itself in to an identity provider and keeping that session refreshed across
invocations.

## What this is

- **Package `oauthclient`** at the module root; mock provider in
  `oauthclienttest`. Depends only on `lib-agent-keyring` and the stdlib. No
  cobra, MCP, or CLI code — the caller owns commands, flags, output and config.
- Three layers: protocol (`Client`, `Provider`, device + auth code/PKCE +
  loopback, refresh), session (`Session`, `Renew`), persistence (`Store`,
  `KeyringStore`, `FileStore`, `TokenSource`).
- Extracted from agent-mongo's `internal/oidc` (device flow, refresh) and
  agent-notion's `internal/oauth` (loopback callback, browser open).

## Rules

- **Never prompt.** A session that needs a person is `ErrSessionExpired` /
  `ErrNoSession`; the caller says "run <tool> login".
- **Public clients only.** No client secret is ever sent.
- **`Session`'s JSON shape is a compatibility promise** — callers persist it and
  embed it (agent-mongo adds `host`). Never add a custom `MarshalJSON` (a
  promoted method would drop the embedder's fields) and never rename a tag.
- **Server side lives elsewhere.** Authorization-server work (pairing, minting,
  validating) is `lib-agent-oauth-server`, not here.
- **`postForm` is the one door for a request that carries a credential.** It
  requires an https or loopback endpoint and refuses redirects. Never post a
  code or token any other way; only the discovery GET uses the caller's
  redirect policy.
- **A stored session is written only under the refresh lock**:
  `TokenSource.Locked`, or `Save` / `Delete` built on it.
- **One way to make a session**: `Provider.NewSession`. It pins the token
  endpoint unless the `Provider` came from `Discover`.
- **Tests sit beside what they test** (`device.go` → `device_test.go`); shared
  fixtures are in `helpers_test.go`; anything asserting flock behaviour is in
  a `_unix_test.go` file.
- Tokens never reach an error message, a log line or a page.

## Build, test, verify

```bash
GOCACHE=$(pwd)/.cache/go-build GOWORK=off go test ./... -count=1 -race
GOCACHE=$(pwd)/.cache/go-build GOWORK=off go vet ./...
GOWORK=off golangci-lint run ./...
```
