# lib-agent-oauth-client

Logging an `agent-*` CLI in to an identity provider — JumpCloud, Okta, Entra,
any OpenID Connect issuer — and keeping that login usable for days, across
invocations, with no process left running.

A CLI is a fresh process every time, so the login has to live somewhere and
renew itself. This library is that piece: a person logs in once in a browser
(or with a device code), the session lands in the OS keyring, and every later
command gets a current access token, refreshing it silently until the refresh
token itself dies. Then the command fails with "log in again" — it never
prompts on its own.

It is the **client** side of the family's OAuth. Its sibling
[`lib-agent-oauth-server`](https://github.com/shhac/lib-agent-oauth-server)
answers "who is calling me?" (the authorization server behind `lib-agent-mcp`
and `agent-mcp-host`); this answers "how do I get a token to call someone
else?". They share no code. Which provider a connection logs in through is the
**tool's** config — agent-mcp-host never performs a tool's login.

## Usage

```go
import oauthclient "github.com/shhac/lib-agent-oauth-client"

c := &oauthclient.Client{}
provider, _ := c.Discover(ctx, "https://oauth.id.jumpcloud.com/")

// Login (an explicit command, at a terminal):
cb, _ := oauthclient.Listen(oauthclient.LoopbackConfig{Host: "127.0.0.1", Ports: []int{8765}})
req, _ := provider.NewAuthCodeRequest(clientID, cb.RedirectURI(), []string{"openid", "offline_access"})
authURL, _ := provider.AuthorizeURL(req)
fmt.Fprintln(os.Stderr, "Open:", authURL)
_ = oauthclient.OpenBrowser(authURL) // best-effort; the URL above always works
code, _ := cb.Wait(ctx, req, 5*time.Minute)
token, _ := c.ExchangeCode(ctx, provider, req, code)

store := oauthclient.KeyringStore{Keyring: keyring.New("app.example.agent-foo"), Account: "session:corp"}
_ = store.Save(oauthclient.NewSession(provider.Issuer, clientID, token))

// Every other command:
src := oauthclient.TokenSource{Store: store, Client: c, LockPath: lockPath}
accessToken, err := src.Token(ctx) // ErrSessionExpired / ErrNoSession → "run agent-foo login"
```

The device grant (`StartDeviceAuth` + `PollForToken`) is there too, for hosts
with no browser, when the provider offers it (JumpCloud does not; then
`CodeFromRedirectURL` takes a redirect URL the person pastes back).

## What it does for you

- **Discovery that checks the issuer** (OIDC Discovery §4.3) and refuses
  non-https endpoints outside loopback.
- **PKCE S256 only**, fresh state per login, RFC 9207 `iss` checked when sent.
- **A loopback listener that cannot be hijacked by a stray request**: only a
  redirect carrying this login's state can end the wait.
- **Locked refresh.** Providers that rotate refresh tokens accept each once;
  `TokenSource` refreshes under a cross-process flock and re-reads inside it,
  so twenty parallel commands make one refresh, not nineteen dead sessions.
- **Locked keyring is not "logged out".** `KeyringStore` reports
  `ErrStoreLocked` and never touches a locked store (no unlock prompts).
- **Bring your own storage.** A tool whose config already holds the
  credential implements the three-method `Store` and still gets the locked
  refresh.

## What it does not do

- Confidential clients: no client secret is ever sent. CLIs are public clients.
- Verify ID tokens: none are kept. The access token is for the resource server
  to validate.
- Prompt. Logging in is always the caller's explicit command.
- Windows refresh locking (flock is unix-only; the family ships darwin/linux).
  Windows Credential Manager also caps an entry at 2560 bytes.

`oauthclienttest` is a mock provider (discovery, device, authorize with PKCE,
token with rotation) for testing a CLI's login end to end.

Depends only on [`lib-agent-keyring`](https://github.com/shhac/lib-agent-keyring).

## Develop

```sh
GOWORK=off go test ./... -count=1 -race
GOWORK=off go vet ./...
GOWORK=off golangci-lint run ./...
```

## License

PolyForm Perimeter 1.0.0 — see [LICENSE](LICENSE).
