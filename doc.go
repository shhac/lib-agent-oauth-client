// Package oauthclient logs a CLI in to an OAuth 2.0 / OpenID Connect identity
// provider and keeps that session usable across invocations.
//
// It is the client side of the agent-* family's OAuth: lib-agent-oauth-server
// answers "who is calling me?", this package answers "how do I get a token to
// call someone else?". The two share no code.
//
// Three layers, each usable without the next:
//
//   - Protocol: [Client.Discover], the device authorization grant
//     ([Client.StartDeviceAuth], [Client.PollForToken]), the authorization
//     code grant with PKCE ([Provider.AuthorizeURL], [Client.ExchangeCode],
//     with a loopback redirect listener from [Listen]), and [Client.Refresh].
//   - Session: [Session] is what a login leaves behind, and [Client.Renew]
//     refreshes one. [Provider.NewSession] makes it: for a provider written
//     out by hand, which has no discovery document to consult again, the
//     session carries the token endpoint.
//   - Persistence: a [Store] keeps a session between processes
//     ([KeyringStore], [FileStore]), and [TokenSource] hands out a current
//     access token, refreshing under a cross-process lock so concurrent
//     invocations do not race a rotating refresh token. Logins and logouts
//     take the same lock ([TokenSource.Save], [TokenSource.Delete],
//     [TokenSource.Locked]).
//
// Logging in is always an explicit act. Nothing here prompts: a session that
// cannot be renewed without a person is reported as [ErrSessionExpired] or
// [ErrNoSession], for the caller to turn into "run <tool> login".
//
// Public clients only: no client secret is ever sent.
package oauthclient
