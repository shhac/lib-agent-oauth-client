package oauthclient

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrSessionExpired: the session can no longer be renewed without a person —
// there is no refresh token, or the provider rejected it. The caller's answer
// is "log in again", never a prompt of its own.
var ErrSessionExpired = errors.New("session expired")

// Session is what a completed login leaves behind, and all a refresh needs.
//
// Issuer and ClientID are recorded because a refresh needs both, and taking
// them from the session rather than from current config means a hand-edited
// config cannot redirect a stored refresh token to another provider.
//
// The JSON shape is stable: callers persist it, and some embed it in a larger
// record of their own.
type Session struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
	Issuer       string    `json:"issuer"`
	ClientID     string    `json:"client_id"`
	// TokenEndpoint is where a refresh goes when the provider was configured
	// by hand. Empty means discover it from Issuer.
	TokenEndpoint string `json:"token_endpoint,omitempty"`
}

// NewSession records the token of a login against p.
//
// A session from a provider the caller configured by hand carries that
// provider's token endpoint, because there is no discovery document to read it
// from again. A session from a discovered provider does not: its issuer is
// asked afresh at each refresh, so an endpoint the issuer moves is followed.
func (p Provider) NewSession(clientID string, token Token) Session {
	s := Session{
		AccessToken:  token.AccessToken,
		RefreshToken: token.RefreshToken,
		ExpiresAt:    token.ExpiresAt,
		Issuer:       p.Issuer,
		ClientID:     clientID,
	}
	if !p.discovered {
		s.TokenEndpoint = p.TokenEndpoint
	}
	return s
}

// DefaultLeeway is how long before expiry an access token is treated as spent.
//
// Without it a token that passes the check can still expire between being
// handed out and the server reading it, which surfaces as an authentication
// failure with nothing to act on.
const DefaultLeeway = time.Minute

// Usable reports whether the access token can still be presented at now,
// leaving leeway for the request it is about to be used on.
//
// A session with no expiry is usable: the provider gave none, so the resource
// server is the authority and its rejection is what ends the session.
func (s Session) Usable(now time.Time, leeway time.Duration) bool {
	if s.AccessToken == "" {
		return false
	}
	if s.ExpiresAt.IsZero() {
		return true
	}
	return now.Add(leeway).Before(s.ExpiresAt)
}

// Renew refreshes a session against the provider that issued it.
//
// It fails with ErrSessionExpired when only a fresh login will do. Any other
// error is a failure to reach or understand the provider, which is worth
// retrying and should not be reported as "log in again".
func (c *Client) Renew(ctx context.Context, s Session) (Session, error) {
	if s.RefreshToken == "" {
		return Session{}, fmt.Errorf("%w: no refresh token was issued", ErrSessionExpired)
	}
	endpoint, err := c.refreshEndpoint(ctx, s)
	if err != nil {
		return Session{}, err
	}
	token, err := c.refreshAt(ctx, endpoint, s.ClientID, s.RefreshToken)
	if errors.Is(err, ErrRefreshRejected) {
		return Session{}, fmt.Errorf("%w: %w", ErrSessionExpired, err)
	}
	if err != nil {
		return Session{}, err
	}

	renewed := s
	renewed.AccessToken = token.AccessToken
	renewed.ExpiresAt = token.ExpiresAt
	// A provider that returns no new refresh token is saying the old one still
	// stands; dropping it here would end the session at the next refresh.
	if token.RefreshToken != "" {
		renewed.RefreshToken = token.RefreshToken
	}
	return renewed, nil
}

// refreshEndpoint is where a session's refresh token may be sent: the
// endpoint the session was pinned to at login, or else whatever its issuer
// publishes now.
func (c *Client) refreshEndpoint(ctx context.Context, s Session) (string, error) {
	if s.TokenEndpoint != "" {
		return s.TokenEndpoint, nil
	}
	provider, err := c.Discover(ctx, s.Issuer)
	return provider.TokenEndpoint, err
}
