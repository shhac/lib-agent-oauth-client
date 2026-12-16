package oauthclient

import (
	"context"
	"errors"
	"net/url"
	"time"
)

// Token is a set of credentials from the provider.
type Token struct {
	AccessToken  string
	RefreshToken string
	ExpiresAt    time.Time
}

// Refresh exchanges a refresh token for a new access token.
//
// A provider that does not return a new refresh token is signalling that the
// old one still stands, so the caller keeps it.
func (c *Client) Refresh(
	ctx context.Context, p Provider, clientID, refreshToken string,
) (Token, error) {
	token, err := c.exchange(ctx, p, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {refreshToken},
		"client_id":     {clientID},
	})
	var oauthErr *Error
	if errors.As(err, &oauthErr) && oauthErr.Code == "invalid_grant" {
		return Token{}, ErrRefreshRejected
	}
	return token, err
}

func (c *Client) exchange(ctx context.Context, p Provider, form url.Values) (Token, error) {
	var body struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
	}
	// Discovery checks this for the endpoints it reads; a provider built by
	// hand, or pinned in a stored session, reaches the network only here.
	if err := requireSecure("token endpoint", p.TokenEndpoint); err != nil {
		return Token{}, err
	}
	if err := c.postForm(ctx, p.TokenEndpoint, form, &body); err != nil {
		return Token{}, err
	}
	if body.AccessToken == "" {
		return Token{}, errors.New("the identity provider returned no access token")
	}

	token := Token{AccessToken: body.AccessToken, RefreshToken: body.RefreshToken}
	if body.ExpiresIn > 0 {
		token.ExpiresAt = c.now().Add(time.Duration(body.ExpiresIn) * time.Second)
	}
	return token, nil
}
