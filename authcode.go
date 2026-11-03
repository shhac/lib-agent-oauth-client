package oauthclient

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// PKCE is a proof key for one authorization (RFC 7636): the verifier stays in
// this process, the challenge goes in the authorize URL, and only the holder of
// the verifier can redeem the code the redirect carries.
type PKCE struct {
	Verifier  string
	Challenge string
}

// NewPKCE makes a fresh S256 proof key. The plain method is never offered: it
// protects nothing if the authorize URL is observed.
func NewPKCE() (PKCE, error) {
	verifier, err := randomToken()
	if err != nil {
		return PKCE{}, err
	}
	return PKCEFromVerifier(verifier), nil
}

// PKCEFromVerifier derives the S256 challenge for a known verifier.
func PKCEFromVerifier(verifier string) PKCE {
	sum := sha256.Sum256([]byte(verifier))
	return PKCE{Verifier: verifier, Challenge: base64.RawURLEncoding.EncodeToString(sum[:])}
}

// NewState makes an unguessable state value, which binds the redirect that
// comes back to the authorization this process started.
func NewState() (string, error) { return randomToken() }

// randomToken is 32 bytes of entropy, base64url: 43 characters, inside PKCE's
// 43–128 verifier range and comfortably unguessable as a state.
func randomToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generating a random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// AuthCodeRequest is one authorization code login: everything the authorize
// URL carries, and everything the code exchange must repeat.
type AuthCodeRequest struct {
	// Issuer is the provider the login was started against. A redirect that
	// names a different one (RFC 9207 iss) is refused.
	Issuer      string
	ClientID    string
	RedirectURI string
	Scopes      []string
	State       string
	PKCE        PKCE
	// Extra is added to the authorize URL as-is, for provider parameters such
	// as prompt or login_hint. It cannot override the parameters above.
	Extra url.Values
}

// NewAuthCodeRequest starts a login against p with a fresh state and proof
// key.
func (p Provider) NewAuthCodeRequest(clientID, redirectURI string, scopes []string) (AuthCodeRequest, error) {
	state, err := NewState()
	if err != nil {
		return AuthCodeRequest{}, err
	}
	pkce, err := NewPKCE()
	if err != nil {
		return AuthCodeRequest{}, err
	}
	return AuthCodeRequest{
		Issuer: p.Issuer, ClientID: clientID, RedirectURI: redirectURI, Scopes: scopes,
		State: state, PKCE: pkce,
	}, nil
}

// AuthorizeURL is where the person's browser goes to log in.
func (p Provider) AuthorizeURL(req AuthCodeRequest) (string, error) {
	if !p.SupportsAuthCode() {
		return "", fmt.Errorf(
			"identity provider %q does not advertise the authorization code grant with S256 PKCE: %w",
			p.Issuer, ErrGrantUnsupported)
	}
	if req.ClientID == "" || req.RedirectURI == "" || req.State == "" || req.PKCE.Challenge == "" {
		return "", errors.New("an authorization request needs a client ID, redirect URI, state and PKCE challenge")
	}

	endpoint, err := url.Parse(p.AuthorizationEndpoint)
	if err != nil {
		return "", fmt.Errorf("parsing the authorization endpoint %q: %w", p.AuthorizationEndpoint, err)
	}
	query := endpoint.Query()
	for key, values := range req.Extra {
		for _, v := range values {
			query.Add(key, v)
		}
	}
	query.Set("response_type", "code")
	query.Set("client_id", req.ClientID)
	query.Set("redirect_uri", req.RedirectURI)
	query.Set("state", req.State)
	query.Set("code_challenge", req.PKCE.Challenge)
	query.Set("code_challenge_method", "S256")
	if len(req.Scopes) > 0 {
		query.Set("scope", strings.Join(req.Scopes, " "))
	} else {
		query.Del("scope")
	}
	endpoint.RawQuery = query.Encode()
	return endpoint.String(), nil
}

// ExchangeCode redeems the code a redirect carried, proving with the verifier
// that this process started the authorization.
func (c *Client) ExchangeCode(
	ctx context.Context, p Provider, req AuthCodeRequest, code string,
) (Token, error) {
	if code == "" {
		return Token{}, errors.New("no authorization code to exchange")
	}
	token, err := c.exchange(ctx, p, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {req.RedirectURI},
		"client_id":     {req.ClientID},
		"code_verifier": {req.PKCE.Verifier},
	})
	if err != nil {
		return Token{}, fmt.Errorf("exchanging the authorization code: %w", err)
	}
	return token, nil
}
