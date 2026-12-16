package oauthclient

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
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

	// The person types their password into whatever this URL opens.
	if err := requireSecure("authorization endpoint", p.AuthorizationEndpoint); err != nil {
		return "", err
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
	token, err := c.exchange(ctx, p.TokenEndpoint, url.Values{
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

// CodeFromRedirectURL reads the code out of a redirect URL a person pasted
// back, for hosts where the browser cannot reach this process's loopback port
// (an SSH session, a container) and the provider offers no device grant. The
// same checks apply as to a live redirect.
func CodeFromRedirectURL(raw string, req AuthCodeRequest) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("reading the pasted redirect URL: %w", err)
	}
	q := parsed.Query()
	if !stateMatches(q, req.State) {
		return "", errors.New("the pasted redirect does not belong to this login; start the login again")
	}
	return redirectCode(q, req)
}

func stateMatches(q url.Values, state string) bool {
	return state != "" && subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) == 1
}

// redirectCode reads a redirect whose state has already been matched.
//
// A provider that names itself in the redirect (RFC 9207 iss) must name the
// issuer the login was started against: a mismatch is a code from somewhere
// else, the mix-up attack that parameter exists to stop.
func redirectCode(q url.Values, req AuthCodeRequest) (string, error) {
	if iss := q.Get("iss"); iss != "" && req.Issuer != "" && !sameIssuer(iss, req.Issuer) {
		return "", fmt.Errorf("the login redirect came from issuer %q, not %q", iss, req.Issuer)
	}
	if providerErr := q.Get("error"); providerErr != "" {
		oauthErr := &Error{Code: providerErr, Description: q.Get("error_description")}
		if providerErr == "access_denied" {
			return "", fmt.Errorf("%w: %w", ErrDenied, oauthErr)
		}
		return "", fmt.Errorf("the identity provider refused the login: %w", oauthErr)
	}
	code := q.Get("code")
	if code == "" {
		return "", errors.New("the login redirect carried no authorization code")
	}
	return code, nil
}
