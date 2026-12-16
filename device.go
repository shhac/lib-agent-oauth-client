package oauthclient

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// DeviceAuth is a started device authorization: what to show the person, and
// what to poll with.
type DeviceAuth struct {
	DeviceCode string
	// UserCode is the short code the person types.
	UserCode string
	// VerificationURI is where they type it. VerificationURIComplete, when the
	// provider supplies one, has the code already embedded.
	VerificationURI         string
	VerificationURIComplete string
	Interval                time.Duration
	ExpiresAt               time.Time
}

// StartDeviceAuth begins the device authorization grant (RFC 8628), returning
// the code to show the person.
func (c *Client) StartDeviceAuth(
	ctx context.Context, p Provider, clientID string, scopes []string,
) (DeviceAuth, error) {
	if !p.SupportsDevice() {
		return DeviceAuth{}, fmt.Errorf(
			"identity provider %q does not advertise the device authorization grant: %w",
			p.Issuer, ErrGrantUnsupported)
	}

	form := url.Values{"client_id": {clientID}}
	if len(scopes) > 0 {
		form.Set("scope", strings.Join(scopes, " "))
	}

	var body struct {
		DeviceCode              string `json:"device_code"`
		UserCode                string `json:"user_code"`
		VerificationURI         string `json:"verification_uri"`
		VerificationURIComplete string `json:"verification_uri_complete"`
		ExpiresIn               int    `json:"expires_in"`
		Interval                int    `json:"interval"`
	}
	if err := c.postForm(ctx, p.DeviceAuthorizationEndpoint, form, &body); err != nil {
		return DeviceAuth{}, fmt.Errorf("starting device authorization: %w", err)
	}
	if body.DeviceCode == "" || body.UserCode == "" || body.VerificationURI == "" {
		return DeviceAuth{}, errors.New(
			"the identity provider's device authorization response was missing a code or verification URL")
	}

	// RFC 8628 makes interval optional and says 5 seconds when absent.
	interval := time.Duration(body.Interval) * time.Second
	if interval <= 0 {
		interval = 5 * time.Second
	}
	expiresIn := time.Duration(body.ExpiresIn) * time.Second
	if expiresIn <= 0 {
		expiresIn = 10 * time.Minute
	}

	return DeviceAuth{
		DeviceCode:              body.DeviceCode,
		UserCode:                body.UserCode,
		VerificationURI:         body.VerificationURI,
		VerificationURIComplete: body.VerificationURIComplete,
		Interval:                interval,
		ExpiresAt:               c.now().Add(expiresIn),
	}, nil
}

// PollForToken waits for the person to finish authorizing.
//
// It honours the provider's interval and the slow_down response, and stops when
// the user code expires rather than polling a dead code forever.
func (c *Client) PollForToken(
	ctx context.Context, p Provider, clientID string, auth DeviceAuth,
) (Token, error) {
	interval := auth.Interval
	for {
		if !c.now().Before(auth.ExpiresAt) {
			return Token{}, ErrCodeExpired
		}
		c.sleep(interval)
		if err := ctx.Err(); err != nil {
			return Token{}, err
		}

		token, err := c.exchange(ctx, p.TokenEndpoint, url.Values{
			"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
			"device_code": {auth.DeviceCode},
			"client_id":   {clientID},
		})
		if err == nil {
			return token, nil
		}
		var oauthErr *Error
		if !errors.As(err, &oauthErr) {
			return Token{}, err
		}

		switch oauthErr.Code {
		case "authorization_pending":
			// Nothing has happened yet; keep waiting.
		case "slow_down":
			// The provider is asking for more room between polls, and RFC 8628
			// says to add five seconds each time it does.
			interval += 5 * time.Second
		case "access_denied":
			return Token{}, ErrDenied
		case "expired_token":
			return Token{}, ErrCodeExpired
		default:
			return Token{}, err
		}
	}
}
