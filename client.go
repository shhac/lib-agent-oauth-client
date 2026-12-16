package oauthclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// The failure modes a caller acts on differently.
var (
	// ErrDenied: the person declined the authorization request.
	ErrDenied = errors.New("authorization denied")
	// ErrCodeExpired: the user code was not entered before it expired.
	ErrCodeExpired = errors.New("device code expired")
	// ErrRefreshRejected: the refresh token is no longer accepted, so only a
	// fresh interactive login will do.
	ErrRefreshRejected = errors.New("refresh token rejected")
	// ErrGrantUnsupported: the provider does not advertise the grant asked for.
	ErrGrantUnsupported = errors.New("grant not supported by the identity provider")
)

// Client talks to identity providers.
//
// HTTP, Now and Sleep are injected rather than reached for directly so a test
// can point the client at an httptest server (which needs that server's own
// client for its certificate) and drive polling without spending real seconds.
// The zero value is ready to use.
type Client struct {
	HTTP  *http.Client
	Now   func() time.Time
	Sleep func(time.Duration)
}

func (c *Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) sleep(d time.Duration) {
	if c.Sleep != nil {
		c.Sleep(d)
		return
	}
	time.Sleep(d)
}

// Error is an OAuth 2.0 error response. The code is what a caller branches on;
// the description is what a person reads.
type Error struct {
	Code        string
	Description string
}

func (e *Error) Error() string {
	if e.Description == "" {
		return e.Code
	}
	return e.Code + ": " + e.Description
}

func (c *Client) postForm(ctx context.Context, endpoint string, form url.Values, out any) error {
	req, err := http.NewRequestWithContext(
		ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return fmt.Errorf("building the request to %q: %w", endpoint, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	return c.send(c.withoutRedirects(), req, out)
}

// ErrRedirected: an endpoint that takes credentials answered with a redirect.
var ErrRedirected = errors.New("the identity provider redirected a request that carries credentials")

// withoutRedirects is the HTTP client for requests whose body is a secret.
// net/http replays the body of a POST on a 307 or 308, so following one would
// hand a refresh token, a device code or an authorization code to whatever
// host the redirect names.
func (c *Client) withoutRedirects() *http.Client {
	strict := *c.httpClient()
	strict.CheckRedirect = func(*http.Request, []*http.Request) error { return ErrRedirected }
	return &strict
}

// do sends the request and decodes the response, turning an OAuth error
// response into an *Error whichever status code carries it — providers use both
// 400 and 200 for authorization_pending in practice. A nil out accepts any
// successful body, for endpoints such as revocation that return none.
func (c *Client) do(req *http.Request, out any) error {
	return c.send(c.httpClient(), req, out)
}

func (c *Client) send(client *http.Client, req *http.Request, out any) error {
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	// Bounded so a misconfigured endpoint returning something enormous cannot
	// be read into memory in full.
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("reading the response from %q: %w", req.URL, err)
	}

	var oauthErr struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.Unmarshal(body, &oauthErr); err == nil && oauthErr.Error != "" {
		return &Error{Code: oauthErr.Error, Description: oauthErr.ErrorDescription}
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%s returned %s", req.URL, resp.Status)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("decoding the response from %q: %w", req.URL, err)
	}
	return nil
}
