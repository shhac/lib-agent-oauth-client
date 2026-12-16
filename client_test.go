package oauthclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shhac/lib-agent-oauth-client/oauthclienttest"
)

func TestCredentialsAreNotReplayedToARedirect(t *testing.T) {
	var leaked atomic.Int32
	elsewhere := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { leaked.Add(1) }))
	t.Cleanup(elsewhere.Close)

	idp := oauthclienttest.New(t)
	provider := configuredProvider(idp)
	idp.RedirectTokenTo = elsewhere.URL + "/token"
	// One client that trusts both servers, so only the redirect policy stands
	// between the refresh token and the second host.
	trusting := idp.Client()
	trusting.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = true
	c := &Client{HTTP: trusting}

	_, err := c.Refresh(context.Background(), provider, "cli", "r")
	if !errors.Is(err, ErrRedirected) {
		t.Fatalf("Refresh = %v, want ErrRedirected", err)
	}
	if leaked.Load() != 0 {
		t.Error("the refresh request was replayed to the redirect target")
	}
	if trusting.CheckRedirect != nil {
		t.Error("the caller's HTTP client was modified")
	}
}

// A zero Client is usable: the seams exist for tests, not as required
// configuration.
func TestZeroClientHasWorkingDefaults(t *testing.T) {
	var client Client
	if client.httpClient() != http.DefaultClient {
		t.Error("httpClient() did not fall back to http.DefaultClient")
	}
	if client.now().IsZero() {
		t.Error("now() returned the zero time")
	}
	// Proves sleep() is wired to the real one without waiting on it.
	start := time.Now()
	client.sleep(time.Millisecond)
	if time.Since(start) < time.Millisecond {
		t.Error("sleep() did not sleep")
	}
}

func TestOAuthErrorMessage(t *testing.T) {
	withDescription := &Error{Code: "invalid_grant", Description: "token is expired"}
	if got := withDescription.Error(); got != "invalid_grant: token is expired" {
		t.Errorf("Error() = %q", got)
	}
	bare := &Error{Code: "slow_down"}
	if got := bare.Error(); got != "slow_down" {
		t.Errorf("Error() = %q", got)
	}
}

func TestNonJSONResponseIsReported(t *testing.T) {
	client, provider := serving(t, "", "<html>gateway error</html>", http.StatusOK)
	_, err := client.Refresh(context.Background(), provider, "client-1", "r0")
	if err == nil {
		t.Fatal("a non-JSON response was accepted")
	}
	if !strings.Contains(err.Error(), "decoding") {
		t.Errorf("error = %q, want it to say the response could not be decoded", err)
	}
}

// A failing status with no OAuth error body still has to surface, rather than
// being decoded into a zero-valued success.
func TestFailingStatusWithoutAnOAuthBodyIsReported(t *testing.T) {
	client, provider := serving(t, "", `{}`, http.StatusInternalServerError)
	_, err := client.Refresh(context.Background(), provider, "client-1", "r0")
	if err == nil {
		t.Fatal("a 500 was accepted")
	}
	if !strings.Contains(err.Error(), "500") {
		t.Errorf("error = %q, want it to carry the status", err)
	}
}

// Providers differ on the status carrying authorization_pending; the client
// must read the OAuth error whichever it is.
func TestOAuthErrorIsReadFromA200(t *testing.T) {
	client, provider := serving(t, "", `{"error":"access_denied"}`, http.StatusOK)
	auth := DeviceAuth{DeviceCode: "d", Interval: time.Second, ExpiresAt: client.now().Add(time.Minute)}
	if _, err := client.PollForToken(context.Background(), provider, "client-1", auth); !errors.Is(err, ErrDenied) {
		t.Errorf("error = %v, want ErrDenied", err)
	}
}

// A Provider written by hand never passed through discovery's checks, so the
// request itself has to refuse a plain-http endpoint.
func TestCredentialRequestsNeedASecureEndpoint(t *testing.T) {
	var hits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(plain.Close)
	c := &Client{HTTP: plain.Client()}
	insecure := Provider{
		Issuer:                      "https://idp.example",
		AuthorizationEndpoint:       "http://idp.example/authorize",
		TokenEndpoint:               "http://idp.example/token",
		DeviceAuthorizationEndpoint: "http://idp.example/device",
	}
	ctx := context.Background()

	if _, err := c.StartDeviceAuth(ctx, insecure, "cli", nil); err == nil || !strings.Contains(err.Error(), "must be an https URL") {
		t.Errorf("StartDeviceAuth = %v", err)
	}
	if _, err := c.Refresh(ctx, insecure, "cli", "r"); err == nil || !strings.Contains(err.Error(), "must be an https URL") {
		t.Errorf("Refresh = %v", err)
	}
	req, err := insecure.NewAuthCodeRequest("cli", "http://127.0.0.1:5000/callback", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := insecure.AuthorizeURL(req); err == nil || !strings.Contains(err.Error(), "must be an https URL") {
		t.Errorf("AuthorizeURL = %v", err)
	}
	if hits.Load() != 0 {
		t.Error("a request was made")
	}
}
