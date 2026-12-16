package oauthclient

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shhac/lib-agent-oauth-client/oauthclienttest"
)

// A provider that does not offer the device grant is still discovered — it may
// offer the authorization code grant, as JumpCloud does — but asking it for a
// device code is reported as such, rather than failing on an empty endpoint.
func TestDeviceAuthRejectsAProviderWithoutTheDeviceGrant(t *testing.T) {
	idp := oauthclienttest.New(t)
	idp.OmitDeviceEndpoint = true
	client, _ := testClient(t, idp, time.Now())

	provider := discover(t, client, idp)
	if provider.SupportsDevice() || !provider.SupportsAuthCode() {
		t.Fatalf("SupportsDevice = %v, SupportsAuthCode = %v", provider.SupportsDevice(), provider.SupportsAuthCode())
	}
	_, err := client.StartDeviceAuth(context.Background(), provider, "client", nil)
	if !errors.Is(err, ErrGrantUnsupported) {
		t.Fatalf("err = %v, want ErrGrantUnsupported", err)
	}
	if !strings.Contains(err.Error(), "device authorization grant") {
		t.Errorf("error = %q, want it to name what is missing", err)
	}
}

func TestStartDeviceAuth(t *testing.T) {
	idp := oauthclienttest.New(t)
	client, _ := testClient(t, idp, frozen)

	provider := discover(t, client, idp)
	auth, err := client.StartDeviceAuth(context.Background(), provider, "client-1", []string{"openid", "offline_access"})
	if err != nil {
		t.Fatalf("StartDeviceAuth: %v", err)
	}

	if auth.UserCode != "WDJB-MJHT" {
		t.Errorf("UserCode = %q", auth.UserCode)
	}
	if auth.VerificationURIComplete == "" {
		t.Error("VerificationURIComplete was dropped; it is the link a person can just open")
	}
	if auth.Interval != 5*time.Second {
		t.Errorf("Interval = %s, want the provider's 5s", auth.Interval)
	}
	if want := frozen.Add(10 * time.Minute); !auth.ExpiresAt.Equal(want) {
		t.Errorf("ExpiresAt = %s, want %s", auth.ExpiresAt, want)
	}
	if got := idp.DeviceForm.Get("scope"); got != "openid offline_access" {
		t.Errorf("scope = %q, want the scopes space-joined", got)
	}
	if got := idp.DeviceForm.Get("client_id"); got != "client-1" {
		t.Errorf("client_id = %q", got)
	}
}

func TestPollForTokenWaitsOutAuthorizationPending(t *testing.T) {
	idp := oauthclienttest.New(t)
	idp.PendingPolls = 2
	client, slept := testClient(t, idp, frozen)

	token := pollToken(t, client, idp)
	if token.AccessToken == "" {
		t.Fatal("no access token")
	}
	if idp.Polls != 3 {
		t.Errorf("polls = %d, want 3 (two pending, then the token)", idp.Polls)
	}
	for _, d := range *slept {
		if d != 5*time.Second {
			t.Errorf("slept %s between polls, want the provider's 5s interval", d)
		}
	}
}

// RFC 8628 says add five seconds to the interval each time the provider asks
// the client to slow down.
func TestPollForTokenBacksOffOnSlowDown(t *testing.T) {
	idp := oauthclienttest.New(t)
	idp.SlowDownPolls = 2
	client, slept := testClient(t, idp, frozen)

	pollToken(t, client, idp)

	want := []time.Duration{5 * time.Second, 10 * time.Second, 15 * time.Second}
	if len(*slept) != len(want) {
		t.Fatalf("slept %v, want %v", *slept, want)
	}
	for i, d := range want {
		if (*slept)[i] != d {
			t.Errorf("sleep %d = %s, want %s", i, (*slept)[i], d)
		}
	}
}

func TestPollForTokenReportsDenial(t *testing.T) {
	idp := oauthclienttest.New(t)
	idp.TokenError = "access_denied"
	client, _ := testClient(t, idp, frozen)

	_, err := pollTokenErr(t, client, idp)
	if !errors.Is(err, ErrDenied) {
		t.Errorf("error = %v, want ErrDenied", err)
	}
}

func TestPollForTokenReportsAnExpiredCode(t *testing.T) {
	idp := oauthclienttest.New(t)
	idp.TokenError = "expired_token"
	client, _ := testClient(t, idp, frozen)

	_, err := pollTokenErr(t, client, idp)
	if !errors.Is(err, ErrCodeExpired) {
		t.Errorf("error = %v, want ErrCodeExpired", err)
	}
}

// Polling stops when the code's own lifetime runs out, rather than hammering a
// dead code until something else gives up.
func TestPollForTokenStopsWhenTheCodeExpires(t *testing.T) {
	idp := oauthclienttest.New(t)
	idp.PendingPolls = 1000

	var slept []time.Duration
	clock := frozen
	client := &Client{
		HTTP: idp.Client(),
		Now:  func() time.Time { return clock },
		// Advancing the clock as the client sleeps is what makes the code
		// expire without the test taking ten real minutes.
		Sleep: func(d time.Duration) { slept = append(slept, d); clock = clock.Add(d) },
	}

	_, err := pollTokenErr(t, client, idp)
	if !errors.Is(err, ErrCodeExpired) {
		t.Fatalf("error = %v, want ErrCodeExpired", err)
	}
	if idp.Polls > 130 {
		t.Errorf("polled %d times; the client should stop at the code's expiry", idp.Polls)
	}
}

func TestPollForTokenHonoursContextCancellation(t *testing.T) {
	idp := oauthclienttest.New(t)
	idp.PendingPolls = 1000
	client, _ := testClient(t, idp, frozen)

	ctx, cancel := context.WithCancel(context.Background())
	provider, auth := startAuth(t, client, idp)
	cancel()

	if _, err := client.PollForToken(ctx, provider, "client-1", auth); !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want context.Canceled", err)
	}
}

func startAuth(t *testing.T, client *Client, idp *oauthclienttest.IDP) (Provider, DeviceAuth) {
	t.Helper()
	provider := discover(t, client, idp)
	auth, err := client.StartDeviceAuth(context.Background(), provider, "client-1", nil)
	if err != nil {
		t.Fatalf("StartDeviceAuth: %v", err)
	}
	return provider, auth
}

func pollToken(t *testing.T, client *Client, idp *oauthclienttest.IDP) Token {
	t.Helper()
	token, err := pollTokenErr(t, client, idp)
	if err != nil {
		t.Fatalf("PollForToken: %v", err)
	}
	return token
}

func pollTokenErr(t *testing.T, client *Client, idp *oauthclienttest.IDP) (Token, error) {
	t.Helper()
	provider, auth := startAuth(t, client, idp)
	return client.PollForToken(context.Background(), provider, "client-1", auth)
}

func TestStartDeviceAuthRejectsAnIncompleteResponse(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"no device code", `{"user_code":"A","verification_uri":"https://idp/activate"}`},
		{"no user code", `{"device_code":"d","verification_uri":"https://idp/activate"}`},
		{"no verification uri", `{"device_code":"d","user_code":"A"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, provider := serving(t, tt.body, "", http.StatusOK)
			_, err := client.StartDeviceAuth(context.Background(), provider, "client-1", nil)
			if err == nil {
				t.Fatal("an incomplete device authorization response was accepted")
			}
			if !strings.Contains(err.Error(), "code or verification URL") {
				t.Errorf("error = %q, want it to name what was missing", err)
			}
		})
	}
}

// RFC 8628 makes both optional, and a provider that omits them must not produce
// a zero interval (a hot poll loop) or an already-expired code.
func TestStartDeviceAuthDefaultsIntervalAndExpiry(t *testing.T) {
	body := `{"device_code":"d","user_code":"A","verification_uri":"https://idp/activate"}`
	client, provider := serving(t, body, "", http.StatusOK)

	auth, err := client.StartDeviceAuth(context.Background(), provider, "client-1", nil)
	if err != nil {
		t.Fatalf("StartDeviceAuth: %v", err)
	}
	if auth.Interval != 5*time.Second {
		t.Errorf("Interval = %s, want the RFC's 5s default", auth.Interval)
	}
	if want := client.now().Add(10 * time.Minute); !auth.ExpiresAt.Equal(want) {
		t.Errorf("ExpiresAt = %s, want a default lifetime", auth.ExpiresAt)
	}
}

// An unrecognised OAuth error stops the loop rather than being treated as
// "keep waiting".
func TestUnknownOAuthErrorStopsPolling(t *testing.T) {
	client, provider := serving(t, "", `{"error":"invalid_client","error_description":"unknown client"}`, http.StatusBadRequest)
	auth := DeviceAuth{DeviceCode: "d", Interval: time.Second, ExpiresAt: client.now().Add(time.Minute)}
	_, err := client.PollForToken(context.Background(), provider, "client-1", auth)
	var oauthErr *Error
	if !errors.As(err, &oauthErr) || oauthErr.Code != "invalid_client" {
		t.Fatalf("error = %v, want the provider's invalid_client", err)
	}
	if !strings.Contains(err.Error(), "unknown client") {
		t.Errorf("error = %q, want the provider's description", err)
	}
}

// Only an OAuth "not yet" keeps the poll going. A provider that is down is
// reported at once instead of being polled until the code expires.
func TestPollForTokenStopsOnAFailureThatIsNotAnOAuthAnswer(t *testing.T) {
	client, provider := serving(t, "", "upstream unavailable", http.StatusBadGateway)
	polls := 0
	client.Sleep = func(time.Duration) { polls++ }

	_, err := client.PollForToken(context.Background(), provider, "cli",
		DeviceAuth{DeviceCode: "d", Interval: time.Second, ExpiresAt: frozen.Add(time.Hour)})
	if err == nil || errors.Is(err, ErrCodeExpired) {
		t.Fatalf("err = %v, want the provider's failure", err)
	}
	if polls != 1 {
		t.Errorf("polled %d times", polls)
	}
}
