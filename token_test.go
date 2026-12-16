package oauthclient

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/shhac/lib-agent-oauth-client/oauthclienttest"
)

func TestRefresh(t *testing.T) {
	idp := oauthclienttest.New(t)
	client, _ := testClient(t, idp, frozen)

	provider := discover(t, client, idp)
	token, err := client.Refresh(context.Background(), provider, "client-1", "refresh-0")
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	if idp.Refreshes != 1 {
		t.Errorf("refreshes = %d, want 1", idp.Refreshes)
	}
	if got := idp.LastForm.Get("refresh_token"); got != "refresh-0" {
		t.Errorf("refresh_token sent = %q", got)
	}
	if token.AccessToken == "" {
		t.Error("no access token")
	}
	if want := frozen.Add(time.Hour); !token.ExpiresAt.Equal(want) {
		t.Errorf("ExpiresAt = %s, want %s", token.ExpiresAt, want)
	}
}

// A rejected refresh token is the one case that needs a human back at a
// terminal, so it gets its own error rather than a generic OAuth failure.
func TestRefreshReportsARejectedToken(t *testing.T) {
	idp := oauthclienttest.New(t)
	idp.TokenError = "invalid_grant"
	client, _ := testClient(t, idp, time.Now())

	provider := discover(t, client, idp)
	if _, err := client.Refresh(context.Background(), provider, "client-1", "stale"); !errors.Is(err, ErrRefreshRejected) {
		t.Errorf("error = %v, want ErrRefreshRejected", err)
	}
}

func TestExchangeRejectsAResponseWithNoAccessToken(t *testing.T) {
	client, provider := serving(t, "", `{"refresh_token":"r"}`, http.StatusOK)
	if _, err := client.Refresh(context.Background(), provider, "client-1", "r0"); err == nil {
		t.Fatal("a token response with no access token was accepted")
	}
}

// A token with no expires_in leaves ExpiresAt zero rather than inventing one;
// the caller treats an unknown expiry as "ask the server".
func TestExchangeLeavesAnUnknownExpiryZero(t *testing.T) {
	client, provider := serving(t, "", `{"access_token":"a"}`, http.StatusOK)
	token, err := client.Refresh(context.Background(), provider, "client-1", "r0")
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if !token.ExpiresAt.IsZero() {
		t.Errorf("ExpiresAt = %s, want the zero time", token.ExpiresAt)
	}
}
