package oauthclient

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/shhac/lib-agent-oauth-client/oauthclienttest"
)

func TestUsable(t *testing.T) {
	now := time.Date(2026, 11, 3, 18, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		s    Session
		want bool
	}{
		{"no token", Session{}, false},
		{"no expiry", Session{AccessToken: "a"}, true},
		{"well inside", Session{AccessToken: "a", ExpiresAt: now.Add(time.Hour)}, true},
		{"inside the leeway", Session{AccessToken: "a", ExpiresAt: now.Add(30 * time.Second)}, false},
		{"expired", Session{AccessToken: "a", ExpiresAt: now.Add(-time.Second)}, false},
	}
	for _, c := range cases {
		if got := c.s.Usable(now, DefaultLeeway); got != c.want {
			t.Errorf("%s: Usable = %v, want %v", c.name, got, c.want)
		}
	}
}

// Callers persist Session and embed it in records of their own, so its wire
// shape is a compatibility promise: these are the names agent-mongo's stored
// sessions already use.
func TestSessionWireShapeIsStableWhenEmbedded(t *testing.T) {
	type hostBound struct {
		Session
		Host string `json:"host"`
	}
	in := hostBound{
		Session: Session{
			AccessToken: "a", RefreshToken: "r", Issuer: "https://idp.example", ClientID: "cli",
			ExpiresAt: time.Date(2026, 9, 2, 15, 4, 5, 0, time.UTC),
		},
		Host: "cluster0.example.net",
	}
	encoded, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"access_token":"a","refresh_token":"r","expires_at":"2026-09-02T15:04:05Z",` +
		`"issuer":"https://idp.example","client_id":"cli","host":"cluster0.example.net"}`
	if string(encoded) != want {
		t.Fatalf("encoded\n got %s\nwant %s", encoded, want)
	}
	var out hostBound
	if err := json.Unmarshal(encoded, &out); err != nil || out != in {
		t.Fatalf("round trip = %+v, %v", out, err)
	}
}

func TestRenewKeepsTheRefreshTokenWhenNoneIsReturned(t *testing.T) {
	idp := oauthclienttest.New(t)
	idp.RefreshToken = ""
	idp.AccessToken = "fresh"
	client := &Client{HTTP: idp.Client()}

	renewed, err := client.Renew(context.Background(), Session{
		AccessToken: "stale", RefreshToken: "keep-me", Issuer: idp.Issuer(), ClientID: "cli",
	})
	if err != nil {
		t.Fatal(err)
	}
	if renewed.AccessToken != "fresh" || renewed.RefreshToken != "keep-me" || renewed.ClientID != "cli" {
		t.Fatalf("renewed = %+v", renewed)
	}
	if idp.LastForm.Get("client_id") != "cli" || idp.LastForm.Get("refresh_token") != "keep-me" {
		t.Errorf("refresh form = %v", idp.LastForm)
	}
}

func TestRenewSaysWhenOnlyALoginWillDo(t *testing.T) {
	idp := oauthclienttest.New(t)
	client := &Client{HTTP: idp.Client()}
	ctx := context.Background()

	_, err := client.Renew(ctx, Session{AccessToken: "a", Issuer: idp.Issuer()})
	if !errors.Is(err, ErrSessionExpired) {
		t.Errorf("no refresh token: err = %v", err)
	}

	idp.TokenError = "invalid_grant"
	_, err = client.Renew(ctx, Session{RefreshToken: "r", Issuer: idp.Issuer()})
	if !errors.Is(err, ErrSessionExpired) || !errors.Is(err, ErrRefreshRejected) {
		t.Errorf("rejected: err = %v", err)
	}

	// A provider that is down is not a reason to tell someone to log in again.
	idp.TokenError = "temporarily_unavailable"
	_, err = client.Renew(ctx, Session{RefreshToken: "r", Issuer: idp.Issuer()})
	if err == nil || errors.Is(err, ErrSessionExpired) {
		t.Errorf("outage: err = %v, want a non-expiry error", err)
	}
}
