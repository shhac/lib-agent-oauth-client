package oauthclient

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/shhac/lib-agent-oauth-client/oauthclienttest"
)

func TestTokenSourceUsesAFreshTokenWithoutTheNetwork(t *testing.T) {
	idp := oauthclienttest.New(t)
	src, _ := newSource(t, idp, Session{AccessToken: "live", ExpiresAt: sourceNow.Add(time.Hour)})

	token, err := src.Token(context.Background())
	if err != nil || token != "live" {
		t.Fatalf("Token = %q, %v", token, err)
	}
	if idp.Polls != 0 {
		t.Errorf("a fresh token cost %d token requests", idp.Polls)
	}
}

func TestTokenSourceRefreshesAndSaves(t *testing.T) {
	idp := oauthclienttest.New(t)
	idp.AccessToken = "renewed"
	src, store := newSource(t, idp, Session{
		AccessToken: "stale", RefreshToken: "r", ExpiresAt: sourceNow.Add(-time.Minute),
		Issuer: idp.Issuer(), ClientID: "cli",
	})

	token, err := src.Token(context.Background())
	if err != nil || token != "renewed" {
		t.Fatalf("Token = %q, %v", token, err)
	}
	if store.saves != 1 || store.s.AccessToken != "renewed" || store.s.ExpiresAt != sourceNow.Add(time.Hour) {
		t.Fatalf("stored = %+v after %d saves", store.s, store.saves)
	}
}

func TestTokenSourceReportsWhenALoginIsNeeded(t *testing.T) {
	idp := oauthclienttest.New(t)
	ctx := context.Background()

	src, _ := newSource(t, idp, Session{AccessToken: "stale", ExpiresAt: sourceNow.Add(-time.Minute)})
	if _, err := src.Token(ctx); !errors.Is(err, ErrSessionExpired) {
		t.Errorf("no refresh token: err = %v", err)
	}

	idp.TokenError = "invalid_grant"
	src, _ = newSource(t, idp, Session{
		AccessToken: "stale", RefreshToken: "r", ExpiresAt: sourceNow.Add(-time.Minute), Issuer: idp.Issuer(),
	})
	if _, err := src.Token(ctx); !errors.Is(err, ErrSessionExpired) {
		t.Errorf("rejected: err = %v", err)
	}

	empty := TokenSource{Store: &memStore{}}
	if _, err := empty.Token(ctx); !errors.Is(err, ErrNoSession) {
		t.Errorf("never logged in: err = %v", err)
	}
}

// With rotation the old refresh token is spent once Renew returns, so a
// renewal that cannot be stored must not be handed out as if the session were
// fine: the next command would find a dead refresh token and no explanation.
func TestTokenSourceReportsARenewalItCouldNotStore(t *testing.T) {
	idp := oauthclienttest.New(t)
	stale := Session{
		AccessToken: "stale", RefreshToken: "r", ExpiresAt: sourceNow.Add(-time.Minute),
		Issuer: idp.Issuer(), ClientID: "cli",
	}
	src, store := newSource(t, idp, stale)
	store.saveErr = errors.New("entry too large for the secret store")

	if _, err := src.Token(context.Background()); !errors.Is(err, store.saveErr) {
		t.Fatalf("Token = %v, want the store's error", err)
	}
	if kept, _ := store.Load(); kept != stale {
		t.Errorf("the stored session changed: %+v", kept)
	}
}
