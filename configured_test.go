package oauthclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shhac/lib-agent-oauth-client/oauthclienttest"
)

// A provider with no discovery document, configured by hand.
func configuredProvider(idp *oauthclienttest.IDP) Provider {
	idp.OmitDiscovery = true
	return Provider{
		Issuer:                idp.Issuer(),
		AuthorizationEndpoint: idp.AuthorizeEndpoint(),
		TokenEndpoint:         idp.TokenEndpoint(),
	}
}

func TestRenewUsesTheEndpointTheSessionWasPinnedTo(t *testing.T) {
	idp := oauthclienttest.New(t)
	provider := configuredProvider(idp)
	idp.AccessToken = "renewed"
	c := &Client{HTTP: idp.Client()}

	s := provider.NewSession("cli", Token{AccessToken: "stale", RefreshToken: "r"})
	if s.TokenEndpoint != idp.TokenEndpoint() {
		t.Fatalf("session pinned %q", s.TokenEndpoint)
	}
	renewed, err := c.Renew(context.Background(), s)
	if err != nil {
		t.Fatalf("Renew against a provider with no discovery document: %v", err)
	}
	if renewed.AccessToken != "renewed" || renewed.TokenEndpoint != s.TokenEndpoint {
		t.Errorf("renewed = %+v", renewed)
	}
}

func TestRenewStillDiscoversForAnUnpinnedSession(t *testing.T) {
	idp := oauthclienttest.New(t)
	idp.OmitDiscovery = true
	c := &Client{HTTP: idp.Client()}

	s := NewSession(idp.Issuer(), "cli", Token{AccessToken: "stale", RefreshToken: "r"})
	if _, err := c.Renew(context.Background(), s); err == nil {
		t.Fatal("an unpinned session renewed without a discovery document")
	}
	if idp.RefreshCount() != 0 {
		t.Error("the refresh token was sent without a discovered endpoint")
	}
}

func TestAPinnedEndpointMustBeSecure(t *testing.T) {
	var hits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	t.Cleanup(plain.Close)

	s := Session{
		AccessToken: "stale", RefreshToken: "r", Issuer: "https://idp.example", ClientID: "cli",
		TokenEndpoint: "http://idp.example/token",
	}
	_, err := (&Client{HTTP: plain.Client()}).Renew(context.Background(), s)
	if err == nil || !strings.Contains(err.Error(), "must be an https URL") {
		t.Fatalf("Renew = %v", err)
	}
	if hits.Load() != 0 {
		t.Error("a request was made")
	}
}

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

func TestLoginAndLogoutWaitForARefreshInFlight(t *testing.T) {
	store := &memStore{}
	src := TokenSource{Store: store, LockPath: filepath.Join(t.TempDir(), "session.lock")}

	release, err := lockFile(context.Background(), src.LockPath)
	if err != nil {
		t.Fatal(err)
	}
	brief, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	if err := src.Save(brief, Session{AccessToken: "new"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Save while a refresh holds the lock = %v", err)
	}
	if err := src.Delete(brief); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Delete while a refresh holds the lock = %v", err)
	}
	if store.saves != 0 {
		t.Fatal("Save wrote while the lock was held")
	}

	release()
	if err := src.Save(context.Background(), Session{AccessToken: "new"}); err != nil {
		t.Fatal(err)
	}
	if s, _ := store.Load(); s.AccessToken != "new" {
		t.Errorf("stored %+v", s)
	}
	if err := src.Delete(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); !errors.Is(err, ErrNoSession) {
		t.Errorf("Load after Delete = %v", err)
	}
}
