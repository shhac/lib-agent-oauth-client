package oauthclient

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/shhac/lib-agent-oauth-client/oauthclienttest"
)

// memStore is a Store shared by goroutines standing in for processes.
type memStore struct {
	mu    sync.Mutex
	s     Session
	has   bool
	saves int
}

func (m *memStore) Load() (Session, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.has {
		return Session{}, ErrNoSession
	}
	return m.s, nil
}

func (m *memStore) Save(s Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.s, m.has = s, true
	m.saves++
	return nil
}

func (m *memStore) Delete() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.has = false
	return nil
}

var sourceNow = time.Date(2026, 11, 3, 18, 0, 0, 0, time.UTC)

func newSource(t *testing.T, idp *oauthclienttest.IDP, s Session) (TokenSource, *memStore) {
	t.Helper()
	store := &memStore{s: s, has: true}
	return TokenSource{
		Store:    store,
		Client:   &Client{HTTP: idp.Client(), Now: func() time.Time { return sourceNow }},
		LockPath: filepath.Join(t.TempDir(), "session.lock"),
	}, store
}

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

// The race the lock exists for. With rotation each refresh token is good for
// one use, so without the lock every racer but one would present a spent
// token and be told to log in again. With it, one refreshes and the rest pick
// up its result.
func TestTokenSourceSerializesRefreshAgainstRotation(t *testing.T) {
	idp := oauthclienttest.New(t)
	idp.RotateRefresh = true
	src, store := newSource(t, idp, Session{
		AccessToken: "stale", RefreshToken: "refresh-token", ExpiresAt: sourceNow.Add(-time.Minute),
		Issuer: idp.Issuer(), ClientID: "cli",
	})

	const racers = 20
	tokens := make([]string, racers)
	errs := make([]error, racers)
	var wg sync.WaitGroup
	for i := range racers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tokens[i], errs[i] = src.Token(context.Background())
		}()
	}
	wg.Wait()

	for i := range racers {
		if errs[i] != nil {
			t.Fatalf("racer %d: %v", i, errs[i])
		}
		if tokens[i] != tokens[0] {
			t.Fatalf("racer %d got %q, racer 0 got %q", i, tokens[i], tokens[0])
		}
	}
	if n := idp.RefreshCount(); n != 1 {
		t.Fatalf("%d refreshes, want exactly 1", n)
	}
	if store.saves != 1 {
		t.Fatalf("%d saves, want 1", store.saves)
	}
}

// A process stuck holding the lock must not hang every other one: the wait
// gives up with the caller's context.
func TestTokenSourceLockWaitHonoursTheContext(t *testing.T) {
	idp := oauthclienttest.New(t)
	src, _ := newSource(t, idp, Session{
		AccessToken: "stale", RefreshToken: "r", ExpiresAt: sourceNow.Add(-time.Minute), Issuer: idp.Issuer(),
	})
	unlock, err := lockFile(context.Background(), src.LockPath)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := src.Token(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the deadline", err)
	}
	if idp.RefreshCount() != 0 {
		t.Error("refreshed without the lock")
	}
}
