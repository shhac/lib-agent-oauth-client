package oauthclient

import (
	"context"
	"time"
)

// TokenSource hands out a current access token from a stored session,
// refreshing it when it has gone stale and never prompting.
//
// The refresh runs under an exclusive lock on LockPath. Providers that rotate
// refresh tokens accept each one once, so two processes refreshing together
// would leave the loser holding a dead token — and some providers revoke the
// whole session on seeing one reused. Inside the lock the session is read
// again, and a refresh another process just finished is used rather than
// repeated.
//
// The lock is advisory (flock) on unix, and absent elsewhere. An empty
// LockPath refreshes unlocked, for a caller that knows it is the only process.
type TokenSource struct {
	Store  Store
	Client *Client
	// LockPath is a file used only for locking; it is created if missing.
	LockPath string
	// Leeway defaults to DefaultLeeway.
	Leeway time.Duration
	// Now defaults to the Client's clock.
	Now func() time.Time
}

// Token returns an access token that is usable now.
func (t TokenSource) Token(ctx context.Context) (string, error) {
	s, err := t.Session(ctx)
	if err != nil {
		return "", err
	}
	return s.AccessToken, nil
}

// Session returns a session whose access token is usable now.
func (t TokenSource) Session(ctx context.Context) (Session, error) {
	s, err := t.Store.Load()
	if err != nil {
		return Session{}, err
	}
	if s.Usable(t.now(), t.leeway()) {
		return s, nil
	}
	if s.RefreshToken == "" {
		return Session{}, ErrSessionExpired
	}

	unlock, err := lockFile(ctx, t.LockPath)
	if err != nil {
		return Session{}, err
	}
	defer unlock()

	s, err = t.Store.Load()
	if err != nil {
		return Session{}, err
	}
	if s.Usable(t.now(), t.leeway()) {
		return s, nil
	}
	renewed, err := t.client().Renew(ctx, s)
	if err != nil {
		return Session{}, err
	}
	if err := t.Store.Save(renewed); err != nil {
		return Session{}, err
	}
	return renewed, nil
}

func (t TokenSource) client() *Client {
	if t.Client != nil {
		return t.Client
	}
	return &Client{}
}

func (t TokenSource) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return t.client().now()
}

func (t TokenSource) leeway() time.Duration {
	if t.Leeway > 0 {
		return t.Leeway
	}
	return DefaultLeeway
}
