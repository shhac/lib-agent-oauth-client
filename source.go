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

	err = t.Locked(ctx, func() error {
		s, err = t.renewUnlessRenewed(ctx)
		return err
	})
	return s, err
}

// renewUnlessRenewed runs under the lock. The session is read again there: a
// refresh another process just finished is used rather than repeated, and a
// logout that happened while this waited is honoured rather than undone.
func (t TokenSource) renewUnlessRenewed(ctx context.Context) (Session, error) {
	s, err := t.Store.Load()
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

// Locked runs fn holding the refresh lock, which is how anything but a
// refresh changes a stored session: a login, a logout, a migration.
//
// A refresh in flight in another process ends by saving what it renewed.
// Written outside the lock, a new login could be overwritten by that save, and
// a logout undone by it. A caller whose stored record is larger than a
// [Session] does its own write inside fn; Save and Delete are the same thing
// for a caller whose Store is the whole record.
func (t TokenSource) Locked(ctx context.Context, fn func() error) error {
	unlock, err := lockFile(ctx, t.LockPath)
	if err != nil {
		return err
	}
	defer unlock()
	return fn()
}

// Save stores the session of a fresh login, under the refresh lock.
func (t TokenSource) Save(ctx context.Context, s Session) error {
	return t.Locked(ctx, func() error { return t.Store.Save(s) })
}

// Delete logs out, under the refresh lock.
func (t TokenSource) Delete(ctx context.Context) error {
	return t.Locked(ctx, t.Store.Delete)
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
