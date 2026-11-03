//go:build unix

package oauthclient

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// lockPollInterval is how often a waiting refresh retries the lock. A
// refresh holds it for one round trip to the provider, so waiters are short.
const lockPollInterval = 25 * time.Millisecond

// lockFile takes an exclusive advisory lock on path and returns the release
// function.
//
// It polls a non-blocking flock rather than blocking in the kernel, so the
// wait honours ctx: a caller with a deadline — a database driver's auth
// callback, say — gives up when it must instead of hanging behind a holder
// that is itself stuck on the network. flock is released when the descriptor
// closes, including on process death, so a crashed refresh cannot wedge the
// next one.
func lockFile(ctx context.Context, path string) (func(), error) {
	if path == "" {
		return func() {}, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("creating the session lock directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening the session lock: %w", err)
	}
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			_ = f.Close()
			return nil, fmt.Errorf("locking the session: %w", err)
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, fmt.Errorf("waiting for another process to finish refreshing the session: %w", ctx.Err())
		case <-time.After(lockPollInterval):
		}
	}
}
