//go:build !unix

package oauthclient

import "context"

// lockFile is a no-op where flock is unavailable, so concurrent refreshes are
// not serialized there. The family ships darwin and linux binaries; a Windows
// release would fill this in with LockFileEx, as lib-agent-cli's creds lock
// notes for the same reason.
func lockFile(context.Context, string) (func(), error) {
	return func() {}, nil
}
