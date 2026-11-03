package oauthclient

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	keyring "github.com/shhac/lib-agent-keyring"
)

type fakeSecrets struct {
	status  keyring.Status
	entries map[string]string
	reads   int
}

func newFakeSecrets(status keyring.Status) *fakeSecrets {
	return &fakeSecrets{status: status, entries: map[string]string{}}
}

func (f *fakeSecrets) Status() keyring.Status { return f.status }
func (f *fakeSecrets) Get(account string) (string, bool) {
	f.reads++
	v, ok := f.entries[account]
	return v, ok
}
func (f *fakeSecrets) Set(account, secret string) error { f.entries[account] = secret; return nil }
func (f *fakeSecrets) Delete(account string) error      { delete(f.entries, account); return nil }

var sample = Session{AccessToken: "a", RefreshToken: "r", Issuer: "https://idp.example", ClientID: "cli"}

func TestKeyringStoreRoundTrip(t *testing.T) {
	secrets := newFakeSecrets(keyring.Ready)
	store := KeyringStore{Keyring: secrets, Account: "session:corp"}

	if _, err := store.Load(); !errors.Is(err, ErrNoSession) {
		t.Fatalf("empty: err = %v", err)
	}
	if err := store.Save(sample); err != nil {
		t.Fatal(err)
	}
	got, err := store.Load()
	if err != nil || got != sample {
		t.Fatalf("Load = %+v, %v", got, err)
	}
	if err := store.Delete(); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(); !errors.Is(err, ErrNoSession) {
		t.Fatalf("after delete: err = %v", err)
	}
}

// A locked store is never read — reading it is what puts an unlock prompt in
// front of someone — and is not reported as "not logged in", which would send
// them to log in again for a session that still exists.
func TestKeyringStoreLockedIsNeitherReadNorMistakenForNoSession(t *testing.T) {
	secrets := newFakeSecrets(keyring.Locked)
	secrets.entries["session:corp"] = `{"access_token":"a"}`
	store := KeyringStore{Keyring: secrets, Account: "session:corp"}

	_, err := store.Load()
	if !errors.Is(err, ErrStoreLocked) || errors.Is(err, ErrNoSession) {
		t.Fatalf("Load err = %v", err)
	}
	if !errors.Is(err, keyring.ErrLocked) {
		t.Errorf("Load err = %v, want it to wrap keyring.ErrLocked", err)
	}
	if err := store.Save(sample); !errors.Is(err, ErrStoreLocked) {
		t.Errorf("Save err = %v", err)
	}
	if secrets.reads != 0 {
		t.Errorf("a locked store was read %d times", secrets.reads)
	}
}

func TestKeyringStoreUnavailableAndCorrupt(t *testing.T) {
	store := KeyringStore{Keyring: newFakeSecrets(keyring.Unavailable), Account: "x"}
	if _, err := store.Load(); !errors.Is(err, keyring.ErrUnavailable) {
		t.Errorf("unavailable: err = %v", err)
	}

	secrets := newFakeSecrets(keyring.Ready)
	secrets.entries["x"] = "not json"
	if _, err := (KeyringStore{Keyring: secrets, Account: "x"}).Load(); !errors.Is(err, ErrCorruptSession) {
		t.Errorf("corrupt: err = %v", err)
	}
}

// The real keyring, opted out the way CI does, reports itself unavailable
// rather than touching the host's store.
func TestKeyringStoreWithTheOptOut(t *testing.T) {
	t.Setenv("LIB_AGENT_NO_KEYCHAIN", "1")
	store := KeyringStore{Keyring: keyring.New("app.example.agent-oauth-client-test"), Account: "x"}
	if err := store.Save(sample); !errors.Is(err, keyring.ErrUnavailable) {
		t.Fatalf("Save err = %v", err)
	}
}

func TestFileStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "session.json")
	store := FileStore{Path: path}

	if _, err := store.Load(); !errors.Is(err, ErrNoSession) {
		t.Fatalf("missing: err = %v", err)
	}
	if err := store.Save(sample); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("mode = %o, want 600", perm)
	}
	got, err := store.Load()
	if err != nil || got != sample {
		t.Fatalf("Load = %+v, %v", got, err)
	}
	if err := store.Delete(); err != nil {
		t.Fatal(err)
	}
	if err := store.Delete(); err != nil {
		t.Errorf("deleting a missing session: %v", err)
	}
	leftovers, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".session-*"))
	if len(leftovers) != 0 {
		t.Errorf("temp files left behind: %v", leftovers)
	}
}
