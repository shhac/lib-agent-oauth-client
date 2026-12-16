package oauthclient

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	keyring "github.com/shhac/lib-agent-keyring"
)

// The ways a stored session can fail to load that a caller reports differently
// from a network or provider failure.
var (
	// ErrNoSession: nobody has logged in, or the session was deleted.
	ErrNoSession = errors.New("not logged in")
	// ErrStoreLocked: the OS store is locked, and reading it would put an
	// unlock prompt in front of someone. The session may well exist.
	ErrStoreLocked = errors.New("session store locked")
	// ErrCorruptSession: something is stored but it is not a session.
	ErrCorruptSession = errors.New("stored session is unreadable")
)

// Store keeps one session between processes.
//
// A caller with storage of its own — a config file that already holds the
// rest of a credential — implements this rather than adopting KeyringStore,
// and still gets TokenSource's locked refresh.
type Store interface {
	// Load returns ErrNoSession when there is none.
	Load() (Session, error)
	// Save is called by TokenSource holding the refresh lock, with either a
	// renewal of what Load last returned or, through TokenSource.Save, a new
	// login.
	Save(Session) error
	// Delete removes the session; deleting one that is not there is not an
	// error.
	Delete() error
}

// SecretStore is the part of *keyring.Keyring a KeyringStore uses, so tests
// can stand in for the OS store.
type SecretStore interface {
	Status() keyring.Status
	Get(account string) (string, bool)
	Set(account, secret string) error
	Delete(account string) error
}

var _ SecretStore = (*keyring.Keyring)(nil)

// KeyringStore keeps a session as one entry in the OS secret store, so a
// refresh replaces every field in a single write.
//
// On Windows the Credential Manager caps an entry at 2560 bytes; a provider
// issuing very large tokens fails Save there, and the caller can fall back to
// a FileStore.
type KeyringStore struct {
	Keyring SecretStore
	Account string
}

// Load reads the session. A locked store is reported as ErrStoreLocked rather
// than as no session, because "log in again" would be the wrong advice.
func (k KeyringStore) Load() (Session, error) {
	if err := k.ready(); err != nil {
		return Session{}, err
	}
	raw, ok := k.Keyring.Get(k.Account)
	if !ok {
		return Session{}, ErrNoSession
	}
	return decodeSession(raw)
}

// Save writes the session.
func (k KeyringStore) Save(s Session) error {
	if err := k.ready(); err != nil {
		return err
	}
	encoded, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return k.Keyring.Set(k.Account, string(encoded))
}

// Delete removes the session.
func (k KeyringStore) Delete() error {
	if err := k.ready(); err != nil {
		return err
	}
	return k.Keyring.Delete(k.Account)
}

func (k KeyringStore) ready() error {
	switch k.Keyring.Status() {
	case keyring.Ready:
		return nil
	case keyring.Locked:
		return fmt.Errorf("%w: %w", ErrStoreLocked, keyring.ErrLocked)
	default:
		return keyring.ErrUnavailable
	}
}

// FileStore keeps a session in a 0600 JSON file, for hosts with no usable OS
// secret store.
type FileStore struct {
	Path string
}

// Load reads the session.
func (f FileStore) Load() (Session, error) {
	raw, err := os.ReadFile(f.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return Session{}, ErrNoSession
	}
	if err != nil {
		return Session{}, err
	}
	return decodeSession(string(raw))
}

// Save writes the session atomically: a reader sees the old file or the new
// one, never half of each.
func (f FileStore) Save(s Session) error {
	encoded, err := json.Marshal(s)
	if err != nil {
		return err
	}
	dir := filepath.Dir(f.Path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".session-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(encoded); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), f.Path)
}

// Delete removes the session file.
func (f FileStore) Delete() error {
	err := os.Remove(f.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func decodeSession(raw string) (Session, error) {
	if raw == "" {
		return Session{}, ErrNoSession
	}
	var s Session
	if err := json.Unmarshal([]byte(raw), &s); err != nil {
		return Session{}, ErrCorruptSession
	}
	return s, nil
}
