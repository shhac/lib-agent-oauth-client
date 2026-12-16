package oauthclient

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/shhac/lib-agent-oauth-client/oauthclienttest"
)

func testProvider() Provider {
	return Provider{
		Issuer:                "https://idp.example",
		AuthorizationEndpoint: "https://idp.example/authorize?tenant=acme",
		TokenEndpoint:         "https://idp.example/token",
	}
}

// browse follows redirects the way a browser would, from the provider to the
// loopback listener, and checks where it ended up.
func browse(t *testing.T, client *http.Client, target string, wantStatus int) {
	t.Helper()
	resp, err := client.Get(target)
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != wantStatus {
		t.Fatalf("GET %s ended at %s with %d, want %d", target, resp.Request.URL, resp.StatusCode, wantStatus)
	}
}

// A provider with no discovery document, configured by hand.
func configuredProvider(idp *oauthclienttest.IDP) Provider {
	idp.OmitDiscovery = true
	return Provider{
		Issuer:                idp.Issuer(),
		AuthorizationEndpoint: idp.AuthorizeEndpoint(),
		TokenEndpoint:         idp.TokenEndpoint(),
	}
}

// testClient points at the mock provider and records what it would have slept,
// so polling tests cost no wall time and can assert the backoff.
func testClient(t *testing.T, idp *oauthclienttest.IDP, at time.Time) (*Client, *[]time.Duration) {
	t.Helper()
	var slept []time.Duration
	return &Client{
		HTTP:  idp.Client(),
		Now:   func() time.Time { return at },
		Sleep: func(d time.Duration) { slept = append(slept, d) },
	}, &slept
}

// serving stands up a provider whose two endpoints return exactly what a test
// dictates, for the responses a well-behaved mock will not produce.
func serving(t *testing.T, device, token string, status int) (*Client, Provider) {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/device", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(device))
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(token))
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	client := &Client{
		HTTP:  server.Client(),
		Now:   func() time.Time { return frozen },
		Sleep: func(time.Duration) {},
	}
	return client, Provider{
		DeviceAuthorizationEndpoint: server.URL + "/device",
		TokenEndpoint:               server.URL + "/token",
	}
}

// memStore is a Store shared by goroutines standing in for processes.
type memStore struct {
	mu      sync.Mutex
	s       Session
	has     bool
	saves   int
	saveErr error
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
	if m.saveErr != nil {
		return m.saveErr
	}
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

// frozen is the instant the protocol tests run at.
var frozen = time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC)

// discover is for tests whose subject is not discovery.
func discover(t *testing.T, client *Client, idp *oauthclienttest.IDP) Provider {
	t.Helper()
	provider, err := client.Discover(context.Background(), idp.Issuer())
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	return provider
}

// loginCode runs an authorization code login against the mock provider as
// far as the code: listen, send the browser to the authorize URL, catch the
// redirect.
func loginCode(t *testing.T, client *Client, idp *oauthclienttest.IDP, scopes []string) (Provider, AuthCodeRequest, string) {
	t.Helper()
	provider := discover(t, client, idp)
	callback, err := Listen(LoopbackConfig{AppName: "agent-test"})
	if err != nil {
		t.Fatal(err)
	}
	req, err := provider.NewAuthCodeRequest("cli", callback.RedirectURI(), scopes)
	if err != nil {
		t.Fatal(err)
	}
	authorizeURL, err := provider.AuthorizeURL(req)
	if err != nil {
		t.Fatal(err)
	}
	done := waitAsync(callback, req, 10*time.Second)
	browse(t, idp.Client(), authorizeURL, http.StatusOK)
	result := <-done
	if result.err != nil {
		t.Fatalf("Wait: %v", result.err)
	}
	return provider, req, result.code
}

// waitAsync runs Wait as the login command would, while the test plays the
// browser.
func waitAsync(cb *Callback, req AuthCodeRequest, timeout time.Duration) <-chan callbackResult {
	done := make(chan callbackResult, 1)
	go func() {
		code, err := cb.Wait(context.Background(), req, timeout)
		done <- callbackResult{code, err}
	}()
	return done
}
