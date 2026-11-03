package oauthclient

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestParseLoopbackRedirect(t *testing.T) {
	cfg, err := ParseLoopbackRedirect("http://localhost:27097/redirect")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "localhost" || len(cfg.Ports) != 1 || cfg.Ports[0] != 27097 || cfg.Path != "/redirect" {
		t.Fatalf("cfg = %+v", cfg)
	}
	if cfg, err := ParseLoopbackRedirect("http://[::1]:5000/cb"); err != nil || cfg.Host != "::1" {
		t.Fatalf("IPv6: cfg = %+v, err = %v", cfg, err)
	}

	for _, bad := range []string{
		"https://localhost:27097/redirect",
		"http://example.com:27097/redirect",
		"http://localhost.example.com:27097/redirect",
		"http://localhost/redirect",
		"http://localhost:0/redirect",
		"http://localhost:27097",
		"http://localhost:27097/",
		"http://user@localhost:27097/redirect",
		"http://localhost:27097/redirect?x=1",
		"http://localhost:27097/redirect#frag",
		"http://10.0.0.1:27097/redirect",
	} {
		if _, err := ParseLoopbackRedirect(bad); err == nil {
			t.Errorf("ParseLoopbackRedirect(%q) was accepted", bad)
		}
	}
}

func TestListenRedirectURI(t *testing.T) {
	cb, err := Listen(LoopbackConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer cb.Close()
	u, _ := url.Parse(cb.RedirectURI())
	if u.Hostname() != "127.0.0.1" || u.Path != "/callback" || u.Port() == "0" || u.Port() == "" {
		t.Fatalf("RedirectURI = %q", cb.RedirectURI())
	}

	named, err := Listen(LoopbackConfig{Host: "localhost", Path: "/redirect"})
	if err != nil {
		t.Fatal(err)
	}
	defer named.Close()
	if !strings.HasPrefix(named.RedirectURI(), "http://localhost:") || !strings.HasSuffix(named.RedirectURI(), "/redirect") {
		t.Fatalf("RedirectURI = %q", named.RedirectURI())
	}
}

func TestListenRefusesARoutableHost(t *testing.T) {
	if _, err := Listen(LoopbackConfig{Host: "0.0.0.0"}); err == nil {
		t.Fatal("a non-loopback host was accepted")
	}
}

func TestListenFallsBackAndFailsClearly(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = taken.Close() }()
	busy := taken.Addr().(*net.TCPAddr).Port

	if _, err := Listen(LoopbackConfig{Ports: []int{busy}}); err == nil {
		t.Fatal("a taken fixed port was reported as bound")
	} else if !strings.Contains(err.Error(), strconv.Itoa(busy)) {
		t.Errorf("error %q does not name the port", err)
	}

	cb, err := Listen(LoopbackConfig{Ports: []int{busy, 0}})
	if err != nil {
		t.Fatalf("fallback: %v", err)
	}
	defer cb.Close()
	if strings.Contains(cb.RedirectURI(), ":"+strconv.Itoa(busy)+"/") {
		t.Fatalf("RedirectURI %q uses the taken port", cb.RedirectURI())
	}
}

type waitResult struct {
	code string
	err  error
}

func startWait(t *testing.T, timeout time.Duration) (*Callback, AuthCodeRequest, <-chan waitResult) {
	t.Helper()
	cb, err := Listen(LoopbackConfig{})
	if err != nil {
		t.Fatal(err)
	}
	req := AuthCodeRequest{Issuer: "https://idp.example", State: "the-state", RedirectURI: cb.RedirectURI()}
	done := make(chan waitResult, 1)
	go func() {
		code, err := cb.Wait(context.Background(), req, timeout)
		done <- waitResult{code, err}
	}()
	return cb, req, done
}

func hit(t *testing.T, cb *Callback, path string, query url.Values) int {
	t.Helper()
	u, _ := url.Parse(cb.RedirectURI())
	if path != "" {
		u.Path = path
	}
	u.RawQuery = query.Encode()
	resp, err := http.Get(u.String())
	if err != nil {
		t.Fatalf("GET %s: %v", u, err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func expectStillWaiting(t *testing.T, done <-chan waitResult) {
	t.Helper()
	select {
	case r := <-done:
		t.Fatalf("the wait ended early: %+v", r)
	case <-time.After(50 * time.Millisecond):
	}
}

// Nothing without the login's state can end it: not a forged error, not a
// forged code, not a stray request.
func TestWaitIgnoresRequestsWithoutTheState(t *testing.T) {
	cb, _, done := startWait(t, 10*time.Second)

	if status := hit(t, cb, "", url.Values{"error": {"access_denied"}}); status != http.StatusBadRequest {
		t.Errorf("forged error: status %d", status)
	}
	if status := hit(t, cb, "", url.Values{"code": {"planted"}, "state": {"guess"}}); status != http.StatusBadRequest {
		t.Errorf("wrong state: status %d", status)
	}
	if status := hit(t, cb, "/favicon.ico", nil); status != http.StatusNotFound {
		t.Errorf("other path: status %d", status)
	}
	expectStillWaiting(t, done)

	if status := hit(t, cb, "", url.Values{"code": {"real"}, "state": {"the-state"}}); status != http.StatusOK {
		t.Errorf("real redirect: status %d", status)
	}
	r := <-done
	if r.err != nil || r.code != "real" {
		t.Fatalf("result = %+v", r)
	}
}

func TestWaitReportsAProviderRefusal(t *testing.T) {
	cb, _, done := startWait(t, 10*time.Second)
	hit(t, cb, "", url.Values{"state": {"the-state"}, "error": {"access_denied"}, "error_description": {"nope"}})
	r := <-done
	if !errors.Is(r.err, ErrDenied) {
		t.Fatalf("err = %v, want ErrDenied", r.err)
	}

	cb, _, done = startWait(t, 10*time.Second)
	hit(t, cb, "", url.Values{"state": {"the-state"}, "error": {"server_error"}})
	r = <-done
	var oauthErr *Error
	if !errors.As(r.err, &oauthErr) || oauthErr.Code != "server_error" {
		t.Fatalf("err = %v, want server_error", r.err)
	}
}

func TestWaitRefusesAMissingCodeAndAnotherIssuer(t *testing.T) {
	cb, _, done := startWait(t, 10*time.Second)
	hit(t, cb, "", url.Values{"state": {"the-state"}})
	if r := <-done; r.err == nil {
		t.Fatal("a redirect without a code was accepted")
	}

	cb, _, done = startWait(t, 10*time.Second)
	hit(t, cb, "", url.Values{"state": {"the-state"}, "code": {"c"}, "iss": {"https://other.example"}})
	if r := <-done; r.err == nil || !strings.Contains(r.err.Error(), "other.example") {
		t.Fatalf("a code from another issuer was accepted: %+v", r)
	}

	cb, _, done = startWait(t, 10*time.Second)
	hit(t, cb, "", url.Values{"state": {"the-state"}, "code": {"c"}, "iss": {"https://idp.example/"}})
	if r := <-done; r.err != nil {
		t.Fatalf("the issuer's own iss was refused: %v", r.err)
	}
}

func TestWaitTimesOutAndHonoursCancellation(t *testing.T) {
	_, _, done := startWait(t, 20*time.Millisecond)
	if r := <-done; r.err == nil || !strings.Contains(r.err.Error(), "timed out") {
		t.Fatalf("result = %+v, want a timeout", r)
	}

	cb, err := Listen(LoopbackConfig{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := cb.Wait(ctx, AuthCodeRequest{State: "s"}, time.Minute); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

func TestWaitReleasesThePort(t *testing.T) {
	cb, _, done := startWait(t, 10*time.Second)
	u, _ := url.Parse(cb.RedirectURI())
	hit(t, cb, "", url.Values{"code": {"c"}, "state": {"the-state"}})
	<-done

	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", u.Port()))
	if err != nil {
		t.Fatalf("port still held after Wait: %v", err)
	}
	_ = l.Close()
}

func TestCodeFromRedirectURL(t *testing.T) {
	req := AuthCodeRequest{Issuer: "https://idp.example", State: "the-state"}
	code, err := CodeFromRedirectURL("http://127.0.0.1:5000/callback?code=abc&state=the-state", req)
	if err != nil || code != "abc" {
		t.Fatalf("code = %q, err = %v", code, err)
	}
	if _, err := CodeFromRedirectURL("http://127.0.0.1:5000/callback?code=abc&state=other", req); err == nil {
		t.Error("a pasted redirect with the wrong state was accepted")
	}
	if _, err := CodeFromRedirectURL("http://127.0.0.1:5000/callback?code=abc", AuthCodeRequest{}); err == nil {
		t.Error("an empty expected state matched an absent one")
	}
}
