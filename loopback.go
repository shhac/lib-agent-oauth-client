package oauthclient

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// LoopbackConfig describes the redirect URI a provider has registered for a
// native app (RFC 8252 §7.3), and so the listener that must answer it.
type LoopbackConfig struct {
	// Host is what the redirect URI says: "127.0.0.1" (the default, and what
	// RFC 8252 recommends), "localhost" or "::1". Providers compare it
	// literally, so it must match the registration. Only a loopback interface
	// is ever bound.
	Host string
	// Ports are tried in order and the first free one is used; 0 asks the OS
	// for any free port. Empty means {0}. A provider that matches the port
	// exactly needs every port listed here registered — or just one, which
	// then fails clearly when it is taken.
	Ports []int
	// Path is the redirect URI's path. Empty means "/callback".
	Path string
	// AppName titles the page the browser lands on.
	AppName string
}

// ParseLoopbackRedirect validates a configured redirect URI and turns it into
// the listener that answers it: http, a loopback host, an explicit port, and
// nothing a provider would not match literally — no userinfo, query or
// fragment.
func ParseLoopbackRedirect(raw string) (LoopbackConfig, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return LoopbackConfig{}, fmt.Errorf("redirect URI %q: %w", raw, err)
	}
	if u.Scheme != "http" {
		return LoopbackConfig{}, fmt.Errorf("redirect URI %q: a loopback redirect is http", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return LoopbackConfig{}, fmt.Errorf("redirect URI %q: must not carry userinfo, a query or a fragment", raw)
	}
	if !isLoopbackHost(u.Hostname()) {
		return LoopbackConfig{}, fmt.Errorf("redirect URI %q: host must be localhost, 127.0.0.1 or [::1]", raw)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return LoopbackConfig{}, fmt.Errorf("redirect URI %q: needs an explicit port", raw)
	}
	path := u.EscapedPath()
	if path == "" || path == "/" {
		return LoopbackConfig{}, fmt.Errorf("redirect URI %q: needs a path", raw)
	}
	return LoopbackConfig{Host: u.Hostname(), Ports: []int{port}, Path: path}, nil
}

func isLoopbackHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// Callback waits on the loopback interface for the provider's redirect.
//
// Listen before building the authorize URL, so the redirect URI carries the
// port that was actually acquired.
type Callback struct {
	listeners   []net.Listener
	redirectURI string
	path        string
	appName     string
}

// Listen binds the first free port in cfg.Ports.
//
// For Host "localhost" it binds 127.0.0.1 and, when it can, [::1] on the same
// port, because a browser may resolve localhost to either.
func Listen(cfg LoopbackConfig) (*Callback, error) {
	host := cfg.Host
	if host == "" {
		host = "127.0.0.1"
	}
	if !isLoopbackHost(host) {
		return nil, fmt.Errorf("loopback redirect host must be 127.0.0.1, localhost or ::1, not %q", host)
	}
	path := cfg.Path
	if path == "" {
		path = "/callback"
	}
	ports := cfg.Ports
	if len(ports) == 0 {
		ports = []int{0}
	}
	primaryHost := "127.0.0.1"
	if host == "::1" {
		primaryHost = "::1"
	}

	var lastErr error
	for _, port := range ports {
		primary, err := net.Listen("tcp", net.JoinHostPort(primaryHost, strconv.Itoa(port)))
		if err != nil {
			lastErr = err
			continue
		}
		bound := primary.Addr().(*net.TCPAddr).Port
		listeners := []net.Listener{primary}
		if host == "localhost" {
			if v6, err := net.Listen("tcp", net.JoinHostPort("::1", strconv.Itoa(bound))); err == nil {
				listeners = append(listeners, v6)
			}
		}
		redirect := url.URL{Scheme: "http", Host: net.JoinHostPort(host, strconv.Itoa(bound)), Path: path}
		return &Callback{
			listeners: listeners, redirectURI: redirect.String(), path: path, appName: cfg.AppName,
		}, nil
	}
	return nil, fmt.Errorf("no free port for the login redirect (tried %v): %w", ports, lastErr)
}

// RedirectURI is the callback URL to put in the authorization request.
func (c *Callback) RedirectURI() string { return c.redirectURI }

// Close releases the port. Safe after Wait, which closes on return.
func (c *Callback) Close() {
	for _, l := range c.listeners {
		_ = l.Close()
	}
}

type callbackResult struct {
	code string
	err  error
}

// Wait serves until the redirect for req lands, then returns its code.
//
// Only a request carrying req's state can end the wait. Anything else on the
// loopback port — another local process, a web page aiming a request at it, a
// stale tab from an earlier attempt — gets a 400 and the wait goes on, so it
// can neither abort the login nor slip a code of its own into it. The
// listener is closed when Wait returns.
func (c *Callback) Wait(ctx context.Context, req AuthCodeRequest, timeout time.Duration) (string, error) {
	results := make(chan callbackResult, 1)
	var once sync.Once
	settle := func(r callbackResult) { once.Do(func() { results <- r }) }

	server := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != c.path || r.Method != http.MethodGet {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			q := r.URL.Query()
			if !stateMatches(q, req.State) {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = fmt.Fprint(w, page(c.appName, "Not this login",
					"This redirect does not belong to the login in progress."))
				return
			}
			code, err := redirectCode(q, req)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = fmt.Fprint(w, page(c.appName, "Login failed", err.Error()))
				settle(callbackResult{err: err})
				return
			}
			_, _ = fmt.Fprint(w, page(c.appName, "Logged in", "You can close this tab and return to the terminal."))
			settle(callbackResult{code: code})
		}),
	}
	for _, l := range c.listeners {
		go func() { _ = server.Serve(l) }()
	}
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
		c.Close()
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case r := <-results:
		return r.code, r.err
	case <-timer.C:
		return "", fmt.Errorf("login timed out after %s waiting for the browser redirect", timeout)
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// CodeFromRedirectURL reads the code out of a redirect URL a person pasted
// back, for hosts where the browser cannot reach this process's loopback port
// (an SSH session, a container) and the provider offers no device grant. The
// same checks apply as to a live redirect.
func CodeFromRedirectURL(raw string, req AuthCodeRequest) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("reading the pasted redirect URL: %w", err)
	}
	q := parsed.Query()
	if !stateMatches(q, req.State) {
		return "", errors.New("the pasted redirect does not belong to this login; start the login again")
	}
	return redirectCode(q, req)
}

func stateMatches(q url.Values, state string) bool {
	return state != "" && subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) == 1
}

// redirectCode reads a redirect whose state has already been matched.
//
// A provider that names itself in the redirect (RFC 9207 iss) must name the
// issuer the login was started against: a mismatch is a code from somewhere
// else, the mix-up attack that parameter exists to stop.
func redirectCode(q url.Values, req AuthCodeRequest) (string, error) {
	if iss := q.Get("iss"); iss != "" && req.Issuer != "" && !sameIssuer(iss, req.Issuer) {
		return "", fmt.Errorf("the login redirect came from issuer %q, not %q", iss, req.Issuer)
	}
	if providerErr := q.Get("error"); providerErr != "" {
		oauthErr := &Error{Code: providerErr, Description: q.Get("error_description")}
		if providerErr == "access_denied" {
			return "", fmt.Errorf("%w: %w", ErrDenied, oauthErr)
		}
		return "", fmt.Errorf("the identity provider refused the login: %w", oauthErr)
	}
	code := q.Get("code")
	if code == "" {
		return "", errors.New("the login redirect carried no authorization code")
	}
	return code, nil
}

func page(appName, heading, message string) string {
	title := appName
	if title == "" {
		title = heading
	}
	return fmt.Sprintf(`<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>%s</title></head>
<body style="font-family:system-ui;text-align:center;padding:60px">
<h2>%s</h2>
<p>%s</p>
</body></html>`, html.EscapeString(title), html.EscapeString(heading), html.EscapeString(message))
}
