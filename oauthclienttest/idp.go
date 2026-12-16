// Package oauthclienttest provides a mock OpenID provider for exercising the
// device grant, the authorization code grant with PKCE, and refresh.
//
// It is a real HTTPS server rather than a stubbed transport, so tests cover
// the actual request encoding, headers and status handling — the parts most
// likely to differ from a real provider. It is a package of its own, not a
// _test.go file, because the flows that use it span modules: this library and
// every CLI that logs in with it.
package oauthclienttest

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
)

// IDP is a mock OpenID provider. Set the exported knobs before driving it; the
// counters record what the client actually did. Read counters through their
// methods when requests may still be in flight.
type IDP struct {
	// PendingPolls is how many times the token endpoint answers
	// authorization_pending to a device poll before returning a token.
	PendingPolls int
	// SlowDownPolls is how many times it first asks the client to back off.
	SlowDownPolls int
	// TokenError, when set, is returned by the token endpoint instead of a
	// token, for as long as it is set.
	TokenError string
	// OmitDeviceEndpoint and OmitAuthorizeEndpoint drop a grant from
	// discovery, standing in for a provider that does not offer it.
	OmitDeviceEndpoint    bool
	OmitAuthorizeEndpoint bool
	// OmitDiscovery answers the discovery request with 404, standing in for a
	// provider that publishes no OpenID configuration.
	OmitDiscovery bool
	// RedirectTokenTo, when set, makes the token endpoint answer with a 307
	// to that URL, which an HTTP client replays the request body to.
	RedirectTokenTo string
	// AdvertisedIssuer, when set, is the issuer discovery claims instead of
	// the server's own URL.
	AdvertisedIssuer string
	// IncludeIssInRedirect adds RFC 9207's iss to the authorize redirect.
	IncludeIssInRedirect bool
	// AuthorizeError, when set, is sent back on the authorize redirect
	// instead of a code.
	AuthorizeError string
	// AccessToken and RefreshToken are what a successful exchange returns.
	AccessToken  string
	RefreshToken string
	// RotateRefresh makes every refresh issue a new refresh token and reject
	// the one it was given from then on, as providers with rotation do.
	RotateRefresh bool
	// ExpiresIn is the token lifetime in seconds; zero omits it entirely.
	ExpiresIn int

	// Polls counts token-endpoint requests; Refreshes counts the subset using
	// the refresh grant.
	Polls     int
	Refreshes int
	// DeviceForm and LastForm are the decoded request bodies, kept apart
	// because the token endpoint would otherwise overwrite what the device
	// request carried — the scopes among them. AuthorizeQuery is the last
	// authorize request.
	DeviceForm     url.Values
	LastForm       url.Values
	AuthorizeQuery url.Values

	mu           sync.Mutex
	server       *httptest.Server
	codes        map[string]url.Values
	issued       int
	validRefresh map[string]bool
}

// New starts a mock provider and registers its shutdown with the test.
func New(t *testing.T) *IDP {
	t.Helper()
	idp := &IDP{
		AccessToken:  "access-token",
		RefreshToken: "refresh-token",
		ExpiresIn:    3600,
		codes:        map[string]url.Values{},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", idp.discovery)
	mux.HandleFunc("/device", func(w http.ResponseWriter, r *http.Request) {
		form := readForm(t, r)
		idp.mu.Lock()
		idp.DeviceForm, idp.LastForm = form, form
		idp.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{
			"device_code":               "dev-code",
			"user_code":                 "WDJB-MJHT",
			"verification_uri":          idp.server.URL + "/activate",
			"verification_uri_complete": idp.server.URL + "/activate?user_code=WDJB-MJHT",
			"expires_in":                600,
			"interval":                  5,
		})
	})
	mux.HandleFunc("/authorize", idp.authorize)
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		idp.mu.Lock()
		redirect := idp.RedirectTokenTo
		idp.mu.Unlock()
		if redirect != "" {
			http.Redirect(w, r, redirect, http.StatusTemporaryRedirect)
			return
		}
		idp.token(w, readForm(t, r))
	})

	// TLS, because a real issuer is https: a caller has to be handed Client()
	// to trust the certificate, which is the seam this exists to exercise.
	idp.server = httptest.NewTLSServer(mux)
	t.Cleanup(idp.server.Close)
	return idp
}

// Issuer is the provider's issuer URL, for discovery.
func (i *IDP) Issuer() string { return i.server.URL }

// Client is an HTTP client that trusts this provider's certificate.
func (i *IDP) Client() *http.Client { return i.server.Client() }

// RefreshCount is Refreshes, safe to read while requests are in flight.
func (i *IDP) RefreshCount() int {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.Refreshes
}

// TokenEndpoint is the provider's token endpoint, for a caller configuring
// the provider by hand instead of discovering it.
func (i *IDP) TokenEndpoint() string { return i.server.URL + "/token" }

// AuthorizeEndpoint is the provider's authorization endpoint.
func (i *IDP) AuthorizeEndpoint() string { return i.server.URL + "/authorize" }

func (i *IDP) discovery(w http.ResponseWriter, r *http.Request) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.OmitDiscovery {
		http.NotFound(w, r)
		return
	}
	issuer := i.server.URL
	if i.AdvertisedIssuer != "" {
		issuer = i.AdvertisedIssuer
	}
	doc := map[string]any{
		"issuer":                           issuer,
		"token_endpoint":                   i.server.URL + "/token",
		"code_challenge_methods_supported": []string{"S256"},
	}
	if !i.OmitDeviceEndpoint {
		doc["device_authorization_endpoint"] = i.server.URL + "/device"
	}
	if !i.OmitAuthorizeEndpoint {
		doc["authorization_endpoint"] = i.server.URL + "/authorize"
	}
	writeJSON(w, http.StatusOK, doc)
}

// authorize stands in for the person logging in: it approves at once and
// redirects back with a code bound to the request's PKCE challenge.
func (i *IDP) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	i.mu.Lock()
	i.AuthorizeQuery = q
	i.issued++
	code := fmt.Sprintf("auth-code-%d", i.issued)
	i.codes[code] = q
	authErr, withIss := i.AuthorizeError, i.IncludeIssInRedirect
	i.mu.Unlock()

	redirect, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || redirect.Scheme == "" {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	back := redirect.Query()
	back.Set("state", q.Get("state"))
	if authErr != "" {
		back.Set("error", authErr)
	} else {
		back.Set("code", code)
	}
	if withIss {
		back.Set("iss", i.server.URL)
	}
	redirect.RawQuery = back.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}

func (i *IDP) token(w http.ResponseWriter, form url.Values) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.Polls++
	i.LastForm = form
	grant := form.Get("grant_type")
	if grant == "refresh_token" {
		i.Refreshes++
	}

	if i.TokenError != "" {
		// 400 is what RFC 6749 specifies and what most providers send.
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": i.TokenError})
		return
	}
	switch grant {
	case "urn:ietf:params:oauth:grant-type:device_code":
		if i.SlowDownPolls > 0 {
			i.SlowDownPolls--
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "slow_down"})
			return
		}
		if i.PendingPolls > 0 {
			i.PendingPolls--
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "authorization_pending"})
			return
		}
	case "authorization_code":
		if reason := i.checkCode(form); reason != "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "invalid_grant", "error_description": reason,
			})
			return
		}
	case "refresh_token":
		if i.RotateRefresh && !i.refreshValid(form.Get("refresh_token")) {
			writeJSON(w, http.StatusBadRequest, map[string]string{
				"error": "invalid_grant", "error_description": "refresh token already used",
			})
			return
		}
	}
	i.writeToken(w, grant)
}

// checkCode is the server half of PKCE: the code must exist, be redeemed
// once, by the client and redirect URI it was issued to, with the verifier
// whose S256 hash is the challenge the authorize request carried.
func (i *IDP) checkCode(form url.Values) string {
	issued, ok := i.codes[form.Get("code")]
	if !ok {
		return "unknown or already used code"
	}
	delete(i.codes, form.Get("code"))
	if form.Get("redirect_uri") != issued.Get("redirect_uri") {
		return "redirect_uri does not match the authorize request"
	}
	if form.Get("client_id") != issued.Get("client_id") {
		return "client_id does not match the authorize request"
	}
	sum := sha256.Sum256([]byte(form.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != issued.Get("code_challenge") {
		return "code_verifier does not match the code_challenge"
	}
	return ""
}

func (i *IDP) refreshValid(token string) bool {
	if i.validRefresh == nil {
		i.validRefresh = map[string]bool{i.RefreshToken: true}
	}
	return i.validRefresh[token]
}

func (i *IDP) writeToken(w http.ResponseWriter, grant string) {
	body := map[string]any{"access_token": i.AccessToken}
	refresh := i.RefreshToken
	if i.RotateRefresh && grant == "refresh_token" {
		i.issued++
		refresh = fmt.Sprintf("refresh-token-%d", i.issued)
		i.validRefresh = map[string]bool{refresh: true}
		body["access_token"] = fmt.Sprintf("%s-%d", i.AccessToken, i.issued)
	}
	if refresh != "" {
		body["refresh_token"] = refresh
	}
	if i.ExpiresIn > 0 {
		body["expires_in"] = i.ExpiresIn
	}
	writeJSON(w, http.StatusOK, body)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func readForm(t *testing.T, r *http.Request) url.Values {
	t.Helper()
	if err := r.ParseForm(); err != nil {
		t.Errorf("parse form: %v", err)
	}
	return r.PostForm
}
