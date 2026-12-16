package oauthclient

import (
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/shhac/lib-agent-oauth-client/oauthclienttest"
)

// The worked example from RFC 7636 Appendix B.
func TestPKCEMatchesTheRFCExample(t *testing.T) {
	got := PKCEFromVerifier("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
	if got.Challenge != "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" {
		t.Fatalf("Challenge = %q", got.Challenge)
	}
}

func TestNewPKCEIsFreshAndInRange(t *testing.T) {
	a, err := NewPKCE()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := NewPKCE()
	if a.Verifier == b.Verifier {
		t.Fatal("two proof keys shared a verifier")
	}
	if n := len(a.Verifier); n < 43 || n > 128 {
		t.Fatalf("verifier length %d is outside RFC 7636's 43–128", n)
	}
	if strings.ContainsAny(a.Verifier, "+/=") {
		t.Fatalf("verifier %q is not base64url without padding", a.Verifier)
	}
}

func TestAuthorizeURL(t *testing.T) {
	p := testProvider()
	req, err := p.NewAuthCodeRequest("cli", "http://127.0.0.1:5000/callback", []string{"openid", "offline_access"})
	if err != nil {
		t.Fatal(err)
	}
	req.Extra = url.Values{"login_hint": {"pat@example.com"}, "client_id": {"attacker"}}

	raw, err := p.AuthorizeURL(req)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(raw)
	q := u.Query()
	want := map[string]string{
		"tenant":                "acme",
		"response_type":         "code",
		"client_id":             "cli",
		"redirect_uri":          "http://127.0.0.1:5000/callback",
		"scope":                 "openid offline_access",
		"state":                 req.State,
		"code_challenge":        req.PKCE.Challenge,
		"code_challenge_method": "S256",
		"login_hint":            "pat@example.com",
	}
	for key, value := range want {
		if q.Get(key) != value {
			t.Errorf("%s = %q, want %q", key, q.Get(key), value)
		}
	}
	if len(q["client_id"]) != 1 {
		t.Errorf("Extra added a second client_id: %v", q["client_id"])
	}
	if q.Get("code_verifier") != "" || strings.Contains(raw, req.PKCE.Verifier) {
		t.Error("the verifier leaked into the authorize URL")
	}
	if req.Issuer != p.Issuer {
		t.Errorf("request Issuer = %q, want the provider's", req.Issuer)
	}
}

func TestAuthorizeURLRefusesWhatItCannotDoSafely(t *testing.T) {
	good := testProvider()
	req, _ := good.NewAuthCodeRequest("cli", "http://127.0.0.1:5000/callback", nil)

	noEndpoint := good
	noEndpoint.AuthorizationEndpoint = ""
	if _, err := noEndpoint.AuthorizeURL(req); !errors.Is(err, ErrGrantUnsupported) {
		t.Errorf("no authorization endpoint: err = %v", err)
	}

	plainOnly := good
	plainOnly.CodeChallengeMethods = []string{"plain"}
	if _, err := plainOnly.AuthorizeURL(req); !errors.Is(err, ErrGrantUnsupported) {
		t.Errorf("plain-only PKCE: err = %v", err)
	}

	noState := req
	noState.State = ""
	if _, err := good.AuthorizeURL(noState); err == nil {
		t.Error("a request without state was accepted")
	}
}

// The whole login against the mock provider: listen, send the browser to the
// authorize URL, catch the redirect, redeem the code with the verifier.
func TestAuthCodeLoginEndToEnd(t *testing.T) {
	idp := oauthclienttest.New(t)
	idp.IncludeIssInRedirect = true
	client := &Client{HTTP: idp.Client()}
	ctx := context.Background()

	provider, req, code := loginCode(t, client, idp, []string{"openid"})
	token, err := client.ExchangeCode(ctx, provider, req, code)
	if err != nil {
		t.Fatalf("ExchangeCode: %v", err)
	}
	if token.AccessToken != "access-token" || token.RefreshToken != "refresh-token" {
		t.Fatalf("token = %+v", token)
	}
	if idp.LastForm.Get("code_verifier") != req.PKCE.Verifier {
		t.Error("the exchange did not send the verifier")
	}
}

// A code redeemed without the matching verifier is useless, which is the
// point of PKCE: whoever saw the redirect cannot spend what it carried.
func TestExchangeCodeFailsWithTheWrongVerifier(t *testing.T) {
	idp := oauthclienttest.New(t)
	client := &Client{HTTP: idp.Client()}
	ctx := context.Background()
	provider, req, code := loginCode(t, client, idp, nil)

	forged := req
	forged.PKCE = PKCEFromVerifier("someone-elses-verifier-that-is-long-enough-to-count")
	_, err := client.ExchangeCode(ctx, provider, forged, code)
	var oauthErr *Error
	if !errors.As(err, &oauthErr) || oauthErr.Code != "invalid_grant" {
		t.Fatalf("err = %v, want invalid_grant", err)
	}
}

func TestExchangeCodeNeedsACode(t *testing.T) {
	if _, err := (&Client{}).ExchangeCode(context.Background(), testProvider(), AuthCodeRequest{}, ""); err == nil {
		t.Fatal("an empty code was exchanged")
	}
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
