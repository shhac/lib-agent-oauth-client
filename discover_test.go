package oauthclient

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/shhac/lib-agent-oauth-client/oauthclienttest"
)

func TestDiscover(t *testing.T) {
	idp := oauthclienttest.New(t)
	client, _ := testClient(t, idp, time.Now())

	provider, err := client.Discover(context.Background(), idp.Issuer())
	if err != nil {
		t.Fatalf("Discover: %v", err)
	}
	if provider.TokenEndpoint != idp.Issuer()+"/token" {
		t.Errorf("TokenEndpoint = %q", provider.TokenEndpoint)
	}
	if provider.DeviceAuthorizationEndpoint != idp.Issuer()+"/device" {
		t.Errorf("DeviceAuthorizationEndpoint = %q", provider.DeviceAuthorizationEndpoint)
	}
}

// A trailing slash on the issuer must not produce a double slash in the
// discovery URL, which some providers 404.
func TestDiscoverTolatesATrailingSlash(t *testing.T) {
	idp := oauthclienttest.New(t)
	client, _ := testClient(t, idp, time.Now())

	if _, err := client.Discover(context.Background(), idp.Issuer()+"/"); err != nil {
		t.Fatalf("Discover: %v", err)
	}
}

// A discovery document naming a different issuer is how a login gets sent to
// someone else's endpoints, so it is refused.
func TestDiscoverRefusesAMismatchedIssuer(t *testing.T) {
	idp := oauthclienttest.New(t)
	idp.AdvertisedIssuer = "https://evil.example"
	client, _ := testClient(t, idp, time.Now())

	if _, err := client.Discover(context.Background(), idp.Issuer()); err == nil {
		t.Fatal("a document naming another issuer was accepted")
	}
}

func TestDiscoverRefusesAPlainHTTPIssuer(t *testing.T) {
	client := &Client{}
	if _, err := client.Discover(context.Background(), "http://idp.example"); err == nil {
		t.Fatal("a plain http issuer was accepted")
	}
}

func TestDiscoverReportsAnUnreachableIssuer(t *testing.T) {
	client := &Client{HTTP: &http.Client{Timeout: time.Second}}
	if _, err := client.Discover(context.Background(), "https://127.0.0.1:1/idp"); err == nil {
		t.Fatal("an unreachable issuer was accepted")
	}
}

// The document is where a login's endpoints come from, so it is where a
// plain-http one has to be stopped: each row would otherwise send a password,
// a code or a refresh token over the wire in the clear.
func TestDiscoveryDocumentIsRefused(t *testing.T) {
	const issuer = "https://idp.example"
	good := discoveryDocument{
		Issuer:                      issuer,
		AuthorizationEndpoint:       issuer + "/authorize",
		TokenEndpoint:               issuer + "/token",
		DeviceAuthorizationEndpoint: issuer + "/device",
	}
	if p, err := good.provider(issuer); err != nil || !p.discovered || p.TokenEndpoint != good.TokenEndpoint {
		t.Fatalf("a sound document: %+v, %v", p, err)
	}

	tests := []struct {
		name   string
		change func(*discoveryDocument)
		want   string
	}{
		{"another issuer", func(d *discoveryDocument) { d.Issuer = "https://evil.example" }, "mismatched"},
		{"no issuer", func(d *discoveryDocument) { d.Issuer = "" }, "mismatched"},
		{"no token endpoint", func(d *discoveryDocument) { d.TokenEndpoint = "" }, "no token endpoint"},
		{"plain authorization endpoint", func(d *discoveryDocument) { d.AuthorizationEndpoint = "http://idp.example/a" }, "authorization endpoint"},
		{"plain token endpoint", func(d *discoveryDocument) { d.TokenEndpoint = "http://idp.example/t" }, "token endpoint"},
		{"plain device endpoint", func(d *discoveryDocument) { d.DeviceAuthorizationEndpoint = "http://idp.example/d" }, "device authorization endpoint"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			doc := good
			tt.change(&doc)
			_, err := doc.provider(issuer)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tt.want)
			}
		})
	}
}
