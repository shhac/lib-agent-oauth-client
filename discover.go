package oauthclient

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// Provider is the subset of an issuer's metadata this client needs.
type Provider struct {
	Issuer                      string
	AuthorizationEndpoint       string
	TokenEndpoint               string
	DeviceAuthorizationEndpoint string
	// CodeChallengeMethods is what the provider advertises; empty means it did
	// not say, which many providers that do support S256 leave out.
	CodeChallengeMethods []string
}

// SupportsDevice reports whether the provider offers the device authorization
// grant (RFC 8628).
func (p Provider) SupportsDevice() bool { return p.DeviceAuthorizationEndpoint != "" }

// SupportsAuthCode reports whether the provider offers the authorization code
// grant with S256 PKCE.
func (p Provider) SupportsAuthCode() bool {
	if p.AuthorizationEndpoint == "" {
		return false
	}
	return len(p.CodeChallengeMethods) == 0 || slices.Contains(p.CodeChallengeMethods, "S256")
}

// Discover reads the issuer's OpenID configuration.
//
// The document must name the issuer it was fetched for (OpenID Connect
// Discovery §4.3). Without that check a document served from one origin could
// send the login, and the tokens, to endpoints belonging to another. A single
// trailing slash is not a difference: providers publish both forms, and people
// paste both.
//
// The issuer and every endpoint must be https. The one exception is a
// loopback host, which never leaves the machine and is what a test provider
// runs on.
func (c *Client) Discover(ctx context.Context, issuer string) (Provider, error) {
	if err := requireSecure("issuer", issuer); err != nil {
		return Provider{}, err
	}
	endpoint := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return Provider{}, fmt.Errorf("building the discovery request for %q: %w", issuer, err)
	}

	var doc struct {
		Issuer                        string   `json:"issuer"`
		AuthorizationEndpoint         string   `json:"authorization_endpoint"`
		TokenEndpoint                 string   `json:"token_endpoint"`
		DeviceAuthorizationEndpoint   string   `json:"device_authorization_endpoint"`
		CodeChallengeMethodsSupported []string `json:"code_challenge_methods_supported"`
	}
	if err := c.do(req, &doc); err != nil {
		return Provider{}, fmt.Errorf("discovering %q: %w", issuer, err)
	}
	if !sameIssuer(doc.Issuer, issuer) {
		return Provider{}, fmt.Errorf(
			"identity provider %q describes itself as issuer %q; refusing a mismatched discovery document",
			issuer, doc.Issuer)
	}
	if doc.TokenEndpoint == "" {
		return Provider{}, fmt.Errorf("identity provider %q advertises no token endpoint", issuer)
	}
	endpoints := map[string]string{
		"authorization endpoint":        doc.AuthorizationEndpoint,
		"token endpoint":                doc.TokenEndpoint,
		"device authorization endpoint": doc.DeviceAuthorizationEndpoint,
	}
	for name, raw := range endpoints {
		if raw == "" {
			continue
		}
		if err := requireSecure(name, raw); err != nil {
			return Provider{}, fmt.Errorf("identity provider %q: %w", issuer, err)
		}
	}
	return Provider{
		Issuer:                      doc.Issuer,
		AuthorizationEndpoint:       doc.AuthorizationEndpoint,
		TokenEndpoint:               doc.TokenEndpoint,
		DeviceAuthorizationEndpoint: doc.DeviceAuthorizationEndpoint,
		CodeChallengeMethods:        doc.CodeChallengeMethodsSupported,
	}, nil
}

func sameIssuer(advertised, requested string) bool {
	if advertised == "" {
		return false
	}
	return strings.TrimSuffix(advertised, "/") == strings.TrimSuffix(requested, "/")
}

func requireSecure(name, raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s %q: %w", name, raw, err)
	}
	if u.Scheme == "https" && u.Host != "" {
		return nil
	}
	if u.Scheme == "http" && isLoopbackHost(u.Hostname()) {
		return nil
	}
	return fmt.Errorf("%s %q must be an https URL", name, raw)
}
