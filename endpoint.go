package oauthclient

import (
	"fmt"
	"net/url"
	"strings"
)

// requireSecure is the transport rule for anything a login or a credential
// touches: https, with the one exception of a loopback host, which never
// leaves the machine and is what a test provider runs on.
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

func isLoopbackHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// sameIssuer compares issuer identifiers. A single trailing slash is not a
// difference: providers publish both forms, and people paste both.
func sameIssuer(advertised, requested string) bool {
	if advertised == "" {
		return false
	}
	return strings.TrimSuffix(advertised, "/") == strings.TrimSuffix(requested, "/")
}
