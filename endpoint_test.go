package oauthclient

import "testing"

// One trailing slash on either side is the same issuer; anything else is not.
func TestSameIssuer(t *testing.T) {
	cases := []struct {
		advertised, requested string
		want                  bool
	}{
		{"https://oauth.id.jumpcloud.com/", "https://oauth.id.jumpcloud.com", true},
		{"https://oauth.id.jumpcloud.com", "https://oauth.id.jumpcloud.com/", true},
		{"https://idp.example/tenant", "https://idp.example/tenant/", true},
		{"https://idp.example/tenant", "https://idp.example/other", false},
		{"https://idp.example//", "https://idp.example", false},
		{"", "https://idp.example", false},
	}
	for _, c := range cases {
		if got := sameIssuer(c.advertised, c.requested); got != c.want {
			t.Errorf("sameIssuer(%q, %q) = %v, want %v", c.advertised, c.requested, got, c.want)
		}
	}
}

// Tokens and codes travel to these URLs, so plain http is refused except on
// the loopback interface.
func TestRequireSecure(t *testing.T) {
	cases := map[string]bool{
		"https://oauth.id.jumpcloud.com/": true,
		"http://127.0.0.1:8080":           true,
		"http://localhost:9000/x":         true,
		"http://[::1]:9000":               true,
		"http://idp.example":              false,
		"http://localhost.evil.example":   false,
		"ftp://idp.example":               false,
		"https://":                        false,
		"javascript:alert(1)":             false,
	}
	for raw, ok := range cases {
		if err := requireSecure("issuer", raw); (err == nil) != ok {
			t.Errorf("requireSecure(%q) = %v, want ok=%v", raw, err, ok)
		}
	}
}
