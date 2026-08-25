package main

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func sampleChain(now time.Time) *Chain {
	return &Chain{
		Target:    "example.org:443",
		FetchedAt: now,
		Certs: []CertInfo{
			{
				Subject:   "CN=leaf.example",
				Issuer:    "CN=root.example",
				NotBefore: now.Add(-24 * time.Hour),
				NotAfter:  now.Add(48 * time.Hour),
				DNSNames:  []string{"leaf.example"},
				IsCA:      false,
			},
			{
				Subject:   "CN=root.example",
				Issuer:    "CN=root.example",
				NotBefore: now.Add(-24 * time.Hour),
				NotAfter:  now.Add(240 * time.Hour),
				IsCA:      true,
			},
		},
	}
}

func TestParseTarget(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"example.org", "example.org:443"},
		{"example.org:8443", "example.org:8443"},
		{"[::1]", "[::1]:443"},
		{"::1", "[::1]:443"},
	}
	for _, tc := range cases {
		got, err := parseTarget(tc.in)
		if err != nil {
			t.Fatalf("parseTarget(%q): %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("parseTarget(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestParseTargetRejectsURL(t *testing.T) {
	if _, err := parseTarget("https://example.org"); err == nil {
		t.Fatal("expected scheme rejection")
	}
	if _, err := parseTarget("   "); err == nil {
		t.Fatal("expected empty rejection")
	}
}

func TestCertInfoCopiesDNSNames(t *testing.T) {
	now := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	cert := &x509.Certificate{
		Subject:   pkix.Name{CommonName: "leaf.example"},
		Issuer:    pkix.Name{CommonName: "root.example"},
		NotBefore: now,
		NotAfter:  now.Add(24 * time.Hour),
		DNSNames:  []string{"leaf.example", "www.example.org"},
		IsCA:      false,
	}
	info := certInfo(cert)
	if info.Subject != "CN=leaf.example" {
		t.Fatalf("unexpected subject: %q", info.Subject)
	}
	info.DNSNames[0] = "changed.example"
	if cert.DNSNames[0] != "leaf.example" {
		t.Fatal("DNS names were not copied")
	}
}

func TestExpiryLabel(t *testing.T) {
	now := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		at   time.Time
		want string
	}{
		{now.Add(-time.Hour), "expired"},
		{now.Add(2 * time.Hour), "expires today"},
		{now.Add(25 * time.Hour), "1 day"},
		{now.Add(72 * time.Hour), "3 days"},
	}
	for _, tc := range cases {
		if got := expiryLabel(tc.at, now); got != tc.want {
			t.Fatalf("expiryLabel(%s) = %q, want %q", tc.at, got, tc.want)
		}
	}
}

func TestRenderTextIncludesExpiry(t *testing.T) {
	now := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	out := renderText(sampleChain(now))
	for _, want := range []string{"target: example.org:443", "[0] CN=leaf.example", "expires:", "2 days", "role: CA"} {
		if !strings.Contains(out, want) {
			t.Fatalf("renderText missing %q in:\n%s", want, out)
		}
	}
}

func TestRenderJSONShape(t *testing.T) {
	now := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	out, err := renderJSON(sampleChain(now))
	if err != nil {
		t.Fatalf("renderJSON: %v", err)
	}
	var decoded Chain
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(decoded.Certs) != 2 {
		t.Fatalf("cert count = %d, want 2", len(decoded.Certs))
	}
	if !decoded.Certs[1].IsCA {
		t.Fatal("expected second certificate to be CA")
	}
}
