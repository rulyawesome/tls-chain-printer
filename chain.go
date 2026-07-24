package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"time"
)

type CertInfo struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	DNSNames  []string  `json:"dns_names,omitempty"`
	IsCA      bool      `json:"is_ca"`
}

type Chain struct {
	Target    string     `json:"target"`
	FetchedAt time.Time  `json:"fetched_at"`
	Certs     []CertInfo `json:"certs"`
}

func parseTarget(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", fmt.Errorf("empty target")
	}
	if strings.Contains(raw, "://") {
		return "", fmt.Errorf("target must be host[:port]")
	}
	if _, _, err := net.SplitHostPort(raw); err == nil {
		return raw, nil
	}
	if strings.HasPrefix(raw, "[") && strings.HasSuffix(raw, "]") {
		return raw + ":443", nil
	}
	return net.JoinHostPort(raw, "443"), nil
}

func serverName(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

func fetchChain(raw string, insecure bool, timeout time.Duration) (*Chain, error) {
	addr, err := parseTarget(raw)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: timeout}
	config := &tls.Config{
		ServerName:         serverName(addr),
		InsecureSkipVerify: insecure,
	}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, config)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", addr, err)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, fmt.Errorf("no peer certificates")
	}
	certs := make([]CertInfo, 0, len(state.PeerCertificates))
	for _, cert := range state.PeerCertificates {
		certs = append(certs, certInfo(cert))
	}
	return &Chain{
		Target:    addr,
		FetchedAt: time.Now().UTC(),
		Certs:     certs,
	}, nil
}

func certInfo(cert *x509.Certificate) CertInfo {
	return CertInfo{
		Subject:   cert.Subject.String(),
		Issuer:    cert.Issuer.String(),
		NotBefore: cert.NotBefore.UTC(),
		NotAfter:  cert.NotAfter.UTC(),
		DNSNames:  append([]string(nil), cert.DNSNames...),
		IsCA:      cert.IsCA,
	}
}
