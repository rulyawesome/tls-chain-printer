package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

func renderText(chain *Chain) string {
	var b strings.Builder
	fmt.Fprintf(&b, "target: %s\n", chain.Target)
	fmt.Fprintf(&b, "fetched: %s\n", chain.FetchedAt.Format(time.RFC3339))
	for i, cert := range chain.Certs {
		fmt.Fprintf(&b, "\n[%d] %s\n", i, cert.Subject)
		fmt.Fprintf(&b, "    issuer: %s\n", cert.Issuer)
		fmt.Fprintf(&b, "    expires: %s (%s)\n", cert.NotAfter.Format(time.RFC3339), expiryLabel(cert.NotAfter, chain.FetchedAt))
		if cert.IsCA {
			fmt.Fprintln(&b, "    role: CA")
		} else {
			fmt.Fprintln(&b, "    role: leaf")
		}
		if len(cert.DNSNames) > 0 {
			fmt.Fprintf(&b, "    dns: %s\n", strings.Join(cert.DNSNames, ", "))
		}
	}
	return b.String()
}

func expiryLabel(notAfter, now time.Time) string {
	if !notAfter.After(now) {
		return "expired"
	}
	days := int(notAfter.Sub(now).Hours() / 24)
	switch days {
	case 0:
		return "expires today"
	case 1:
		return "1 day"
	default:
		return fmt.Sprintf("%d days", days)
	}
}

func renderJSON(chain *Chain) (string, error) {
	data, err := json.MarshalIndent(chain, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data) + "\n", nil
}
