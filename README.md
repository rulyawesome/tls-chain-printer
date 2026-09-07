# tls-chain-printer

A small Go utility for observing the certificate chain presented by a TLS
endpoint. It is intended for diagnostics and teaching: each link in the chain
is printed with its subject, issuer, role, and expiry date.

## Behaviour

- Accepts `host` or `host:port`; port 443 is assumed when omitted.
- Uses the standard library `crypto/tls` and `crypto/x509` packages only.
- Prints the chain in the order returned by the peer.
- Reports expiry relative to the fetch time, including expired links.
- `-json` emits the same data as an indented JSON object.
- `-insecure` disables verification for expired or self-signed endpoints.
- `-timeout` controls the TCP dial timeout; the default is 10 seconds.

## Usage

```sh
go run . example.org:443
```

```text
target: example.org:443
fetched: 2024-06-01T12:00:00Z

[0] CN=example.org
    issuer: CN=R3
    expires: 2024-09-01T00:00:00Z (92 days)
    role: leaf
    dns: example.org, www.example.org
```

For machine-readable output:

```sh
go run . -json example.org:443
```

## Caveats

- Verification is enabled by default; use `-insecure` only for inspection.
- The chain reflects what the server sends, not the full trust store.
- The tool does not perform revocation or policy checks.
- Dates are shown in UTC to keep comparisons stable.

## Tests

```sh
go test ./...
```
