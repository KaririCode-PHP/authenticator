# ADR-002: Protocol-Agnostic Credential Extraction

## Status

Accepted — V4.0.0 · Revised V4.1.0 (breaking)

## Date

2026-03-03 · revised 2026-09-30

## Context

HTTP puts credentials in headers, query strings and TLS state; gRPC in
metadata; WebSocket clients in the upgrade request (browsers cannot set
headers on the WebSocket API). Validators must not care where a credential
came from, but *where* matters for trust: a header set by the client is not
evidence of anything.

### Prior Art

- **RFC 9110 §11.4/§11.6.2** — `Authorization: <scheme> <credentials>`; the
  scheme token is case-insensitive (§11.1).
- **RFC 6750 §2** — bearer tokens in the Authorization header; the URI query
  method "SHOULD NOT be used" (§2.3) because URLs are logged (§5.3).
- **Envoy XFCC / nginx `$ssl_client_*`** — TLS terminators forward the
  verified certificate in headers they overwrite.

## Decision

One extractor per protocol, composed with `ChainExtractor`; each returns null
for sources it does not understand.

| Extractor | Source | Precedence |
|---|---|---|
| `HttpCredentialExtractor` | PSR-7 request | Authorization Bearer/Basic → API key header → API key query (opt-in) → `client_certificate` request attribute |
| `MetadataCredentialExtractor` | gRPC request (`metadata` property, duck-typed) | `authorization: Bearer` → certificate metadata (opt-in) |
| `HandshakeCredentialExtractor` | WebSocket handshake headers | `authorization` → `access_token.<jwt>` subprotocol → `x-api-key` |

Scheme matching is delegated to `AuthenticationScheme::credentialsFrom()`,
one case-insensitive implementation for all three extractors.

### Revision 4.1.0

1. **Case-insensitive schemes.** `bearer x` was rejected in 4.0.0 (RFC 9110
   §11.1 violation).
2. **Query-string API keys are opt-in (breaking).** 4.0.0 read `?api_key=` by
   default. Pass `apiKeyQueryParam: 'api_key'` to keep the old behaviour
   (CWE-598, RFC 6750 §5.3).
3. **Certificate metadata is opt-in (breaking).** 4.0.0 turned client-sent
   `x-validated-client-cert` / `x-client-cert-dn` metadata into a certificate
   credential. Enable `trustCertificateMetadata: true` only behind
   kariricode/grpc's `MutualTlsInterceptor` in required mode or a proxy that
   strips client values.
4. **Type guards.** Non-string header/metadata values are ignored instead of
   raising TypeErrors; handshake header names are lowercased.
5. **Basic credentials** containing control characters are rejected
   (RFC 7617 §2).

**Erratum.** The 4.0.0 text said HTTP client certificates were read from
`$_SERVER` or an `X-Client-Cert` header. The code has always read the
`client_certificate` request attribute set by kariricode/http's
`ClientCertificateMiddleware` (properties `subjectDn`, `fingerprint`,
`issuerDn`, `serialNumber`, verified against http 4.0).

## Consequences

### Positive

- Secure defaults: nothing the client alone controls becomes a certificate or
  a logged secret without an explicit decision.
- One parsing rule for three protocols.

### Negative

- Breaking for deployments that relied on `?api_key=` or unprotected
  certificate metadata.
- Duck typing (`metadata->get()`, certificate properties) is checked at
  runtime only.

## Alternatives Considered

1. **Hard dependency on kariricode/http and kariricode/grpc** — rejected:
   the extractors would force both packages on every installation.
2. **Keep the permissive defaults and document them** — rejected: fail-closed
   defaults are a Spec V4.3 §20 tenet.

## References

- RFC 9110 §11.1, §11.4 — https://www.rfc-editor.org/rfc/rfc9110#section-11.1
- RFC 6750 §2.3, §5.3 — https://www.rfc-editor.org/rfc/rfc6750
- RFC 7617 §2 — https://www.rfc-editor.org/rfc/rfc7617#section-2
- RFC 6455 §4.1 — https://www.rfc-editor.org/rfc/rfc6455#section-4.1
- CWE-598 — https://cwe.mitre.org/data/definitions/598.html
- ARFA 1.3 — P4 (Protocol Agnosticism)
