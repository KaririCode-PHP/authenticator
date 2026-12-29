# ADR-005: JWT Validation Hardening (RFC 8725)

## Status

Accepted — V4.1.0 (breaking) · Decision 1 extended by ADR-017 (V7.2.1)

## Date

2026-09-30

## Context

A probe run against 4.0.0 on PHP 8.4.23 (2026-09-30) showed that
`JwtValidator` accepted:

| Input | 4.0.0 result | Requirement violated |
|---|---|---|
| HS256 token signed with the RSA **public** key, allowlist `[RS256, HS256]` | valid | RFC 8725 §3.1; ASVS 5.0 9.1.2 |
| `exp: "never"` | valid (check skipped) | RFC 7519 §4.1.4 |
| no `exp` | valid forever | ASVS 5.0 9.2.1 (by policy) |
| `crit: ["x-unknown"]` | valid | RFC 7515 §4.1.11 |
| 16-byte HMAC key | valid | RFC 7518 §3.2 |
| `kid: 123` | TypeError → 503 | robustness (attacker-triggered 503) |

and that the single-key fallback always threw (`reset()` on a readonly
property), turning valid tokens into 503 responses.

### Prior Art

- **RFC 8725 (JWT BCP)** — algorithm verification, one algorithm per key
  (§3.1), key entropy (§3.5), issuer/audience validation (§3.8–3.9), explicit
  typing (§3.11).
- **OWASP ASVS 5.0 V9** — 9.1.1 verify before use, 9.1.2 allowlist and extra
  controls when symmetric and asymmetric algorithms are mixed, 9.1.3 keys only
  from trusted configuration, 9.2.1–9.2.3 validity window, type, audience.
- **Microsoft.IdentityModel** — `RequireExpirationTime = true` by default.

## Decision

1. **Key/algorithm binding.** HS* never accepts a PEM key and requires at
   least 32/48/64 bytes; RS* requires an RSA key of ≥ 2048 bits (RFC 7518
   §3.3); ES* requires an EC key on the matching curve. This is the
   "additional control against key confusion" ASVS 9.1.2 asks for.
2. **Header discipline.** `alg` and `kid` must be strings; any `crit` is
   rejected (no extensions are understood); `typ` is checked when the policy
   names a type (`at+jwt`, RFC 9068).
3. **Claims.** `exp`/`nbf` must be JSON numbers (NumericDate); `exp` is
   required unless `requireExpiration: false`; audiences are an allowlist;
   `jti` must be a non-empty string when replay protection is on.
4. **Encoding.** base64url segments must use the URL-safe alphabet without
   padding and be canonical.
5. **Configuration fails fast** (`ConfigurationException` 8400–8404): empty
   key map, empty key, empty or unsupported allowlist (`none` is not
   supported), clock skew outside 0–300 s (RFC 7519: "a few minutes").
6. **Parameter object.** Policy fields moved to `JwtValidationPolicy`; the
   constructor is `JwtValidator(keys, policy, replayGuard, clock)` — four
   parameters (Spec V4.3 §13). Time comes from a PSR-20 clock.

Keys come only from configuration; `jku`, `x5u` and `jwk` are ignored
(ASVS 9.1.3).

## Consequences

### Positive

- Every row of the table above is now rejected; `FailClosedTest` keeps it so.
- Misconfiguration surfaces at boot with a stable code.

### Negative

- Breaking: constructor signature; tokens without `exp` are rejected by
  default; HMAC secrets shorter than the hash output stop working.
- Key checks parse the PEM on each validation (no cache; the class is
  readonly by design).

## Alternatives Considered

1. **Per-key algorithm map** (`kid → [alg, key]`) — the exact RFC 8725 §3.1
   model; deferred: it changes key configuration for every user. Family
   binding closes the known confusion attacks.
2. **Forbid mixed symmetric/asymmetric allowlists** — rejected: legitimate
   during migrations; binding makes it safe.

## References

- RFC 8725 — https://www.rfc-editor.org/rfc/rfc8725
- RFC 7515 §4.1.11, RFC 7518 §3.2–3.4, RFC 7519 §4.1.4–4.1.7, RFC 9068
- OWASP ASVS 5.0 V9 — https://github.com/OWASP/ASVS/blob/master/5.0/en/0x18-V9-Self-contained-Tokens.md
- PSR-20 Clock — https://www.php-fig.org/psr/psr-20/
- ARFA 1.3 — P1 (immutable policy), Spec V4.3 §13, §20
