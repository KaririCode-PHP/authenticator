# ADR-016: Hardening after a Full Review, and Signing Key Rotation

## Status

Accepted — V7.2.0

## Date

2026-12-21

## Context

A review of every source file against the threat model of SECURITY.md found
places where the code did less than the documents promise. Each was reproduced
before it was changed.

| # | Found | Consequence |
|---|---|---|
| 1 | `ClientCertCredential::commonName()` took the first text `CN=` anywhere in the DN | `O=Acme\,CN=admin,CN=mallory` had the common name `admin`, and `cnRoleMapping` gave it the roles of `admin` (CWE-290) |
| 2 | `JwtValidator` with a `ReplayGuard` accepted a token without `jti` | the token could be replayed; ADR-005 decision 3 asks for a `jti` when replay protection is on |
| 3 | `HibpBreachedPasswordChecker` read any body with status 200 as a range, and cached it for a day | an empty body or a captive portal's page meant "not breached": the policy failed open |
| 4 | `RedisOpaqueTokenStorage::deleteAll()` deleted the whole index of the subject | a token stored between the read and the delete lost its index entry, so no later `deleteAll()` reached it |
| 5 | `JwtTokens::refresh()` claimed the token before it read the account | a user store that failed once turned the client's retry into a "reuse", which revoked the family |
| 6 | Address limits were keyed by the whole IPv6 address | one host owns a /64, 2^64 addresses, so its limit never filled |
| 7 | `InMemoryCounterStore` and `InMemoryOpaqueTokenStorage` dropped an expired entry only when it was read | a long-running process kept a counter for every principal ever tried |
| 8 | `JwtIssuer` verified with the current key only | replacing the signing key ended every login at once |

## Decision

1. The common name is the value of a `CN` attribute. In RFC 4514 notation the
   DN is split at `,` and `+` outside escapes and quoted strings, the value is
   unescaped, and a DN that does not parse has no common name. The OpenSSL
   notation escapes nothing: with more than one `CN` the name is ambiguous and
   empty (the amendment below goes further). An empty name maps to no role.
2. With a `ReplayGuard`, a token without a non-empty string `jti` is
   `MalformedCredential`.
3. A range starts with an entry (35 hexadecimal digits, `:`, a count). Any
   other body refuses the password (8892) and is not cached; a cached text that
   is no range is fetched again.
4. `deleteAll()` removes from the index only the tokens it read (`ZREM`).
5. `refresh()` checks for reuse, reads the account, then claims the token. The
   claim stays atomic, so one of two concurrent exchanges succeeds and the
   other revokes the family, as before.
6. `Core\Security\ClientNetwork` maps an IPv6 address to its /64 and an
   IPv4-mapped one to its IPv4 address, for `LoginGuard` and
   `CredentialStuffingDetector`. IPv4 keys do not change.
7. Both stores drop expired entries every 100 writes, as `InMemoryReplayGuard`
   does, and report `size()`.
8. `JwtIssuer` takes `$retiredKeys`, a list of `RetiredKey` (kid, algorithm,
   verification key). They verify and never sign, so the old private key can be
   destroyed. It is the fifth parameter of the constructor, optional and last:
   an accepted exception to the budget of four (`ArfaConformanceTest`).

The Redis stores run against a Redis server in CI, and `PdoOpaqueTokenStorage`
against PostgreSQL, MySQL and MariaDB: mocks could not show finding 4.

## Consequences

- No signature changes for existing callers; codes and messages stay.
- Stricter: tokens without `jti` fail under a `ReplayGuard`; a certificate
  whose role came from text inside another attribute loses it; a CN with a
  slash (`CN=host/db`) is now read whole, so a mapping keyed by the part before
  the slash needs the full name.
- IPv6 clients of one /64 share an address limit. Limits already counted under
  the old keys start over once.
- A client that never received the answer to a refresh still revokes its family
  when it retries. A grace period, as `RememberMe` has, would answer a thief
  too; it stays out.

## Amendment: no common name from the OpenSSL notation (8.0.0, 2027-01-01)

Decision 1 took one `CN` in the OpenSSL notation as certain. It is not:
`/O=Acme/CN=admin` is the name of a certificate with the organization `Acme` and
the common name `admin`, and also of one without a common name whose organization
is `Acme/CN=admin`. Whoever could choose the organization in a certificate could
choose its role (CWE-290).

`ClientCertCredential::commonName()` is now empty for every name that begins with
`/`, and `ClientCertValidator` gives no role or scope to an empty name, not even
when `cnRoleMapping` has the key `''`. DN allowlists compare the whole text, in
either notation, and fingerprints do not depend on it; both stay as they were.

A deployment that took roles from such names changes its TLS terminator to
RFC 4514: nginx sends `$ssl_client_s_dn`, not `$ssl_client_s_dn_legacy`; Apache
runs without `SSLOptions +LegacyDNStringFormat`; HAProxy uses
`ssl_c_s_dn(,0,rfc2253)`. The entries of `allowedDns` change with it. Trying to
tell the two certificates apart was rejected: the text holds nothing to do it
with.

## Alternatives Considered

- **Bind retired keys by passing old signers.** Rejected: it would keep the old
  private key in memory for as long as its tokens live.
- **Make the IPv6 prefix configurable.** Rejected for now: /64 is the smallest
  network assigned to a host; a limiter can still be stricter per principal.
- **Refuse certificates with an ambiguous CN.** Rejected: DN allowlists and
  fingerprints do not depend on it; only the role mapping does.

## ARFA 1.3

P1 (Immutable State Transformation): the common name, the client network and
the retired keys are pure values.

## References

- ADR-002, ADR-005, ADR-008, ADR-012.
- RFC 4291 §2.5.1, RFC 4514 §2, RFC 7517 §4.5, RFC 7519 §4.1.7, RFC 9700
  §4.14.2; CWE-290.
- Have I Been Pwned API v3 — https://haveibeenpwned.com/API/v3#PwnedPasswords
