# ADR-012: The Login Layer Joins — the Merge of ADR-010, Executed

## Status

Accepted — V5.0.0

## Date

2026-12-07

## Context

ADR-010 decided on one `kariricode/authenticator` with two layers and set
the merge rules. The login code base (KC Authenticator 4.1, 109 source
files, about 9,300 lines) was ported in seven stages on the branch
`feat/login-layer`, each stage passing every gate of Spec v4.3.3 §29.1
before its commit: S1 exceptions, enums and value objects; S2 hashing,
password policy and lockout; S3 token issuance; S4 MFA; S5 sessions,
remember-me and trusted devices; S6 the login flow and social login; S7
documentation and release.

Porting meant re-deciding parts of ADR-010 and of the 4.1 design. This
record lists what was done, what changed against ADR-010, and what was
left out.

## Decision

### Shape of the package

| Item | Decision |
|---|---|
| Version | **5.0.0** is the first tag. 4.2.0 was never tagged: nobody requires it, and the merge breaks both code bases' users. |
| Layout | Verification directories unchanged. Login directories at the root: `Core`, `Provider`, `Security`, `Token`, `Session`, `Mfa`, `Event`, `Bridge`; shared `Contract`, `Enum`, `Exception`, `Result`, `ValueObject`. 129 source files. |
| Renames (ADR-010) | login `Contract\Authenticator` → `Contract\Login`; `Contract\IdentityProvider` (user lookup) → `Contract\UserProvider`; `ValueObject\AuthenticationResult` → `Result\LoginResult`; `Enum\AuthenticationStatus` → `Enum\LoginStatus`. |
| Identity | Only `Identity\Identity`. `UserProvider` returns `ValueObject\UserAccount`, which holds the password hash; `UserAccount::identity()` builds the identity with `tid`, `email` and `auth_time` claims and never copies the hash (4.1 kept it in the identity's attributes, from where it could reach sessions and tokens). New schemes: `AuthenticationScheme::Password` and `::Federated`. |
| Deprecations | `Contract\Identity`, deprecated in 4.2.0, is removed as announced; type against `KaririCode\Contract\Security\Identity`. |

### Error codes — changed against ADR-010

ADR-010 moved the login codes 7010–7109 to 8500–8599. kariricode/
processor-pipeline already throws from 8500–8599, so the registry
(CODE-BLOCKS.md of kariricode/exception) gave the login layer
**8800–8899** instead: each 4.1 code shifts by **+1790** (7010 → 8800 …
7109 → 8899). `extra.kariricode.error-code-range` reads `AU 8400–8499,
8800–8899`. 8880–8889 belong to `ConfigurationException`, which both
layers share.

Codes nothing raises were pruned before the first release:
`TokenExpiredException` (expiry is the verification layer's
`FailureReason::Expired`), `SessionExpiredException` (`Sessions::resume()`
answers null), `MfaRequiredException` (`LoginResult::mfaRequired()` carries
the challenge), four `TokenRevokedException` factories (other revocations
are `FailureReason::Revoked`), three `MfaFailedException` factories,
`RateLimitExceededException::mfa()` and `LoginFailedException::
refreshSubjectMismatch()`. The kept codes keep their +1790 numbers, so a
4.1 code still maps by arithmetic.

### Rules the port followed

| Rule | Decision |
|---|---|
| Exceptions | One root, `AuthenticatorException`. Login failures implement no contract family, since none maps to 401, 423 or 429 (ADR-009); `PasswordPolicyViolationException` joins `Validation`; `ConfigurationException` stays `Configuration`. Login failures travel inside `LoginResult` and are not thrown. |
| Time | PSR-20 everywhere, `?ClockInterface $clock = null` with the system clock as default. |
| Randomness | **Declared exception to Spec §19.2.** Secrets — session, remember-me, device and challenge tokens, `jti`, refresh families, TOTP secrets, recovery codes, PKCE verifiers, OAuth states — come from `random_bytes()`, never from an injected engine: a seeded or non-cryptographic engine passed by mistake would make every secret predictable (CWE-330, CWE-338), and NIST SP 800-63B-4 §5.1 asks for an approved random bit generator. Tests assert format, uniqueness and storage by hash instead of exact values. The cache's ADR-014 is the precedent for declared exceptions. |
| Seams | Counters through `Contract\CounterStore` (atomic increment with a TTL; in-memory and Redis bridges); breach checks over PSR-18/17 with an optional PSR-16 cache; audit through one event closure (below). Optional PSR packages stay in `require-dev` and `suggest`. |
| Gates | Every class within the conformance suite: four parameters (three accepted exceptions, all constructors), cyclomatic ≤ 10, nesting ≤ 3, `final`, no `Manager`/`Helper`/`Util` names, full docblocks, every `catch` reviewed. |

### Login flow (S6)

- `Contract\Login` has three methods: `login()`, `completeMfa()` and
  `afterFirstFactor()`, which brings a login checked elsewhere (social)
  through the same second step and audit. `logout()`, `revokeAllSessions()`
  and `stepUp()` left the facade: sessions, remember-me and token services
  own their revocation, and a step-up is `login()` plus
  `LoginResult::satisfies()`.
- `Core\LoginOrchestrator` trims and lower-cases the principal before any
  limiter key, lockout or lookup. Only `LoginStatus::Failed` charges the
  guard; a provider that throws yields `ProviderUnavailable` with the cause
  (8805); an unknown provider key yields `ProviderUnavailable` with 8880.
- `Core\LoginGuard` keeps the 4.1 order — address limiter, principal
  limiter, then lockout — adds the credential-stuffing verdict, hashes
  every limiter key, and answers the failure that starts a lock with the
  lock itself. A success resets the principal, never the address.
- `Provider\PasswordProvider` answers an unknown account and a wrong
  password with the same code, 8800, and spends one hash verification on a
  decoy for an unknown account (CWE-204, CWE-208). A correct password with
  outdated parameters is rehashed and saved. `TokenAuthProvider` is gone:
  token verification belongs to the verification layer (ADR-010 rule 3).
- `Core\SecondFactor` asks for a second factor after the first one when the
  subject has one. The challenge is a server-side opaque token (`kmc_`,
  256 bits, 5 minutes, single use) — **changed against the plan**, which
  had a signed purpose token: the first-factor identity never leaves the
  server, and no token type or non-consuming verification is needed. Wrong
  codes feed a lockout keyed `mfa:<subject>`. A trusted device skips the
  prompt, but the login stays at `AuthenticationLevel::Password`: NIST SP
  800-63B-4 §5.1 says a "remember my browser" feature shall not be used
  instead of authentication.
- `Core\SocialLogin` runs the authorization code flow with PKCE (S256) and
  a 256-bit state. The provider is taken from the server-side pending
  login, never from the callback: the first half of the mix-up defence of
  RFC 9700 §4.4.2; the amendment below adds the second. Links
  follow the provider's stable identifier; `ExternalAccounts::register()`
  sees only identities whose e-mail the provider verified. The 4.1
  orchestrator's eight-parameter callback and identity-factory closure
  became `SocialAuthorization` and the `ExternalAccounts` port.
- Audit — **changed against the plan**, which had an `AuditLogger` port:
  the orchestrator emits `LoginSucceeded`, `SecondFactorRequested` or
  `LoginFailed` through `Event\EventSink`, one `\Closure`, so a PSR-14
  dispatcher plugs in as `fn($event) => $dispatcher->dispatch($event)`;
  `Bridge\PsrAuditLogger` writes the events to PSR-3 without secrets. A
  listener failure never changes an outcome, as with the verification
  layer's observers. The six-method 4.1 `AuditLogger` and its bridges are
  gone.

### Tokens and sessions (S3, S5)

- Issuance in `Token/` (HMAC, RSA and EC signers; `JwtIssuer`;
  `JwtTokens` with refresh families and reuse detection; single-use
  `PurposeTokens`; opaque tokens). Every issued JWT is verified by
  `JwtValidator` behind `RevocationCheckingValidator`; `Security\
  RevocationStore` implements `Contract\RevocationList` over the counter
  store.
- One storage port, `Contract\OpaqueTokenStorage`, serves opaque API
  tokens, sessions, remember-me tokens, trusted devices and MFA challenges.
  It receives SHA-256 digests only and gained `extend()`, which moves the
  expiry of a live token and never revives one. Bridges: in-memory, PDO
  (PostgreSQL, MySQL, MariaDB, SQLite) and Redis (a sorted-set index per
  subject, pruned on every write).
- `Session\Sessions`: idle and absolute timeouts (30 minutes and 24 hours,
  within NIST's AAL2 limits), the absolute one counted from a
  `session_start` claim, `regenerate()` against fixation (CWE-384).
  Application data is out of scope: the 4.1 key-value session bag and
  `PhpNativeSessionStorage`, which read superglobals and break long-running
  runtimes, are gone.
- `Session\RememberMe`: a family token replaced on every use, with a grace
  period for requests in flight (30 s by default, 0–60 s, after Okta's
  rotation grace), fixed at the first use; a replaced token that comes back
  later revokes its family. Hashed lookups make the 4.1 split-token scheme
  unnecessary. A restored login is at `AuthenticationLevel::Remembered`.
- `Session\TrustedDevices`: a random device token bound to the subject, in
  place of the 4.1 fingerprint of IP address and user agent.

### Left out (D9 and later)

| 4.1 part | Why |
|---|---|
| `WebAuthnCredential`, `WebAuthn/` | a value object without an implementation; WebAuthn needs its own design |
| `Attribute/` | authorization metadata that nothing read; authorization is kariricode/authorization |
| `PhpNativeSessionStorage`, `StorageSessionRegistry` data bag | see sessions above |
| `TokenAuthProvider`, `TokenProvider`, `PurposeTokenProvider`, `LoginLinkProvider`, `JwtEngine`, `JwtCompact`, `JwtClaims`, `RefreshGrant`, `JwksDocument` | replaced by `Token/` and the verification layer; `OpenSslJwtSigner::publicJwk()` covers JWKS entries |
| `MfaEnrollmentOrchestrator`, `MfaGateway`, `MfaEnrollmentGateway` | `Mfa\TotpEnroller` and `Core\SecondFactor` |
| `AuditLogger`, `LoggingBridge`, `CompositeAuditLogger`, `EventDispatcherBridge`, the eight 4.1 events | the event closure and three events |
| the closure "pairs" (`JtiBlacklistPair`, `RevocationNoncePair`, `TotpReplayPair`, `LockoutStore`, `CacheBridge`) | typed classes over `CounterStore` |
| IP and user-agent device fingerprinting | shared by every browser of the same make behind one address |

### 4.1 defects fixed on the way

- The bcrypt prehash broke verification across hashers and invited
  password shucking; there is no prehash.
- `PasswordPolicy::strict()` turned on composition rules and a history
  depth that was never implemented, against NIST SP 800-63B-4 §3.1.1.2.
- The password hash lived in the identity's attributes.
- The MFA challenge token was the subject itself, and no challenge was ever
  issued after a password login.
- Recovery codes were never stored.

### Amendment after 5.0.0 (2026-12-07)

Writing the requirement-level ASVS 5.0 map (SECURITY.md) found three gaps,
fixed after the tag:

1. **Mix-up.** RFC 9700 §4.4.2 asks a client with more than one
   authorization server to compare where the response came from with where
   the request went. The pending login gave the first half only: it records
   where the request went.
   `SocialLogin::complete()` now takes the provider whose redirect URI
   received the response; with more than one provider registered it is
   required (`ProviderUnavailable`, 8882, without it), and another provider
   is refused (8803) before the code reaches a token endpoint.
2. **Log forging.** The unverified `alg` and `kid` header values, the
   messages of exceptions thrown by a pipeline stage and the unresolved
   subject reached exception messages and result details as written.
   Every message and detail now passes through `Exception\DiagnosticText`,
   which escapes control and bidirectional characters the way
   kariricode/exception's `CarriesErrorCode` does (CWE-117), and the
   rejected header values are no longer repeated (E-047).
3. **TOTP lifetime.** One step of drift either side lets a code pass up to
   30 s after its step. `TotpVerifier(driftSteps: 0)` keeps the current step
   only, the 30 s of ASVS 5.0 6.5.5; the default stays at one step.

### Amendment for 8.0.0 (2027-01-01)

A review of the login layer found four places that did less than this record
says.

1. **The decoy.** `PasswordProvider` hashed it on first need, which in a process
   that serves one request is every time: an unknown account cost two hashes and
   a known one cost one. The decoy is now ready before the lookup. A hash that
   nobody computed serves as well, when it has the parameters of the hasher and
   random bytes for the salt and the rest: `password_verify()` does the full work
   and never matches. The optional `Contract\DecoyHasher` says that a hasher can
   write one, and both hashers of the package do. With any other hasher the
   provider computes one on its first login, for known accounts as well.
2. **Attempts at once.** The lockout was read before the check and written after
   it, so 40 requests together had 40 tries. The optional
   `Contract\ReservingLockoutPolicy` runs the check itself: `AccountLockout`
   counts the checks under way, before they start, beside the failures, and
   together they stay within the threshold. A failure and its lock are written
   before its check is given back, so neither is missed in between. Behind the
   threshold an account has one check at a time. The attempt too many answers
   `RateLimited` for a second and is no failure, so right logins lock nobody out.
   Counting a failure before the check and taking it back after a success was
   rejected: the port has no way to take one failure back, a provider that is down
   would lock accounts, and the fifth try would meet the lock that it started
   itself. The limiters stay charged after the check, because a `RateLimiter`
   cannot give back.
3. **Ending everything during a rotation.** `Sessions`, `OpaqueTokens` and
   `RememberMe` took the old token and then stored the new one; `deleteAll()` in
   between found neither. They now store the new one first and look at the old
   one after it. Gone means ended, and the new one is deleted. `deleteAll()` of
   the PDO and Redis storages repeats until it finds no token, because one
   statement does not see what is committed while it runs. No new capability of
   the storage was needed.
4. **The roles of a remembered login** were those of the login, without end.
   `RememberMe::restore()` takes the `UserProvider` and reads the account again,
   as `JwtTokens::refresh()` does. It is optional, since existing callers pass
   none, and the documents say what stays without it.

## Consequences

### Positive

- One install with one identity type, one JWT verifier, one revocation
  store and one error range.
- Every login path ends in the same audit events and, when configured,
  the same second step.
- Each storage need is met by one small port with ready bridges.

### Negative

- 5.0.0 breaks the users of both code bases: the migration table in
  CHANGELOG.md maps every renamed type and code.
- Applications that kept data in the 4.1 session bag need their own
  session component.
- WebAuthn waits for a design of its own.

## Alternatives Considered

1. **Keep the 4.1 orchestrators and their closures** — rejected: eight-
   parameter methods, untyped closures and stateful registries failed the
   conformance gates and hid the security decisions in application code.
2. **A signed MFA challenge token** — rejected: the identity would travel
   to the client, and a non-consuming verification path would be needed.
3. **An injectable random engine (§19.2 to the letter)** — rejected: see
   Randomness above.

## References

- ADR-010 (the merge rules), ADR-008 (revocation at the edge), ADR-009
  (contract families), ADR-011 (toolchain)
- CODE-BLOCKS.md of kariricode/exception (rows 8400–8499 and 8800–8899)
- NIST SP 800-63B-4 — https://pages.nist.gov/800-63-4/sp800-63b/authenticators/,
  https://pages.nist.gov/800-63-4/sp800-63b/aal/,
  https://pages.nist.gov/800-63-4/sp800-63b/session/
- RFC 7636 (PKCE), RFC 9700 (OAuth 2.0 Security BCP) §2.1, §4.4, §4.14
- OpenID Connect Core 1.0 §2, §5.7
- Okta, refresh token rotation —
  https://developer.okta.com/docs/guides/refresh-tokens/refresh-token-rotation/
- OWASP Authentication, Session Management and Logging Cheat Sheets
