# SPEC-001: KaririCode Authenticator — Verification and Login Layers

## Version

7.2.1 — 2026-12-29: revoked tokens stay refused through the clock skew, and a
`file://` path is no HMAC secret (ADR-017). 7.2.0 — 2026-12-21: key rotation
and the hardening of ADR-016; 7.0.0 and 6.1.0 are ADR-015 and ADR-014. 5.1.0 — 2026-12-07: the mix-up check in social login, log-safe messages
and the TOTP drift option (ADR-012, amendment). 5.0.0, of the same day,
superseded 4.2.0 of 2026-10-01, never tagged, and the 4.1 login code base
(ADR-012).

## Abstract

Authentication for PHP 8.4+ in one package with two layers. The
verification layer extracts a credential from an HTTP request, gRPC call or
WebSocket handshake, validates it (JWT/JWS, opaque token, API key, HTTP
Basic, mTLS client certificate), checks revocation, resolves an identity
that implements `KaririCode\Contract\Security\Identity`, and answers with a
typed result. The login layer signs subjects in: password login with
throttling and lockout, password rules and breached-password checks, a
second factor, sessions, remember-me, trusted devices, token issuance,
social login and audit events. Runtime dependencies: `ext-openssl`,
`psr/clock` and `kariricode/contract` ^2.14.1.

---

## 1. Scope

**Verification layer:** credential extraction per protocol; token, key,
password and certificate validation; replay protection (`jti`); revocation
checks; identity resolution from claims; PSR-15 and gRPC adapters;
publication of the identity in the request context; observability hooks.

**Login layer:** credential login through providers; password hashing,
rules and blocklist; address, principal and stuffing throttling; account
lockout; TOTP, recovery codes and enrolment; server-side MFA challenges;
trusted devices; sessions with idle and absolute timeouts; remember-me with
rotation and theft detection; JWT issuance with refresh families, purpose
tokens and opaque tokens; revocation writes; OAuth 2.0/OIDC client login
with PKCE; audit events.

**Out of scope:** authorization decisions (kariricode/authorization);
application session data; WebAuthn (ADR-012); an OAuth/OIDC server; HTTP
clients for identity providers (adapters implement `SocialProvider`); rate
limiter implementations (`kariricode/contract`'s `RateLimiter`).

## 2. Conformance

Declared in `composer.json` (Specification 4.11.0 §4):

```json
"extra": { "kariricode": { "arfa": { "version": "1.3", "level": 1 },
                           "asvs": { "version": "5.0", "level": 2 },
                           "spec": "4.11.0",
                           "error-code-range": "AU 8400–8499, 8800–8899" } }
```

### 2.1 ARFA 1.3 — Level 1

| Principle | Implementation |
|---|---|
| P1 Immutable State Transformation | credentials, results, identities, policies and services are `final readonly`; mutable state only in stores (`InMemory*`), `InMemoryReplayGuard`, `AuthenticationMetrics` and the lazy decoy of `PasswordProvider` |
| P2 Reactive Flow Composition | extract → validate → resolve; guard → provider → second factor → result; chains and decorators |
| P3 Adaptive Context Awareness | not claimed (Level 1) |
| P4 Protocol Agnosticism | protocol knowledge only in extractors and adapters; the login layer has no HTTP or cookie type |
| P5 Continuous Observability | `ObservedAuthenticator`, `AuthenticationMetrics`, login events through `EventSink`, `LoginAuditTrail`, stable codes |

### 2.2 OWASP ASVS 5.0 — Level 2

| Chapter | Implementation |
|---|---|
| V6 Authentication | NIST SP 800-63B-4 password rules (15 characters alone, 8 with a second factor, maximum ≥ 64, no composition rules, context words, blocklist); Argon2id/bcrypt; throttling and exponential lockout; one answer and one timing for unknown accounts; TOTP (RFC 6238) and hashed recovery codes; second-factor lockout |
| V7 Session Management | random 256-bit session tokens stored as SHA-256; idle and absolute timeouts; regeneration; end-all; remember-me at a lower level |
| V9 Self-contained Tokens | 9.1.1 verify before use; 9.1.2 allowlist, no `none`, key-family binding (ADR-005); 9.1.3 keys from configuration only; 9.2.1 `exp` required, RFC 7519 boundaries; 9.2.2 `typ`; 9.2.3 audience allowlist; 9.2.4 `JwtIssuer` always sets `aud` |
| V10 OAuth and OIDC (client) | authorization code with PKCE S256; 256-bit state compared in constant time; provider bound to the pending login and, with more than one provider, compared with the provider whose redirect URI received the response (mix-up, RFC 9700 §4.4.2); ID token validation in the adapter |
| V16 Security Logging | one event per login answer; `LoginAuditTrail` writes account, provider, status, code and request context, never secrets; exception messages and result details escape control and bidirectional characters (`DiagnosticText`) |

## 3. Package Inventory (177 source files)

| Directory | Types |
|---|---|
| `src/` | AuthenticationPipeline |
| `Integration/` | IdentityCodec, InMemoryCounterStore, InMemoryOpaqueTokenStorage, PdoCounterStore, PdoOpaqueTokenStorage, LoginAuditTrail, RedisCounterStore, RedisOpaqueTokenStorage, StoreRules |
| `Contract/` | AccountLockoutPolicy, AuthenticationObserver, Authenticator, BackupCodeStore, BreachedPasswordChecker, CounterStore, Credential, CredentialExtractor, DecoyHasher, ExternalAccounts, IdentityProvider, Login, LoginProvider, MfaProvider, OpaqueTokenStorage, PasswordHasher, ReplayGuard, ReservingLockoutPolicy, RevocationList, SocialProvider, TokenIssuer, TokenValidator, TotpSecretStore, UserProvider |
| `Core/` | LoginGuard, LoginOrchestrator, ProviderRegistry, SecondFactor, SocialLogin |
| `Core/Credential/` | ApiKeyCredential, BasicCredential, BearerToken, ClientCertCredential |
| `Enum/` | AuthenticationLevel, AuthenticationScheme, FailureReason, HashAlgorithm, LoginStatus, MfaMethod, TokenType |
| `Event/` | EventSink, LoginFailed, LoginSucceeded, SecondFactorRequested |
| `Exception/` | AccountLockedException, AccountNotFoundException, AccountPermanentlyLockedException, AccountTemporarilyLockedException, AuthenticationException, AuthenticationUnavailableException, AuthenticatorException, BreachCheckUnavailableException, BreachedPasswordException, CertificateRejectedException, ConfigurationException, CredentialNotYetValidException, DiagnosticText, EmptyAlgorithmAllowlistException, ExpiredCredentialException, ForeignIdentityException, InvalidApiKeyEntryException, InvalidApiKeyException, InvalidAudienceException, InvalidClockSkewException, InvalidCredentialsException, InvalidIssuerException, InvalidMfaCodeException, InvalidPolicyException, InvalidRealmException, InvalidSignatureException, InvalidSigningKeyException, InvalidTokenTypeException, InvalidUserEntryException, InvalidValueException, LoginContextExpiredException, LoginDeniedException, LoginFailedException, LoginProviderFailedException, MalformedCredentialException, MfaFailedException, MfaNotEnrolledException, MissingCredentialException, NoSigningKeysException, PasswordPolicyViolationException, PasswordRejectedException, ProviderNotRegisteredException, RateLimitExceededException, ReplayDetectedException, RevokedCredentialException, SubjectNotFoundException, TokenRevokedException, UnknownKeyIdException, UnsupportedSigningAlgorithmException, UnsupportedTokenAlgorithmException, UnusableSigningKeyException |
| `Core/Extractor/` | ChainExtractor, HandshakeCredentialExtractor, HttpCredentialExtractor, MetadataCredentialExtractor |
| `Core/Identity/` | AnonymousIdentity, ClaimsIdentityProvider, Identity |
| `Integration/` | ContextPublishingAuthenticator, GrpcAuthenticationInterceptor, HttpAuthenticationMiddleware |
| `Core/Mfa/` | BackupCodeMfaProvider, Base32, MfaChallenges, MfaProviders, Totp, TotpEnroller, TotpMfaProvider, TotpVerifier |
| `Core/Observability/` | AuthenticationMetrics, ObservedAuthenticator |
| `Provider/` | PasswordProvider |
| `Core/Result/` | AuthenticationResult, LoginResult, RefreshResult, ValidationResult |
| `Core/Security/` | AccountLockout, Argon2idHasher, BcryptHasher, ClientNetwork, CredentialStuffingDetector, HibpBreachedPasswordChecker, PasswordPolicyEnforcer, RevocationStore |
| `Core/Session/` | RememberMe, Sessions, TrustedDevices |
| `Core/Token/` | Base64Url, ClaimReader, HmacJwtSigner, JwtIssuer, JwtSigner, JwtTokens, OpaqueTokens, OpenSslJwtSigner, PurposeTokens, RetiredKey |
| `Core/Validator/` | ApiKeyValidator, BasicValidator, ChainValidator, ClientCertValidator, CounterReplayGuard, InMemoryReplayGuard, JwtValidationPolicy, JwtValidator, OpaqueTokenValidator, RevocationCheckingValidator |
| `ValueObject/` | AuthToken, AuthenticationContext, BackupCodeSet, Credentials, ExternalIdentity, HashedPassword, LockoutPolicy, PasswordPolicy, RememberMePolicy, RememberedLogin, SessionPolicy, SocialAuthorization, TokenPair, TokenPolicy, TotpEnrollment, UserAccount |

## 4. Type Taxonomy (Spec v4.3.3 §5)

| Kind | Types |
|---|---|
| Value Object (`final readonly`) | credentials, identities, results, policies, tokens, `UserAccount`, `HashedPassword`, `ExternalIdentity`, `SocialAuthorization`, `RememberedLogin`, `TotpEnrollment`, `BackupCodeSet`, events |
| Stateless service (`final readonly`) | the pipeline, extractors, validators except the replay guard, adapters, `Core/`, `Core/Session/`, `Core/Token/`, `Core/Security/`, `Core/Mfa/` services, storage bridges over PDO or Redis, `LoginAuditTrail` |
| Entity (private state) | `InMemoryReplayGuard`, `AuthenticationMetrics`, `InMemoryCounterStore`, `InMemoryOpaqueTokenStorage`, `PasswordProvider` (decoy hash) |
| Static helpers | `Base64Url`, `ClaimReader`, `Base32`, `Totp`, `IdentityCodec`, `ClientNetwork` |
| Contract (local) | 24 interfaces in `Contract/` |
| Contract (kariricode/contract) | Security\Identity, Context\ContextStorage, Resilience\RateLimiter, Exception\ExceptionInterface and the families Configuration, Validation, Unauthenticated, Runtime and ResourceExhausted |
| Enum | AuthenticationScheme, FailureReason, AuthenticationLevel (backed); HashAlgorithm, LoginStatus, MfaMethod, TokenType (pure) |
| Exception | AuthenticatorException (abstract root) → six abstract categories, each a `catch` for its block: AuthenticationException (17 classes, one per `FailureReason`), ConfigurationException (12), LoginFailedException (5), AccountLockedException (2), MfaFailedException (2) and PasswordRejectedException (3); TokenRevokedException and RateLimitExceededException stand alone. One final class per code, each in the family that says who fixes it (ADR-013, ADR-014, ADR-015) |

## 5. Contracts

```php
// illustrative — a fragment of a larger file
use KaririCode\Authenticator\Contract\Credential;
use KaririCode\Authenticator\Core\Result\AuthenticationResult;
use KaririCode\Authenticator\Core\Result\LoginResult;
use KaririCode\Authenticator\Core\Result\ValidationResult;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\MfaMethod;
use KaririCode\Authenticator\ValueObject\AuthenticationContext;
use KaririCode\Authenticator\ValueObject\Credentials;
use KaririCode\Authenticator\ValueObject\ExternalIdentity;
use KaririCode\Authenticator\ValueObject\HashedPassword;
use KaririCode\Authenticator\ValueObject\UserAccount;

// Verification
interface Authenticator       { public function authenticate(mixed $source): AuthenticationResult; }
interface CredentialExtractor { public function extract(mixed $source): ?Credential; }
interface TokenValidator      { public function supports(Credential $c): bool;
                                public function validate(Credential $c): ValidationResult; }
interface IdentityProvider    { public function resolve(array $claims, AuthenticationScheme $scheme): ?\KaririCode\Contract\Security\Identity; }
interface ReplayGuard         { public function consume(string $jti, int $ttl): bool; }
interface RevocationList      { public function isRevoked(string $tokenId, string $subject, int $issuedAt): bool; }
interface AuthenticationObserver { public function observe(AuthenticationResult $r, float $durationSeconds): void; }

// Login
interface Login               { public function login(Credentials $c, AuthenticationContext $ctx, ?string $deviceToken = null): LoginResult;
                                public function completeMfa(string $challengeToken, MfaMethod $m, string $code, AuthenticationContext $ctx): LoginResult;
                                public function afterFirstFactor(LoginResult $first, string $provider, AuthenticationContext $ctx, ?string $deviceToken = null): LoginResult; }
interface LoginProvider       { public function key(): string; public function login(Credentials $c): LoginResult; }
interface UserProvider        { public function findByPrincipal(string $p): ?UserAccount; public function findBySubject(string $s): ?UserAccount;
                                public function updatePasswordHash(string $subject, HashedPassword $h): void; }
interface PasswordHasher      { public function hash(string $p): HashedPassword; public function verify(string $p, HashedPassword $h): bool;
                                public function needsRehash(HashedPassword $h): bool; }
interface DecoyHasher extends PasswordHasher { public function decoy(): HashedPassword; }   // optional
interface BreachedPasswordChecker { public function isBreached(string $password): bool; }
interface AccountLockoutPolicy { public function lockedUntil(string $a): ?\DateTimeImmutable; public function recordFailure(string $a): ?\DateTimeImmutable;
                                 public function reset(string $a): void; }
interface ReservingLockoutPolicy extends AccountLockoutPolicy { public function attempt(string $a, \Closure $check): ?LoginResult; }   // optional
interface CounterStore        { public function increment(string $k, int $by, int $ttl): int; public function get(string $k): int;
                                public function put(string $k, int $v, int $ttl): void; public function delete(string $k): void; }
interface OpaqueTokenStorage  { store, find, consume, extend, delete, deleteAll — by SHA-256 of the token }
interface TokenIssuer         { issuePair, refresh, revoke, revokeAll, accessTokenValidator }
interface MfaProvider         { method, isEnrolled, challenge, verify — by subject }
interface TotpSecretStore, BackupCodeStore
interface SocialProvider      { public function name(): string; public function authorizationUrl(string $state, string $challenge, array $scopes): string;
                                public function exchange(string $code, string $verifier): ExternalIdentity; }
interface ExternalAccounts    { public function find(ExternalIdentity $i): ?UserAccount; public function register(ExternalIdentity $i): ?UserAccount; }
```

## 6. Verification Semantics

1. `extract()` — exception → `InternalError`; null → `MissingCredential`.
2. `validate()` — failure → its reason (null reason → `InvalidCredentials`);
   exception → `InternalError`.
3. `resolve($claims, $credential->scheme())` — null → `SubjectNotFound`;
   exception → `InternalError`.
4. Success → `AuthenticationResult::success($identity, $scheme)`.

Every failure carries an `AnonymousIdentity`; failures after extraction
carry the presented scheme. `requireIdentity()` turns a failure into the
class of its reason, an `AuthenticationException` built by `forFailure()`
(code = `FailureReason::errorCode()`).

| Extractor | Order | Opt-in (default off) |
|---|---|---|
| HTTP | `Authorization` Bearer/Basic (case-insensitive scheme) → API key header → API key query → `client_certificate` attribute | `apiKeyQueryParam` |
| gRPC metadata | `authorization: Bearer` → `x-validated-client-cert` → `x-client-cert-dn` (+ `x-client-cert-hash`) | `trustCertificateMetadata` |
| WebSocket handshake | `authorization` → `access_token.<jwt>` subprotocol → `x-api-key` | — |

| Validator | Rules |
|---|---|
| `JwtValidator` | HS/RS/ES 256–512; key family binding; `alg`/`kid` strings; no `crit`; `typ` when required; canonical base64url; header and claims must be JSON objects; NumericDate `exp`/`nbf` with RFC 7519 boundaries; issuer, audiences; `jti` replay (TTL = remaining lifetime + skew, ≥ 1 s), required once a `ReplayGuard` is set |
| `RevocationCheckingValidator` | decorates any validator; after success requires `jti`, `sub`, `iat` and asks the `RevocationList`; revoked → `Revoked` (ADR-008) |
| `OpaqueTokenValidator` | `kat_` bearer tokens looked up by SHA-256 in the `OpaqueTokenStorage` |
| `ApiKeyValidator` | SHA-256 hex digests validated at construction; full constant-time scan; key ID → `sub` |
| `BasicValidator` | verifier closure; `fromHashMap()` validates `password_hash()` values and equalises timing |
| `ClientCertValidator` | DN allowlist; fingerprint pinning fails closed without a fingerprint; CN → roles/scopes, read as an attribute of an RFC 4514 name (escapes and quotes); none for a name without CN or in the OpenSSL notation (ADR-016) |
| `ChainValidator` | the first supporting validator decides; no fallback after a failure |
| `InMemoryReplayGuard` | per process; TTL ≥ 1 s; eviction every 100 calls |
| `CounterReplayGuard` | accepts an identifier when `increment()` of its SHA-256 answers 1, and nothing when the store did not count; shared as the store is; TTL ≥ 1 s |

Adapters: `HttpAuthenticationMiddleware` answers 401 with the RFC 6750/7617
challenge and 503 for internal errors (ADR-007), as RFC 9457 problem details
with `Cache-Control: no-store` and a detail no more precise than the reason's
client message; `GrpcAuthenticationInterceptor`
strips client identity metadata; `ContextPublishingAuthenticator` stores the
identity in `ContextStorage` after every attempt.

## 7. Login Semantics

### 7.1 `LoginOrchestrator::login()`

1. Principal ← `mb_strtolower(trim(principal))`; empty → `Failed` 8800.
2. `LoginGuard::attempt()` runs steps 3 to 6. First `refusal()` — address
   limiter (when an address is known; an IPv6 client counts by its /64),
   principal limiter, stuffing verdict → `RateLimited` 8870; a lock in
   force → `AccountLocked` 8810. Nothing is charged.
3. With a `ReservingLockoutPolicy`, as `AccountLockout` is, the login takes one
   of the checks of the account: max(1, threshold − failures) at once. None
   left → `RateLimited` 8870, retry after 1 s, and no failure. The check is
   given back after step 5 or 6, whatever the outcome; one that a dead process
   left ends after 60 s. A store that does not count refuses the login.
4. The provider for `Credentials::provider` — unknown → `ProviderUnavailable`
   8880; throws → `ProviderUnavailable` 8805 with the cause.
5. `Failed` → `LoginGuard::failed()` charges the limiters, the stuffing
   detector and the lockout; the failure that starts a lock answers
   `AccountLocked`. Other non-successes are not charged.
6. Success → the principal's limiter and lockout are reset (never the
   address's); `afterFirstFactor()` runs after it.
7. Every answer emits one event: `LoginSucceeded`, `SecondFactorRequested`
   or `LoginFailed`.

### 7.2 Second factor

`SecondFactor::begin()`: no enrolled method, or a device token that
`TrustedDevices` vouches for → `Succeeded` at `Password`; a second-factor
lock in force → `AccountLocked`; else `MfaRequired` with a `kmc_` challenge
(256 bits, stored server-side with the first-factor identity, 300 s by
default, 60–900 s). `complete()`: unknown challenge → `Failed` 8803; lock →
`AccountLocked`; method not offered or not enrolled → `Failed` 8864; wrong
code → `Failed` 8860 and a failure counted under `mfa:<subject>` (the one
that locks answers `AccountLocked`); right code → the challenge is redeemed
once (a concurrent finish → 8803), failures reset, `Succeeded` at `Mfa`. The
code is checked under the same reservation as a password (§7.1 step 3): no check
left → `RateLimited` 8870.

`TotpMfaProvider` counts a subject as enrolled when the store holds a secret
for it. One that is corrupt or under 128 bits accepts no code, so the second
factor stays due and the password alone never finishes the login.

`TotpVerifier` accepts the current step and one either side (RFC 6238
§5.2), or the current step only with `driftSteps: 0` (ASVS 5.0 6.5.5); a
matched step is claimed per subject for 120 s.

### 7.3 Providers

`PasswordProvider` (`password`): malformed credentials → 8800 without a
lookup; unknown account or account without a password → one verification
against a decoy, then 8800; wrong password → 8800; right password → rehash
when the hasher asks, then `Succeeded` with `auth_time`. The decoy is ready
before the lookup: a `DecoyHasher` writes it, with the parameters of its hashes
and random bytes for the rest; any other hasher computes one, once per provider.

`SocialLogin`: `begin()` draws a 32-byte state and verifier (base64url) and
the S256 challenge; `complete()` takes the provider from the pending login;
with more than one provider registered it needs the provider whose redirect
URI received the response (missing → `ProviderUnavailable` with 8882, another
provider → 8803, both before the code is redeemed); it compares the state
with `hash_equals` (mismatch → 8803), calls `exchange()`
(throws → 8805 with the cause; an identity naming another provider →
8801), follows the link, and calls `register()` only for a verified e-mail
(none → 8802). Success is at `Password`, scheme `Federated`.

### 7.4 Sessions and long-lived tokens

| Service | Token | Lifetime | Rules |
|---|---|---|---|
| `Sessions` | `kss_` + 64 hex | idle 1 800 s, absolute 86 400 s (`SessionPolicy`, 60 s ≤ idle ≤ absolute ≤ 30 days) | `session_start` claim; `resume()` extends to min(start + absolute, now + idle) and deletes at the deadline; `regenerate()` stores the new token with the same start, then consumes the old one; that one gone → the new one is deleted, null |
| `RememberMe` | `krm_` + family (32 hex) + `.` + 64 hex | 30 days, grace 30 s (`RememberMePolicy`, grace 0–60 s) | family revoked → null; the next token is stored, then the presented one looked up again; gone → the next one is deleted, null; first use claims the token and shortens it to the grace; a replaced token seen after it → family revoked; with a `UserProvider` the identity is that of the account now (gone → null), without one that of the login |
| `TrustedDevices` | `kdt_` + 64 hex | 30 days (60 s–30 days) | vouches for its subject only; the login stays at `Password` |
| `MfaChallenges` | `kmc_` + 64 hex | 300 s (60–900 s) | single use |
| `OpaqueTokens` | `kat_` / `krt_` + 64 hex | `TokenPolicy` | refresh stores the new pair, then consumes the token; that one gone → the pair is deleted, failure |

Storage bridges: `InMemoryOpaqueTokenStorage` (clock-aware), `PdoOpaqueTokenStorage`
(table of `token_hash CHAR(64)`, `subject`, `identity_json`, `expires_at`;
`consume()` wins only with its own one-row DELETE; `extend()` updates live
rows only; `purgeExpired()`), `RedisOpaqueTokenStorage` (key per token with
TTL ≤ 30 days; sorted-set index per subject scored by expiry and pruned on
every store; `deleteAll()` removes from the index only the tokens it read; `consume()` as MULTI GET/DEL).
In both, `deleteAll()` repeats until it finds no token of the subject, 10 times
at most, so that it reaches the token that a rotation stores while it runs.

Counter bridges: `InMemoryCounterStore`, `RedisCounterStore` (INCRBY and EXPIRE in
one MULTI), `PdoCounterStore` (table of `counter_key CHAR(64)`, the SHA-256 of the
key, `counter_value`, `expires_at`; `increment()` is one statement, `INSERT … ON
CONFLICT … RETURNING`, or on MySQL and MariaDB `ON DUPLICATE KEY UPDATE` with
`LAST_INSERT_ID(expr)`, that adds to a live row and starts an expired one again;
`purgeExpired()`). `StoreRules` runs the rules of `CounterStore`, `ReplayGuard` and
`OpaqueTokenStorage` against any implementation and names the first that is
broken (ADR-018); the stores that processes share MUST keep all of them
(SharedStoresTest).

### 7.5 Token issuance

`JwtIssuer` signs with HMAC (keys ≥ 32/48/64 bytes, never PEM text or a `file://` path: 8883) or OpenSSL RSA/EC keys,
sets `iss`, `aud`, `sub`, `iat`, `nbf`, `exp` and a 128-bit `jti`, and types
each token (`at+jwt`, `refresh+jwt`, `password-reset+jwt`,
`email-verification+jwt`, `login-link+jwt`). `JwtIssuer` also verifies with its
`RetiredKey`s, so the signing key can be replaced (ADR-016). `JwtTokens` issues access and
refresh pairs (900 s and 14 days by default, at most 30 days), rotates
refresh tokens within a family and revokes the family when a retired one
returns (8834); it claims the presented token only after the account was read. `PurposeTokens::consume()` accepts a single-use token once.
`RevocationStore` keeps token, subject-cutoff and family revocations in the
counter store until no validator accepts the token: its expiry, or the
longest lifetime for a cut-off or a family, plus the greatest clock skew
(300 s).

## 8. Error Model

CODE-BLOCKS.md of kariricode/exception registers **8400–8499** and
**8800–8899** under the prefix AU for this package. The login block came
from ADR-010's 8500–8599, which processor-pipeline already throws; a 4.1
code maps by +1790 (ADR-012).

| Code | Type (family) | Raised when |
|---|---|---|
| 8400 | `NoSigningKeysException` (`Configuration`) | a JWT validator without keys |
| 8401 | `InvalidSigningKeyException` (`Configuration`) | an empty signing key (`$keyId`) |
| 8402 | `UnsupportedSigningAlgorithmException` (`Configuration`) | an algorithm outside the supported list, `none` included (`$algorithm`, `$supported`) |
| 8403 | `EmptyAlgorithmAllowlistException` (`Configuration`) | an empty allowlist |
| 8404 | `InvalidClockSkewException` (`Configuration`) | a skew outside 0–300 s (`$minimum`, `$maximum`) |
| 8405 | `InvalidApiKeyEntryException` (`Configuration`) | an API key entry without a SHA-256 hash or with an empty key (`$keyId`) |
| 8406 | `InvalidUserEntryException` (`Configuration`) | a Basic user without a password hash (`$username`) |
| 8407 | `InvalidRealmException` (`Configuration`) | a realm that is empty or not printable |
| 8410–8426 | one class per `FailureReason`, each an `AuthenticationException` | MissingCredentialException 8410 … ExpiredCredentialException 8413 … AuthenticationUnavailableException 8424 (`Runtime`), InvalidTokenTypeException 8425, RevokedCredentialException 8426; the others `Unauthenticated` |
| 8800 | `LoginDeniedException` (`Unauthenticated`) | wrong password and unknown account alike |
| 8801 | `ForeignIdentityException` (`Configuration`) | a social provider answered with the identity of another provider (`$provider`) |
| 8802 | `AccountNotFoundException` (`Unauthenticated`) | a social login without a link or a registration, a refresh for a deleted account |
| 8803 | `LoginContextExpiredException` (`Unauthenticated`) | an unknown MFA challenge, an OAuth state mismatch, a response for another provider |
| 8805 | `LoginProviderFailedException` (`Runtime`) | the provider failed instead of answering (`$provider`, cause attached) |
| 8810 / 8811 | `AccountTemporarilyLockedException` / `AccountPermanentlyLockedException` (`Unauthenticated`) | a lock until `$lockedUntil` / until an administrator lifts it |
| 8834 | `TokenRevokedException` (`Unauthenticated`) | a retired refresh token returned |
| 8860 / 8864 | `InvalidMfaCodeException` / `MfaNotEnrolledException` (`Unauthenticated`) | wrong or replayed code / no such factor enrolled |
| 8870 | `RateLimitExceededException` (`ResourceExhausted`) | login throttled (`$retryAfterSeconds`) |
| 8880–8883 | `ProviderNotRegisteredException`, `InvalidPolicyException`, `InvalidValueException`, `UnusableSigningKeyException` (`Configuration`) | the configuration of the login layer |
| 8890 / 8891 / 8892 | `PasswordPolicyViolationException`, `BreachedPasswordException` (`Validation`) / `BreachCheckUnavailableException` (`Runtime`) | length or context words (`$violations`) / a breached password / a breach check that could not answer |

The abstract categories keep one `catch` for each block:
`AuthenticationException` carries `$reason`, `$diagnostic`,
`clientMessage()` and `httpStatusCode()`; `AccountLockedException`
`$lockedUntil`; `PasswordRejectedException` `$violations`. Every class has
a private constructor that fixes its code in `CODE`, and its named
constructors state their rules in fixed texts (ADR-014, ADR-015).

kariricode/contract 2.14 adds the families of 401 and 429 (ADR-013): the
login failures and the authentication failures implement `Unauthenticated`,
a locked account included, and `RateLimitExceededException` implements
`ResourceExhausted`. A dependency that could not answer is `Runtime` — an
authentication that could not run, a provider that failed, a breach check
that could not answer — and a provider that answers with a foreign identity
is `Configuration` (ADR-014). Login failures travel inside `LoginResult` and
are not thrown; an application that throws one gets the answer of its
family from an edge that encodes failures by category.

## 9. Security Considerations

| Threat | Control |
|---|---|
| Algorithm confusion, `alg: none`, weak keys | key family binding; `none` unsupported; key size minimums (ASVS 9.1.2) |
| Token malleability | canonical base64url; JSON objects only |
| Revoked token still accepted | `RevocationCheckingValidator` over `RevocationStore` (ADR-008) |
| Replay | `jti` + `ReplayGuard`; TOTP codes claimed per step; single-use purpose tokens and challenges |
| Identity spoofing | adapters strip identity metadata; certificate metadata opt-in |
| Password guessing | address and principal limiters, stuffing detection, exponential lockout (NIST SP 800-63B-4 §3.2.2) |
| Account enumeration | one code and one hash verification for unknown accounts (CWE-204, CWE-208) |
| Weak or breached passwords | NIST length rules and Pwned Passwords; unavailable blocklist refuses (fail closed) |
| Second-factor brute force | lockout keyed `mfa:<subject>`; a lock refuses new challenges |
| Session fixation and theft | random 256-bit tokens, digests at rest, `regenerate()`, idle and absolute timeouts |
| Remember-me theft | rotation with family revocation on reuse; restored logins at `Remembered` |
| Refresh token theft | rotation with family revocation on reuse (RFC 9700 §4.14.2) |
| OAuth CSRF, code injection, mix-up | state, PKCE S256, provider bound to the pending login and compared with the callback's provider |
| Log forging | messages and details escaped by `DiagnosticText` (CWE-117); rejected `alg` and `kid` values never repeated (E-047) |
| Predictable secrets | `random_bytes()` only (declared §19.2 exception, ADR-012) |
| Secrets in logs | `#[\SensitiveParameter]`; `__debugInfo()` redaction; events without tokens; vague client messages; secret scan |
| Error-path bypass | fail-closed pipeline and orchestrators; every `catch` reviewed by a conformance test |

## 10. Quality Gates

The runs, the commands and the numbers of the last measured release are in
`docs/quality/QD-V4110-COMPLIANCE.md`.

## 11. Known Limitations

- Keys are bound to an algorithm family, not to a single algorithm.
- `InMemoryReplayGuard`, `InMemoryCounterStore` and
  `InMemoryOpaqueTokenStorage` do not share state between processes.
- The Redis, PostgreSQL, MySQL and MariaDB stores run against servers in the
  CI job `Stores`; elsewhere those tests are skipped unless the variables of
  CONTRIBUTING.md name a server.
- No WebAuthn; no application session data.
- php-cs-fixer offers PER-CS up to 3.0; the spec names 3.1.

## 12. ADR Index

| ADR | Title |
|---|---|
| [001](../adr/ADR-001-pipeline-authentication.md) | Pipeline-Based Authentication |
| [002](../adr/ADR-002-credential-extraction.md) | Protocol-Agnostic Credential Extraction |
| [003](../adr/ADR-003-identity-contract.md) | Identity Contract with PHP 8.4 Interface Properties |
| [004](../adr/ADR-004-jwt-ecdsa-support.md) | JWT ECDSA Algorithm Support |
| [005](../adr/ADR-005-jwt-validation-hardening.md) | JWT Validation Hardening (RFC 8725) |
| [006](../adr/ADR-006-observability-decorator.md) | Continuous Observability by Decoration |
| [007](../adr/ADR-007-adapter-trust-boundaries.md) | Protocol Adapter Responses and Trust Boundaries |
| [008](../adr/ADR-008-token-revocation-at-the-edge.md) | Token Revocation at the Edge |
| [009](../adr/ADR-009-contract-2-11-alignment.md) | Alignment with kariricode/contract 2.11.0 |
| [010](../adr/ADR-010-single-authenticator.md) | One kariricode/authenticator — Merge of the Two Code Bases |
| [011](../adr/ADR-011-toolchain-through-kcode.md) | Quality Gates through KaririCode Devkit, with the Root Configs |
| [012](../adr/ADR-012-login-layer-merged.md) | The Login Layer Joins — the Merge of ADR-010, Executed |
| [013](../adr/ADR-013-families-of-contract-2-14.md) | The login and authentication failures join the families of kariricode/contract 2.14 |
| [014](../adr/ADR-014-specification-4-8-1.md) | Specification 4.8.1 — rules with fixed texts, typed failure data, instruction lanes |
| [015](../adr/ADR-015-one-class-per-failure.md) | One class per failure, categories for the catch, names of the domain |
| [016](../adr/ADR-016-deep-review-hardening.md) | Hardening after a Full Review, and Signing Key Rotation |
| [017](../adr/ADR-017-a-path-is-no-secret.md) | A `file://` Path Is Never an HMAC Secret |
| [018](../adr/ADR-018-stores-that-processes-share.md) | Stores That Processes Share, and the Rules They Keep |
