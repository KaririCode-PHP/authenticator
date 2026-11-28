# SPEC-001: KaririCode Authenticator — Verification Layer

## Version

4.2.0 — 2026-10-01 (supersedes 4.1.0 of 2026-09-30)

## Abstract

Protocol-agnostic request authentication for PHP 8.4+: extract a credential
from an HTTP request, gRPC call or WebSocket handshake, validate it (JWT/JWS,
API key, HTTP Basic, mTLS client certificate), check revocation, resolve an
identity that implements `KaririCode\Contract\Security\Identity`, and answer
with a typed result. Runtime dependencies: `ext-openssl`, `psr/clock` and
`kariricode/contract` ^2.11. This code base is the verification layer of the
single `kariricode/authenticator`; the login layer joins it per ADR-010.

---

## 1. Scope

**In scope:** credential extraction per protocol; token/key/password/
certificate validation; replay protection (`jti`); revocation checks
against the issuer's store; identity resolution from claims; PSR-15 and
gRPC adapters; publication of the identity in the request context;
observability hooks.

**Out of scope here (login layer, ADR-010):** credential login flows,
password hashing, MFA, sessions, token issuance and revocation writes.
**Out of scope of the package:** authorization decisions
(kariricode/authorization), OAuth/OIDC flows, rate limiting.

## 2. Conformance

Declared in `composer.json` (Spec v4.3.3 §4):

```json
"extra": { "kariricode": { "arfa": { "version": "1.3", "level": 1 },
                           "asvs": { "version": "5.0", "level": 2 },
                           "spec": "4.3.3" } }
```

### 2.1 ARFA 1.3 — Level 1

| Principle | Implementation |
|---|---|
| P1 Immutable State Transformation | credentials, results, identities and the JWT policy are `final readonly`; mutable state only in `InMemoryReplayGuard` and `AuthenticationMetrics` (private / `private(set)`) |
| P2 Reactive Flow Composition | extract → validate → resolve; chains and decorators (`ChainValidator`, `RevocationCheckingValidator`) |
| P3 Adaptive Context Awareness | not claimed (Level 1) |
| P4 Protocol Agnosticism | protocol knowledge only in extractors and adapters |
| P5 Continuous Observability | `ObservedAuthenticator` + `AuthenticationObserver`, `AuthenticationMetrics`, stable codes; profiling belongs to the runtime |

### 2.2 OWASP ASVS 5.0 — Level 2 (V9 Self-contained Tokens)

| Requirement | Implementation |
|---|---|
| 9.1.1 verify before use | claims decoded only after the signature verifies |
| 9.1.2 allowlist, no `none`, key-confusion control | `JwtValidationPolicy`; `none` unsupported; key/algorithm family binding (ADR-005) |
| 9.1.3 trusted key sources | keys from configuration only; `jku`/`x5u`/`jwk` ignored |
| 9.2.1 validity window | `exp` required by default; RFC 7519 boundaries (valid while now < exp + skew, from nbf − skew) |
| 9.2.2 token type | `tokenType` (`typ`, RFC 8725 §3.11) |
| 9.2.3 audience | `audiences` allowlist |
| 9.2.4 issuer audience restriction | issuer side (login layer) |

## 3. Package Inventory (41 source files)

| Directory | Types |
|---|---|
| `src/` | AuthenticationPipeline |
| `Contract/` | AuthenticationObserver, Authenticator, Credential, CredentialExtractor, Identity, IdentityProvider, ReplayGuard, RevocationList, TokenValidator |
| `Credential/` | ApiKeyCredential, BasicCredential, BearerToken, ClientCertCredential |
| `Enum/` | AuthenticationScheme, FailureReason |
| `Exception/` | AuthenticationException, AuthenticatorException, ConfigurationException |
| `Extractor/` | ChainExtractor, HandshakeCredentialExtractor, HttpCredentialExtractor, MetadataCredentialExtractor |
| `Identity/` | AnonymousIdentity, ClaimsIdentityProvider, Identity |
| `Integration/` | ContextPublishingAuthenticator, GrpcAuthenticationInterceptor, HttpAuthenticationMiddleware |
| `Observability/` | AuthenticationMetrics, ObservedAuthenticator |
| `Result/` | AuthenticationResult, ValidationResult |
| `Validator/` | ApiKeyValidator, BasicValidator, ChainValidator, ClientCertValidator, InMemoryReplayGuard, JwtValidationPolicy, JwtValidator, RevocationCheckingValidator |

## 4. Type Taxonomy (Spec v4.3.3 §5)

| Kind | Types |
|---|---|
| Value Object (`final readonly`) | BearerToken, BasicCredential, ApiKeyCredential, ClientCertCredential, Identity, AnonymousIdentity, ValidationResult, AuthenticationResult, JwtValidationPolicy (parameter object) |
| Stateless service (`final readonly`) | AuthenticationPipeline, extractors, validators except the replay guard, RevocationCheckingValidator, ClaimsIdentityProvider, adapters, ObservedAuthenticator, ContextPublishingAuthenticator |
| Entity (private / `private(set)` state) | InMemoryReplayGuard, AuthenticationMetrics |
| Contract (local) | Authenticator, Credential, CredentialExtractor, TokenValidator, IdentityProvider, ReplayGuard, RevocationList, AuthenticationObserver, Identity (deprecated alias) |
| Contract (kariricode/contract) | Security\Identity, Context\ContextStorage, Exception\ExceptionInterface, Exception\Configuration |
| Backed enum (E-003) | AuthenticationScheme, FailureReason |
| Exception | AuthenticatorException (abstract, root family) → AuthenticationException, ConfigurationException (`Configuration`) |

## 5. Contracts

```php
interface Authenticator       { public function authenticate(mixed $source): AuthenticationResult; }
interface CredentialExtractor { public function extract(mixed $source): ?Credential; }
interface TokenValidator      { public function supports(Credential $c): bool;
                                public function validate(Credential $c): ValidationResult; }
interface IdentityProvider    { public function resolve(array $claims, AuthenticationScheme $scheme): ?\KaririCode\Contract\Security\Identity; }
interface ReplayGuard         { public function consume(string $jti, int $ttl): bool; }
interface RevocationList      { public function isRevoked(string $tokenId, string $subject, int $issuedAt): bool; }
interface AuthenticationObserver { public function observe(AuthenticationResult $r, float $durationSeconds): void; }
```

`Contract\Identity` is an empty `@deprecated` alias of
`KaririCode\Contract\Security\Identity`, kept until 5.0.0 (ADR-009).

## 6. Pipeline Semantics

1. `extract()` — exception → `InternalError`; null → `MissingCredential`.
2. `validate()` — failure → its reason (null reason → `InvalidCredentials`);
   exception → `InternalError`.
3. `resolve($claims, $credential->scheme())` — null → `SubjectNotFound`;
   exception → `InternalError`.
4. Success → `AuthenticationResult::success($identity, $scheme)`.

Every failure carries an `AnonymousIdentity`; failures after extraction
carry the presented scheme. `requireIdentity()` turns a failure into
`AuthenticationException` (code = `FailureReason::errorCode()`).

## 7. Extraction and Trust

| Extractor | Order | Opt-in (default off) |
|---|---|---|
| HTTP | `Authorization` Bearer/Basic (case-insensitive scheme) → API key header → API key query → `client_certificate` attribute | `apiKeyQueryParam` |
| gRPC metadata | `authorization: Bearer` → `x-validated-client-cert` → `x-client-cert-dn` (+ `x-client-cert-hash`) | `trustCertificateMetadata` |
| WebSocket handshake | `authorization` → `access_token.<jwt>` subprotocol → `x-api-key` | — |

## 8. Validators

| Validator | Rules |
|---|---|
| `JwtValidator` | HS/RS/ES 256–512; key family binding; `alg`/`kid` strings; no `crit`; `typ` when required; canonical base64url; header and claims must be JSON objects; NumericDate `exp`/`nbf` with RFC 7519 boundaries; issuer, audiences; `jti` replay (TTL = remaining lifetime + skew, ≥ 1 s) |
| `RevocationCheckingValidator` | decorates any validator; after success requires `jti`, `sub`, `iat` and asks the `RevocationList`; revoked → `Revoked` (ADR-008) |
| `ApiKeyValidator` | SHA-256 hex digests validated at construction; full constant-time scan; key ID → `sub` |
| `BasicValidator` | verifier closure; `fromHashMap()` validates `password_hash()` values and equalises timing |
| `ClientCertValidator` | DN allowlist; fingerprint pinning fails closed without a fingerprint; CN → roles/scopes |
| `ChainValidator` | the first supporting validator decides; no fallback after a failure |
| `InMemoryReplayGuard` | per process; TTL ≥ 1 s; eviction every 100 calls |

## 9. Protocol Adapters and Context

| Component | Behaviour |
|---|---|
| `HttpAuthenticationMiddleware` (PSR-15 + PSR-17) | 401 with RFC 6750/7617 challenge, 503 for internal errors, optional mode only without credentials (ADR-007) |
| `GrpcAuthenticationInterceptor` (kariricode/grpc `Interceptor`) | strips client identity metadata; UNAUTHENTICATED / UNAVAILABLE |
| `ContextPublishingAuthenticator` | `ContextStorage::store(Identity::class, $identity)` after every attempt (anonymous included) |

## 10. Observability

`ObservedAuthenticator` times each attempt and notifies observers with the
unchanged result; observer errors are discarded. `AuthenticationMetrics`
exposes attempts, succeeded, failed, failures per reason, attempts per scheme
and total duration.

## 11. Error Model

CODE-BLOCKS.md of kariricode/exception registers **8400–8499** under the prefix AU for this verification layer (status claimed) and proposes 8800–8899 for the login layer of 5.0.0, since processor-pipeline already throws from 8500–8599 (ADR-010).

| Code | Type | Raised when |
|---|---|---|
| 8400–8407 | `ConfigurationException` (`Contract\Exception\Configuration`) | no keys (8400), empty key (8401), unsupported algorithm (8402), empty allowlist (8403), skew outside 0–300 s (8404), API key entry (8405), Basic user entry (8406), realm (8407) |
| 8410–8426 | `AuthenticationException` via `FailureReason::errorCode()` | MissingCredential 8410 … InternalError 8424, InvalidTokenType 8425, Revoked 8426 |
| 8427–8499 | reserved | verification layer |
| 8500–8599 | login layer | KC Authenticator 7010–7109 after the merge |

No contract family maps to 401; `AuthenticationException` implements only
the root `ExceptionInterface` until the contract adds one (ADR-009).

## 12. Security Considerations

| Threat | Control |
|---|---|
| Algorithm confusion | key family binding (ASVS 9.1.2) |
| `alg: none` | unsupported, cannot be configured |
| Weak keys | HMAC ≥ hash size, RSA ≥ 2048 bits, EC curve per algorithm |
| Token malleability | canonical base64url; JSON objects only |
| Revoked token still accepted | `RevocationCheckingValidator` (ADR-008) |
| Replay | `jti` + `ReplayGuard` (shared store for multiple workers) |
| Identity spoofing | adapters strip identity metadata; certificate metadata opt-in |
| Secrets in logs | query-string keys opt-in; `#[\SensitiveParameter]`; vague client messages; secret scan in `composer security` |
| Error-path bypass | fail-closed pipeline; every `catch` reviewed by a conformance test |

## 13. Quality Gates (measured 2026-11-27, PHP 8.4.28 + pcov, KaririCode Devkit 1.2.2)

| Gate (§29.1) | Command | Result |
|---|---|---|
| Tests | `composer test` | 538 tests, 2 832 assertions — Unit 257, Integration 9, Conformance 272 |
| Static analysis | `composer phpstan` | level max + strict rules: 0 errors |
| Type coverage | `composer psalm` | level 1: 0 errors; 98.76 % of types inferred |
| Style | `composer cs-check` | PER Coding Style (php-cs-fixer `@PER-CS`, 3.0): 0 files |
| Complexity | `composer complexity` | cyclomatic ≤ 10, nesting ≤ 3, parameters ≤ 4 (one baselined constructor, ADR-011), cognitive ≤ 15: 0 violations |
| Mutation | `composer mutation` | MSI 91.3 % — 767 mutants, 698 killed, 2 timeouts, 67 escaped, mutation code coverage 100 % (target 80 %, §19.4) |
| Coverage | PHPUnit + pcov | lines 98.3 %, methods 93.0 % |
| Security | `composer security` | validate, audit of both locks, secret scan: clean |
| SBOM | `composer sbom` | CycloneDX 1.5: 2 runtime components |

## 14. Known Limitations

- The exceptions are not on the kariricode/exception bases yet: they move
  with the contract's decision on a 401 family (ADR-009, ADR-011).
- Keys are bound to an algorithm family, not to a single algorithm.
- `InMemoryReplayGuard` does not share state between PHP-FPM workers.
- php-cs-fixer offers PER-CS up to 3.0; the spec names 3.1.

## 15. ADR Index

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
