# Changelog

All notable changes to this package are documented here. Format: Keep a
Changelog; versioning: Semantic Versioning.

## [Unreleased]

## [4.2.0] - 2026-11-27

Alignment with kariricode/contract 2.11.0 and KaririCode Spec v4.3.3, and
preparation of the merge of the two `kariricode/authenticator` code bases
(ADR-010). Not on Packagist yet; strict SemVer would call the identity and
exception changes major — 4.2.0 is used because no 4.x release was published.

### Toolchain (ADR-011, 2026-11-27)

- The gates run through KaririCode Devkit with the configs committed at the
  root: `devkit.php` pins PHPUnit 11.5.56, PHPStan 2.3.7 with the strict
  rules and the cognitive-complexity rule, Psalm 6.19.1, PHP-CS-Fixer
  3.95.27 and Infection 0.35.5. `require-dev` keeps the PSR-7/15/17 test
  packages; `phpstan.complexity.neon` is merged into `phpstan.neon`.
- `composer.lock` is committed (it was ignored), resolved from Packagist;
  `composer security` validates the manifest and audits both locks;
  `composer mutation` replaces `composer infection`.
- `extra.kariricode` declares the error-code range, AU 8400–8499.
- CI installs kcode by version and SHA-256 and runs the suites again on
  PHP 8.5 with the lowest dependencies.

### Decisions (ADR-008 – ADR-010)

- **One authenticator:** this code base is the verification layer; the
  login layer from the KC Authenticator chat joins it (handoff in
  `docs/handoff/HANDOFF-4.2.0.md`).
- **Error range 8400–8599:** 8400–8499 verification, 8500–8599 login layer
  (its 7010–7109 move 1:1; they collided with Template and CircuitBreaker).
- **No contract family for 401:** `AuthenticationException` stays on the
  root interface; `Unauthenticated`/`Forbidden` families proposed to the
  contract.

### Breaking

- `require kariricode/contract ^2.11`; identities implement
  `KaririCode\Contract\Security\Identity` and `IdentityProvider::resolve()`
  returns it. `Contract\Identity` is an empty deprecated alias.
- `Identity::claim()` returns a claim that is present with value `null` as
  `null`; duplicate roles and scopes are dropped on construction (contract
  semantics).
- RFC 7519 time boundaries: a token is expired at `exp + skew` (4.1.0
  accepted it during that second); `nbf` compares as a number.
- JOSE header and claims must be JSON objects: a `[]` payload is malformed.
- `composer.json` metadata moved to `extra.kariricode.{arfa, asvs, spec}`
  (Spec v4.3.3 §4).

### Added

- `Contract\RevocationList`, `Validator\RevocationCheckingValidator`,
  `FailureReason::Revoked` (8426) — ADR-008.
- `Integration\ContextPublishingAuthenticator` — publishes the identity in
  `Contract\Context\ContextStorage` (Spec §12).
- `AuthenticatorException` implements `Contract\Exception\ExceptionInterface`;
  `ConfigurationException` implements `Contract\Exception\Configuration`.
- Gates of Spec §29.1: `composer psalm` (level 1), `complexity` (cyclomatic,
  nesting, parameters + cognitive ≤ 15), `infection` (MSI ≥ 80 %),
  `security` (`composer audit` + `tools/secret-scan.php`), `sbom`
  (`tools/sbom.php`, CycloneDX 1.5), `check`; CI workflow with SHA-pinned
  actions.
- Docblocks rewritten to Spec v4.3.3 §17 (Preconditions, Thread-safety, Side
  effects, Example, References); `@package`/`@author`/`@license`/`@since`
  removed, as in kariricode/contract.
- Tests: 486 → 538 (contract semantics, revocation, context, RFC
  boundaries, mutation-driven cases); coverage 98.9 % lines; covered MSI 91 % (771 mutants).

### Upgrading from 4.1.0

| 4.1.0 | 4.2.0 |
|---|---|
| `KaririCode\Authenticator\Contract\Identity` | `KaririCode\Contract\Security\Identity` |
| `$identity->claim('k', $d)` when `k` is `null` → `$d` | → `null` |
| `extra.arfa` / `extra.asvs` | `extra.kariricode.arfa` / `.asvs` / `.spec` |
| token valid at `now == exp + skew` | expired |

## [4.1.0] - 2026-09-30

Deep review against ARFA 1.3, the KaririCode Code Quality Specification
(V4.3 rules) and OWASP ASVS 5.0. Every item under *Security* and *Fixed* was
reproduced on 4.0.0 with PHP 8.4.23 before being fixed. Strict SemVer would
call for 5.0.0 because of the breaking changes; 4.1.0 is used because 4.0.0
was never published on Packagist.

### Security

- **Algorithm confusion:** with `RS256` and `HS256` both allowed, an HS256
  token signed with the RSA *public* key was accepted. Keys are now bound to
  their algorithm family (RFC 8725 §3.1, ASVS 5.0 9.1.2).
- **Fingerprint pinning failed open:** a client certificate without a
  fingerprint skipped the pinning check. It is now rejected.
- **Identity spoofing via gRPC metadata:** client-sent `x-validated-client-cert`
  / `x-client-cert-dn` became certificate credentials, and in optional mode
  client-sent `x-identity-subject` / `x-identity-claims` reached handlers.
  Certificate metadata is now opt-in; identity metadata is always stripped.
- **Wrong identity scheme:** `ClaimsIdentityProvider` stamped a configured
  scheme, so a JWT identity could be labelled `ClientCert`.
- Tokens with a non-numeric `exp` were accepted without expiry; `crit`
  headers were ignored (RFC 7515 §4.1.11); HMAC keys shorter than the hash and
  RSA keys below 2048 bits were accepted (RFC 7518 §3.2–3.3).
- API keys were read from the query string by default (CWE-598).

### Breaking

- `JwtValidator(array $keys, JwtValidationPolicy $policy = new JwtValidationPolicy(), ?ReplayGuard $replayGuard = null, ?ClockInterface $clock = null)`;
  policy options moved to the new `JwtValidationPolicy`; `now:` replaced by a
  PSR-20 clock. Tokens without `exp` are rejected unless
  `requireExpiration: false`.
- `IdentityProvider::resolve(array $claims, AuthenticationScheme $scheme)`;
  `ClaimsIdentityProvider` lost its `scheme:` constructor parameter.
- `HttpAuthenticationMiddleware(Authenticator, ResponseFactoryInterface, bool $optional = false, string $realm = 'api')`;
  optional mode now admits only requests without credentials.
- `GrpcAuthenticationInterceptor` implements `KaririCode\Grpc\Contract\Interceptor`
  (typed `intercept(GrpcRequest, callable): GrpcResponse`); optional mode
  admits only calls without credentials.
- `HttpCredentialExtractor` reads query-string API keys only with
  `apiKeyQueryParam: 'api_key'`; `MetadataCredentialExtractor` reads
  certificate metadata only with `trustCertificateMetadata: true`.
- `AuthenticationException::getCode()` returns the package code (8410–8425)
  instead of the HTTP status; use `httpStatusCode()`.
- `BasicValidator` takes a `\Closure`; `InMemoryReplayGuard` takes an optional
  PSR-20 clock instead of `now:`.
- New runtime requirements: `ext-openssl`, `psr/clock`.

### Fixed

- Single-key fallback threw `Error` (`reset()` on a readonly property), so
  tokens without a matching `kid` produced 503.
- `kid`/`alg` of the wrong JSON type raised a TypeError (503); they are now
  malformed credentials (401).
- ES512 verification (fixed in the 4.0 review, now covered by tests on real
  keys); DER long-form lengths.
- `Authorization: bearer …` (lowercase) was rejected (RFC 9110 §11.1).
- The middleware answered 401 for internal errors (now 503) and threw a
  generic `\RuntimeException` without kariricode/http.
- Extractor exceptions escaped the pipeline; they now fail closed.
- Numeric API key IDs became integer subjects and failed identity resolution.
- Basic credentials with control characters were accepted (RFC 7617 §2).
- The test suite could not run: PSR packages were missing from `require-dev`.

### Added

- `JwtValidationPolicy` (audience allowlist, `typ` check, skew bounds).
- `ConfigurationException` (8400–8407) and `AuthenticatorException` base;
  `FailureReason::errorCode()`, `FailureReason::InvalidTokenType`.
- `AuthenticationResult::$scheme` and `requireIdentity()`.
- `AuthenticationScheme::credentialsFrom()` (case-insensitive parsing).
- Observability: `AuthenticationObserver`, `ObservedAuthenticator`,
  `AuthenticationMetrics` (ARFA P5).
- `extra.asvs` in `composer.json`; `phpstan.neon`, `.php-cs-fixer.dist.php`
  (PER Coding Style), `.gitignore`, `LICENSE`, `CONTRIBUTING.md`.
- Tests: 155 → 486 (Unit, Integration with real PSR-7/17, Conformance:
  AST-based ARFA/Spec rules, fail-closed security suite, error codes).
- ADR-005 (JWT hardening), ADR-006 (observability), ADR-007 (adapter trust
  boundaries); ADR-001–004 and SPEC-001 revised, including errata.

### Upgrading from 4.0.0

| 4.0.0 | 4.1.0 |
|---|---|
| `new JwtValidator($keys, ['HS256'], 'iss', 'aud', 30, $guard, now: $t)` | `new JwtValidator($keys, new JwtValidationPolicy(allowedAlgorithms: ['HS256'], issuer: 'iss', audiences: ['aud']), $guard, $clock)` |
| tokens without `exp` accepted | issue `exp`, or `requireExpiration: false` |
| `resolve(array $claims)` | `resolve(array $claims, AuthenticationScheme $scheme)` |
| `new ClaimsIdentityProvider(scheme: …)` | drop `scheme:` — it comes from the credential |
| `new HttpAuthenticationMiddleware($p, responseFactory: fn …)` | `new HttpAuthenticationMiddleware($p, $psr17ResponseFactory)` |
| `?api_key=` accepted by default | `new HttpCredentialExtractor(apiKeyQueryParam: 'api_key')` |
| certificate metadata trusted by default | `new MetadataCredentialExtractor(trustCertificateMetadata: true)` |
| `$e->getCode()` as HTTP status | `$e->httpStatusCode()` |

## [4.0.0] - 2026-03-03

- Rewrite for ARFA 1.3 / KaririCode Specification V4.0: pipeline
  architecture, protocol-agnostic extraction, identity contract with PHP 8.4
  interface properties, ECDSA support.
