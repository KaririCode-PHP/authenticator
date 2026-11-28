# KaririCode\Authenticator

## 1. Overview

Protocol-agnostic authentication for PHP 8.4+. One pipeline — extract a
credential, validate it, resolve an identity — serves HTTP (PSR-15), gRPC and
WebSocket. Supported credentials: JWT/JWS (HS, RS and ES families), API keys,
HTTP Basic and mTLS client certificates.

Expected failures are typed results, never exceptions; every error path fails
closed. Secure defaults: `exp` required, `none` impossible, keys bound to their
algorithm family, no API keys from URLs and no certificates from client
metadata unless you opt in.

Identities implement `KaririCode\Contract\Security\Identity`, so authorization,
routers and handlers type against kariricode/contract instead of this package.
This code base is the verification layer of the single
`kariricode/authenticator`; the login layer (credentials, MFA, sessions, token
issuance) joins it as described in ADR-010.

**Conformance:** ARFA 1.3 Level 1 · OWASP ASVS 5.0 Level 2 (V9) · KaririCode
Spec v4.3.3 — see §7.

## 2. Requirements

| Package | Needed for |
|---|---|
| PHP ≥ 8.4, `ext-openssl` | everything (RS*/ES* verification) |
| `psr/clock` ^1.0 | everything (installed automatically) |
| `kariricode/contract` ^2.11 | `Security\Identity`, `Context\ContextStorage`, exception families |
| `psr/http-server-middleware`, `psr/http-factory` | `HttpAuthenticationMiddleware` |
| `kariricode/http` (optional) | PSR-7/17 implementation, `ClientCertificateMiddleware` for mTLS |
| `kariricode/grpc` (optional) | `GrpcAuthenticationInterceptor` |
| `kariricode/websocket` (optional) | handshake headers for `HandshakeCredentialExtractor` |

## 3. Installation

```bash
composer require kariricode/authenticator
```


## 4. Architecture

```
source ──▶ CredentialExtractor ──▶ TokenValidator ──▶ IdentityProvider ──▶ AuthenticationResult
           HTTP / gRPC / WS         JWT, API key,       claims + scheme       authenticated, identity,
           (protocol-aware)         Basic, mTLS         → Identity            reason, detail, scheme
```

```
Contract/       Authenticator, Credential, CredentialExtractor, TokenValidator,
                IdentityProvider, ReplayGuard, RevocationList, AuthenticationObserver,
                Identity (deprecated alias of Contract\Security\Identity)
Credential/     BearerToken, BasicCredential, ApiKeyCredential, ClientCertCredential
Extractor/      HttpCredentialExtractor, MetadataCredentialExtractor,
                HandshakeCredentialExtractor, ChainExtractor
Validator/      JwtValidator, JwtValidationPolicy, RevocationCheckingValidator,
                ApiKeyValidator, BasicValidator, ClientCertValidator,
                ChainValidator, InMemoryReplayGuard
Identity/       Identity, AnonymousIdentity, ClaimsIdentityProvider
Result/         AuthenticationResult, ValidationResult
Integration/    HttpAuthenticationMiddleware (PSR-15), GrpcAuthenticationInterceptor,
                ContextPublishingAuthenticator
Observability/  ObservedAuthenticator, AuthenticationMetrics
Enum/           AuthenticationScheme, FailureReason
Exception/      AuthenticatorException → AuthenticationException, ConfigurationException
```

## 5. Quick Start

```php
use KaririCode\Authenticator\AuthenticationPipeline;
use KaririCode\Authenticator\Extractor\HttpCredentialExtractor;
use KaririCode\Authenticator\Identity\ClaimsIdentityProvider;
use KaririCode\Authenticator\Integration\HttpAuthenticationMiddleware;
use KaririCode\Authenticator\Validator\JwtValidationPolicy;
use KaririCode\Authenticator\Validator\JwtValidator;

$pipeline = new AuthenticationPipeline(
    extractor: new HttpCredentialExtractor(),
    validator: new JwtValidator(
        keys: ['2026-09' => $issuerPublicKeyPem],
        policy: new JwtValidationPolicy(
            allowedAlgorithms: ['ES256'],
            issuer: 'https://auth.example.com',
            audiences: ['orders-api'],
        ),
    ),
    identityProvider: new ClaimsIdentityProvider(),
);

// Any PSR-17 response factory: kariricode/http's HttpFactory, nyholm/psr7, ...
$middleware = new HttpAuthenticationMiddleware($pipeline, $responseFactory, realm: 'orders');

// In a handler behind the middleware:
$identity = $request->getAttribute(HttpAuthenticationMiddleware::IDENTITY_ATTRIBUTE);
$identity->subject;            // 'user-42'
$identity->hasRole('admin');   // bool
```

Without a token the client receives `401` with `WWW-Authenticate: Bearer
realm="orders"`; with an invalid one, `error="invalid_token"` is added.

## 6. Features

### 6.1 JWT validation policy

| `JwtValidationPolicy` field | Default | Standard |
|---|---|---|
| `allowedAlgorithms` | `['RS256']` | RFC 8725 §3.1, ASVS 9.1.2 |
| `issuer` | not checked | RFC 8725 §3.8 |
| `audiences` | not checked | ASVS 9.2.3 |
| `clockSkew` | 30 s (0–300) | RFC 7519 §4.1.4 |
| `requireExpiration` | `true` | ASVS 9.2.1 |
| `tokenType` | not checked | RFC 8725 §3.11, ASVS 9.2.2 |

Keys are matched by `kid`, then `"default"`, then the only key configured.
HS* keys must be secrets of at least the hash size and never PEM; RS* keys
RSA ≥ 2048 bits; ES* keys EC on the algorithm's curve (ADR-005).

```php
use KaririCode\Authenticator\Validator\InMemoryReplayGuard;

$validator = new JwtValidator(
    keys: ['default' => $hmacSecretOf32BytesOrMore],
    policy: new JwtValidationPolicy(allowedAlgorithms: ['HS256'], tokenType: 'at+jwt'),
    replayGuard: new InMemoryReplayGuard(),   // use a shared store under PHP-FPM
);
```

### 6.2 API keys

```php
use KaririCode\Authenticator\Validator\ApiKeyValidator;

$keys = ApiKeyValidator::fromPlaintext([
    'billing-2026' => ['key' => $plaintextKey, 'roles' => ['billing']],
]);
// or store only digests:
$keys = new ApiKeyValidator(['billing-2026' => ['hash' => hash('sha256', $plaintextKey)]]);
```

Keys are read from `X-API-Key`. Query-string keys are disabled unless you pass
`new HttpCredentialExtractor(apiKeyQueryParam: 'api_key')` (CWE-598).

### 6.3 HTTP Basic

```php
use KaririCode\Authenticator\Validator\BasicValidator;

$basic = BasicValidator::fromHashMap([
    'alice' => ['hash' => password_hash('s3cret', PASSWORD_DEFAULT), 'roles' => ['admin']],
]);
$basic = new BasicValidator($userRepository->verify(...)); // closure returning claims or null
```

### 6.4 mTLS client certificates

```php
use KaririCode\Authenticator\Validator\ClientCertValidator;

$mtls = new ClientCertValidator(
    allowedDns: ['CN=billing-svc,O=Acme'],
    allowedFingerprints: ['AB:CD:EF:...'],   // SHA-256; pinning fails closed
    cnRoleMapping: ['billing-svc' => ['roles' => ['service']]],
);
```

HTTP certificates come from the `client_certificate` request attribute set by
kariricode/http's `ClientCertificateMiddleware`. gRPC certificate metadata is
read only with `new MetadataCredentialExtractor(trustCertificateMetadata: true)`,
behind `MutualTlsInterceptor` in required mode or a proxy that strips client
values.

### 6.5 Several schemes at once

```php
use KaririCode\Authenticator\Extractor\ChainExtractor;
use KaririCode\Authenticator\Extractor\MetadataCredentialExtractor;
use KaririCode\Authenticator\Validator\ChainValidator;

$pipeline = new AuthenticationPipeline(
    new ChainExtractor(new HttpCredentialExtractor(), new MetadataCredentialExtractor()),
    new ChainValidator($jwtValidator, $keys, $basic, $mtls),
    new ClaimsIdentityProvider(),
);
$pipeline->authenticate($request)->identity->scheme; // scheme actually validated
```

### 6.6 gRPC

```php
use KaririCode\Authenticator\Integration\GrpcAuthenticationInterceptor;
use KaririCode\Grpc\Handler\InterceptorPipeline;

$interceptors = (new InterceptorPipeline())->pipe(new GrpcAuthenticationInterceptor($pipeline));
// handler: $request->metadata->get(GrpcAuthenticationInterceptor::SUBJECT_KEY)
```

Client-sent `x-identity-subject` / `x-identity-claims` are removed; failures
return UNAUTHENTICATED (16), internal errors UNAVAILABLE (14).

### 6.7 WebSocket handshake

```php
use KaririCode\Authenticator\Extractor\HandshakeCredentialExtractor;

$parsed = $negotiator->parseRequest($rawUpgradeRequest);          // kariricode/websocket
$credential = (new HandshakeCredentialExtractor())->extract($parsed['headers']);
// Sec-WebSocket-Protocol: chat.v1, access_token.<jwt>  →  BearerToken
```

### 6.8 Observability

```php
use KaririCode\Authenticator\Observability\AuthenticationMetrics;
use KaririCode\Authenticator\Observability\ObservedAuthenticator;

$metrics = new AuthenticationMetrics();
$authenticator = new ObservedAuthenticator($pipeline, $metrics, $yourTracingObserver);
// $metrics->attempts, ->failed, ->failuresByReason['expired'], ->attemptsByScheme['Bearer']
```

### 6.9 Exceptions instead of results

```php
use KaririCode\Authenticator\Exception\AuthenticationException;

try {
    $identity = $pipeline->authenticate($request)->requireIdentity();
} catch (AuthenticationException $e) {
    $e->getCode();          // 8413 for FailureReason::Expired
    $e->httpStatusCode();   // 401
    $e->clientMessage();    // safe to show
}
```

### 6.10 Revocation

Tokens revoked by the issuer (logout, password change) are refused before
`exp` when the validator is wrapped (ADR-008):

```php
use KaririCode\Authenticator\Validator\RevocationCheckingValidator;

$validator = new RevocationCheckingValidator($jwtValidator, $revocationList);
// $revocationList->isRevoked($jti, $sub, $iat) reads the issuer's store
```

The decorated validator then needs `jti`, `sub` and `iat`; a revoked token
fails as `FailureReason::Revoked` (8426).

### 6.11 Request context

```php
use KaririCode\Authenticator\Integration\ContextPublishingAuthenticator;
use KaririCode\Contract\Security\Identity;

$authenticator = new ContextPublishingAuthenticator($pipeline, $contextStorage);
// later, anywhere in the same request:
$identity = $contextStorage->find(Identity::class); // never null after authenticate()
```

`$contextStorage` is the runtime's `KaririCode\Contract\Context\ContextStorage`
(one context per request, coroutine or fiber; cleared at the end).

## 7. Conformance

| ARFA 1.3 principle | How |
|---|---|
| P1 Immutable State | value objects and services `final readonly` |
| P2 Flow Composition | extract → validate → resolve; chains |
| P4 Protocol Agnosticism | protocol logic only in extractors and adapters |
| P5 Observability | `ObservedAuthenticator`, `AuthenticationMetrics`, stable codes |

| OWASP ASVS 5.0 | Status |
|---|---|
| 9.1.1 verify before use · 9.1.2 allowlist + key-confusion control · 9.1.3 trusted keys | implemented |
| 9.2.1 `exp`/`nbf` · 9.2.2 token type · 9.2.3 audience | implemented (type/audience via policy) |
| 9.2.4 audience restriction at the issuer | issuer-side, not applicable |

`composer.json` declares the levels as Spec v4.3.3 §4 requires:

```json
"extra": { "kariricode": { "arfa": { "version": "1.3", "level": 1 },
                           "asvs": { "version": "5.0", "level": 2 },
                           "spec": "4.3.3" } }
```

kariricode/contract 2.11: `Identity` and `AnonymousIdentity` implement
`Security\Identity` (including its semantics: a present `null` claim reads as
`null`, roles and scopes without duplicates); `ConfigurationException`
implements the `Configuration` family (ADR-009).

Standards implemented: RFC 7515/7518/7519 (JWS/JWA/JWT), RFC 8725 (JWT BCP),
RFC 9110 §11 (HTTP authentication), RFC 6750 (bearer), RFC 7617 (Basic),
RFC 6455 (WebSocket), PSR-7/15/17/20.

## 8. Error Codes

| Code | Meaning |
|---|---|
| 8400 | `JwtValidator` without signing keys |
| 8401 | empty signing key |
| 8402 | unsupported algorithm in the allowlist (including `none`) |
| 8403 | empty algorithm allowlist |
| 8404 | clock skew outside 0–300 s |
| 8405 | invalid API key entry |
| 8406 | Basic user entry without a `password_hash()` value |
| 8407 | realm cannot be sent in WWW-Authenticate |
| 8410–8426 | `AuthenticationException`, one per `FailureReason` (8410 missing credential … 8424 internal error, 8425 invalid token type, 8426 revoked) |

Package range: 8400–8599 — 8400–8499 for this verification layer, 8500–8599 for
the login layer after the merge (ADR-010).

## 9. Testing and Quality Gates

```bash
composer install            # the runtime and the PSR test packages, from composer.lock
kcode init                  # the toolchain pinned in devkit.php, into .kcode/
composer check              # cs-check + phpstan + psalm + complexity + the three suites + mutation
composer test-conformance   # Spec rules (AST), fail-closed security suite, error codes
composer security           # validate, audit of both locks, secret scan
composer sbom               # CycloneDX 1.5 → sbom.cdx.json
```

The tools come from [KaririCode Devkit](https://github.com/KaririCode-PHP/devkit)
with the configs committed at the root (ADR-011). Results for 4.2.0, measured
on 2026-11-27: 538 tests / 2 832 assertions passing; PHPStan level max with
the strict rules and Psalm level 1 without errors; 0 style violations (PER
Coding Style); every method within cyclomatic 10, cognitive 15, nesting 3;
line coverage 98.3 %; MSI 91.3 %; `composer audit` and the secret scan clean.
Details: [docs/quality/QD-V433-COMPLIANCE.md](docs/quality/QD-V433-COMPLIANCE.md).

## 10. Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Pull requests must pass
`composer check` and `composer security`.

## 11. Changelog

See [CHANGELOG.md](CHANGELOG.md). 4.1.0 contains breaking changes and security
fixes; the changelog lists how to upgrade from 4.0.0.

## 12. License

MIT — see [LICENSE](LICENSE).

## 13. About KaririCode

Part of the [KaririCode Framework](https://kariricode.org) ecosystem, built on
the ARFA 1.3 specification and the KaririCode Code Quality Specification V4.0.
