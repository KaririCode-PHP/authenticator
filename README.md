# KaririCode Authenticator

[![CI](https://github.com/KaririCode-PHP/authenticator/actions/workflows/ci.yml/badge.svg)](https://github.com/KaririCode-PHP/authenticator/actions/workflows/ci.yml)
[![Packagist](https://img.shields.io/packagist/v/kariricode/authenticator)](https://packagist.org/packages/kariricode/authenticator)
[![PHP](https://img.shields.io/badge/PHP-%5E8.4-777BB4)](composer.json)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![ARFA](https://img.shields.io/badge/ARFA-1.3%20level%201-blue)](#conformance)
[![ASVS](https://img.shields.io/badge/ASVS-5.0%20level%202-blue)](SECURITY.md)
[![Spec](https://img.shields.io/badge/Spec-4.8.1-blue)](https://github.com/KaririCode-PHP/specification/releases/tag/v4.8.1)

Request verification over HTTP, gRPC and WebSocket, and login with passwords, MFA, sessions and tokens.

## Contents

- [Overview](#overview)
- [Requirements](#requirements)
- [Installation](#installation)
- [Usage](#usage)
- [Request verification](#request-verification)
- [Login](#login)
- [Limits](#limits)
- [Architecture](#architecture)
- [Errors](#errors)
- [Conformance](#conformance)
- [Compatibility](#compatibility)
- [Development](#development)
- [Documentation](#documentation)
- [Security](#security)
- [Contributing](#contributing)
- [Changelog](#changelog)
- [License](#license)

## Overview

Authentication for PHP 8.4+, in two layers that share one identity type,
one JWT verifier and one revocation store:

- **Verification layer** — one pipeline (extract a credential, validate it,
  resolve an identity) serves HTTP (PSR-15), gRPC and WebSocket. Supported
  credentials: JWT/JWS (HS, RS and ES families), opaque tokens, API keys,
  HTTP Basic and mTLS client certificates.
- **Login layer** — password login with throttling and lockout, NIST SP
  800-63B-4 password rules with breached-password checks, TOTP and recovery
  codes, server-side sessions, remember-me, trusted devices, token issuance
  (JWT pairs with refresh families, single-use purpose tokens, opaque
  tokens), social login with PKCE, and audit events.

Expected failures are typed results, never exceptions; every error path fails
closed. Secure defaults: `exp` required, `none` impossible, keys bound to their
algorithm family, no API keys from URLs, no certificates from client metadata
unless you opt in, secrets stored only as digests, and one answer for an
unknown account and a wrong password.

Identities implement `KaririCode\Contract\Security\Identity`, so authorization,
routers and handlers type against kariricode/contract instead of this package.

## Requirements

| Package | Needed for |
|---|---|
| PHP ≥ 8.4, `ext-openssl` | everything (RS*/ES* signing and verification) |
| `psr/clock` ^1.0 | everything (installed automatically) |
| `kariricode/contract` ^2.14.1 | `Security\Identity`, `Context\ContextStorage`, `Resilience\RateLimiter`, exception families |
| `psr/http-server-middleware`, `psr/http-factory` | `HttpAuthenticationMiddleware` |
| `psr/http-client`, `psr/http-factory` | `HibpBreachedPasswordChecker` (PSR-18/17) |
| `psr/simple-cache` (optional) | caching Pwned Passwords ranges |
| `psr/log` | `LoginAuditTrail` |
| `ext-pdo` | `PdoOpaqueTokenStorage` (PostgreSQL, MySQL, MariaDB, SQLite) |
| `ext-redis` | `RedisCounterStore`, `RedisOpaqueTokenStorage` |
| `kariricode/http` (optional) | PSR-7/17 implementation, `ClientCertificateMiddleware` for mTLS |
| `kariricode/grpc` (optional) | `GrpcAuthenticationInterceptor` |
| `kariricode/websocket` (optional) | handshake headers for `HandshakeCredentialExtractor` |

## Installation

```bash
composer require kariricode/authenticator
```

## Usage

### Verify requests

```php
// illustrative — $issuerPublicKeyPem comes from your application or an earlier example
use KaririCode\Authenticator\AuthenticationPipeline;
use KaririCode\Authenticator\Core\Extractor\HttpCredentialExtractor;
use KaririCode\Authenticator\Core\Identity\ClaimsIdentityProvider;
use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
use KaririCode\Authenticator\Core\Validator\JwtValidator;
use KaririCode\Authenticator\Integration\HttpAuthenticationMiddleware;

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
realm="orders"`; with an invalid one, `error="invalid_token"` is added. The
body is RFC 9457 problem details, the format of every other error of the
pipeline (`{"type":"about:blank","title":"Unauthorized","status":401,"detail":"Authentication required"}`),
with `Cache-Control: no-store`; it names no reason more precise than the
detail, so a forged token cannot be told from a revoked one.

### Log users in

```php
// illustrative — $users comes from your application or an earlier example
use KaririCode\Authenticator\Core\LoginGuard;
use KaririCode\Authenticator\Core\LoginOrchestrator;
use KaririCode\Authenticator\Core\ProviderRegistry;
use KaririCode\Authenticator\Core\Security\AccountLockout;
use KaririCode\Authenticator\Core\Security\Argon2idHasher;
use KaririCode\Authenticator\Core\Session\Sessions;
use KaririCode\Authenticator\Enum\LoginStatus;
use KaririCode\Authenticator\Integration\InMemoryCounterStore;
use KaririCode\Authenticator\Integration\PdoOpaqueTokenStorage;
use KaririCode\Authenticator\Provider\PasswordProvider;
use KaririCode\Authenticator\ValueObject\AuthenticationContext;
use KaririCode\Authenticator\ValueObject\Credentials;

$counters = new InMemoryCounterStore();               // RedisCounterStore across processes
$login = new LoginOrchestrator(
    new ProviderRegistry(new PasswordProvider($users, new Argon2idHasher())),   // $users: your UserProvider
    new LoginGuard($addressLimiter, $principalLimiter, new AccountLockout($counters)), // kariricode/contract RateLimiters
);
$sessions = new Sessions(new PdoOpaqueTokenStorage($pdo, 'auth_sessions'));

$result = $login->login(new Credentials($email, $password), new AuthenticationContext($ip, $userAgent));
if ($result->status === LoginStatus::Succeeded) {
    $cookie = $sessions->start($result->identity)->value;   // Secure, HttpOnly, SameSite cookie
}

// Later requests:
$identity = $sessions->resume($cookieValue);                // null once ended or expired
```

Every refusal is a `LoginResult` with a status — `Failed`, `AccountLocked`,
`RateLimited`, `ProviderUnavailable` — and an exception carrying its code for
the log; show the user one generic message.

## Request verification

### JWT validation policy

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
// illustrative — $hmacSecretOf32BytesOrMore comes from your application or an earlier example
use KaririCode\Authenticator\Core\Validator\InMemoryReplayGuard;
use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
use KaririCode\Authenticator\Core\Validator\JwtValidator;

$validator = new JwtValidator(
    keys: ['default' => $hmacSecretOf32BytesOrMore],
    policy: new JwtValidationPolicy(allowedAlgorithms: ['HS256'], tokenType: 'at+jwt'),
    replayGuard: new InMemoryReplayGuard(),   // use a shared store under PHP-FPM
);
```

With a replay guard every token needs a `jti`; one without it is refused
(ADR-016).

### API keys

```php
// illustrative — $plaintextKey comes from your application or an earlier example
use KaririCode\Authenticator\Core\Validator\ApiKeyValidator;

$keys = ApiKeyValidator::fromPlaintext([
    'billing-2026' => ['key' => $plaintextKey, 'roles' => ['billing']],
]);
// or store only digests:
$keys = new ApiKeyValidator(['billing-2026' => ['hash' => hash('sha256', $plaintextKey)]]);
```

Keys are read from `X-API-Key`. Query-string keys are disabled unless you pass
`new HttpCredentialExtractor(apiKeyQueryParam: 'api_key')` (CWE-598).

### HTTP Basic

```php
// illustrative — $userRepository comes from your application or an earlier example
use KaririCode\Authenticator\Core\Validator\BasicValidator;

$basic = BasicValidator::fromHashMap([
    'alice' => ['hash' => password_hash('s3cret', PASSWORD_DEFAULT), 'roles' => ['admin']],
]);
$basic = new BasicValidator($userRepository->verify(...)); // closure returning claims or null
```

### mTLS client certificates

```php
use KaririCode\Authenticator\Core\Validator\ClientCertValidator;

$mtls = new ClientCertValidator(
    allowedDns: ['CN=billing-svc,O=Acme'],
    allowedFingerprints: ['AB:CD:EF:...'],   // SHA-256; pinning fails closed
    cnRoleMapping: ['billing-svc' => ['roles' => ['service']]],
);
```

`cnRoleMapping` reads the `CN` attribute itself, not text that looks like one
inside another value. Prefer DNs in RFC 4514 notation: OpenSSL's `/C=BR/CN=x`
escapes nothing, so a name with two `CN` there maps to no role (ADR-016).

HTTP certificates come from the `client_certificate` request attribute set by
kariricode/http's `ClientCertificateMiddleware`. gRPC certificate metadata is
read only with `new MetadataCredentialExtractor(trustCertificateMetadata: true)`,
behind `MutualTlsInterceptor` in required mode or a proxy that strips client
values.

### Several schemes at once

```php
// illustrative — $jwtValidator comes from your application or an earlier example
use KaririCode\Authenticator\AuthenticationPipeline;
use KaririCode\Authenticator\Core\Extractor\ChainExtractor;
use KaririCode\Authenticator\Core\Extractor\HttpCredentialExtractor;
use KaririCode\Authenticator\Core\Extractor\MetadataCredentialExtractor;
use KaririCode\Authenticator\Core\Identity\ClaimsIdentityProvider;
use KaririCode\Authenticator\Core\Validator\ChainValidator;

$pipeline = new AuthenticationPipeline(
    new ChainExtractor(new HttpCredentialExtractor(), new MetadataCredentialExtractor()),
    new ChainValidator($jwtValidator, $keys, $basic, $mtls),
    new ClaimsIdentityProvider(),
);
$pipeline->authenticate($request)->identity->scheme; // scheme actually validated
```

### gRPC

```php
// illustrative — needs kariricode/grpc
use KaririCode\Authenticator\Integration\GrpcAuthenticationInterceptor;
use KaririCode\Grpc\Core\Handler\InterceptorPipeline;

$interceptors = (new InterceptorPipeline())->pipe(new GrpcAuthenticationInterceptor($pipeline));
// handler: $request->metadata->get(GrpcAuthenticationInterceptor::SUBJECT_KEY)
```

Client-sent `x-identity-subject` / `x-identity-claims` are removed; failures
return UNAUTHENTICATED (16), internal errors UNAVAILABLE (14).

### WebSocket handshake

```php
// illustrative — $negotiator comes from your application or an earlier example
use KaririCode\Authenticator\Core\Extractor\HandshakeCredentialExtractor;

$parsed = $negotiator->parseRequest($rawUpgradeRequest);          // kariricode/websocket
$credential = (new HandshakeCredentialExtractor())->extract($parsed['headers']);
// Sec-WebSocket-Protocol: chat.v1, access_token.<jwt>  →  BearerToken
```

### Observability

```php
// illustrative — $pipeline comes from your application or an earlier example
use KaririCode\Authenticator\Core\Observability\AuthenticationMetrics;
use KaririCode\Authenticator\Core\Observability\ObservedAuthenticator;

$metrics = new AuthenticationMetrics();
$authenticator = new ObservedAuthenticator($pipeline, $metrics, $yourTracingObserver);
// $metrics->attempts, ->failed, ->failuresByReason['expired'], ->attemptsByScheme['Bearer']
```

### Exceptions instead of results

```php
// illustrative — $pipeline comes from your application or an earlier example
use KaririCode\Authenticator\Exception\AuthenticationException;
use KaririCode\Authenticator\Exception\ExpiredCredentialException;

try {
    $identity = $pipeline->authenticate($request)->requireIdentity();
} catch (ExpiredCredentialException $e) {
    // one class per FailureReason: here, ask the client to refresh its token
} catch (AuthenticationException $e) {
    $e->getCode();          // the code of its reason, 8410–8426
    $e->httpStatusCode();   // 401, or 503 for AuthenticationUnavailableException
    $e->clientMessage();    // safe to show; getMessage() returns the same text
    $e->diagnostic;         // the internal detail, for logs only
}
```

The message of a failure states its rule and never repeats a value from the
request (ADR-014). `$diagnostic` and a result's `detail` are for logs:
control and bidirectional characters in them are escaped and they stop after
512 characters, so text copied from a request cannot forge a log line, and a
rejected `alg` or `kid` header is never repeated.

### Revocation

Tokens revoked by the issuer (logout, password change) are refused before
`exp` when the validator is wrapped (ADR-008):

```php
// illustrative — $jwtValidator comes from your application or an earlier example
use KaririCode\Authenticator\Core\Validator\RevocationCheckingValidator;

$validator = new RevocationCheckingValidator($jwtValidator, $revocationList);
// $revocationList->isRevoked($jti, $sub, $iat) reads the issuer's store
```

The decorated validator then needs `jti`, `sub` and `iat`; a revoked token
fails as `FailureReason::Revoked` (8426). `Core\Security\RevocationStore` is the
login layer's implementation of `RevocationList`.

### Request context

```php
// illustrative — $pipeline comes from your application or an earlier example
use KaririCode\Authenticator\Integration\ContextPublishingAuthenticator;
use KaririCode\Contract\Security\Identity;

$authenticator = new ContextPublishingAuthenticator($pipeline, $contextStorage);
// later, anywhere in the same request:
$identity = $contextStorage->find(Identity::class); // never null after authenticate()
```

`$contextStorage` is the runtime's `KaririCode\Contract\Context\ContextStorage`
(one context per request, coroutine or fiber; cleared at the end).

## Login

### Password login and throttling

`LoginOrchestrator` trims and lower-cases the principal, refuses through
`LoginGuard` before any credential is checked, asks the provider for the
credentials' key (`password` by default), and emits one audit event per
answer.

| Control | Behaviour |
|---|---|
| Address and principal limiters | any `KaririCode\Contract\Resilience\RateLimiter`; only wrong credentials are charged; an IPv6 client counts by its /64; keys are SHA-256 digests |
| Account lockout | `AccountLockout` over a `CounterStore`: exponential, from the 5th failure by default (`LockoutPolicy`); the failure that starts a lock answers with it |
| Credential stuffing | optional `CredentialStuffingDetector`: too many distinct principals failing from one address |
| Same answer | an unknown account and a wrong password both give 8800, and an unknown account still costs one hash verification |
| Rehash | a correct password stored with outdated parameters is hashed again and saved |

Hashers: `Argon2idHasher` (19 MiB, t = 2, p = 1 by default) and
`BcryptHasher` (cost 12, no prehash); each verifies the other's hashes, so a
migration needs no flag day. A provider that throws gives
`ProviderUnavailable` with its cause; your own `LoginProvider` (LDAP, a
legacy store) plugs into `ProviderRegistry`.

### Password rules and breached passwords

```php
// illustrative — $psr18Client comes from your application or an earlier example
use KaririCode\Authenticator\Core\Security\HibpBreachedPasswordChecker;
use KaririCode\Authenticator\Core\Security\PasswordPolicyEnforcer;
use KaririCode\Authenticator\ValueObject\PasswordPolicy;

$enforcer = new PasswordPolicyEnforcer(
    new HibpBreachedPasswordChecker($psr18Client, $psr17RequestFactory, $psr16Cache),
    PasswordPolicy::singleFactor(),            // 15 characters; withSecondFactor(): 8
);
$enforcer->enforce($newPassword, $email, 'Acme');   // throws a PasswordRejectedException with $violations
```

NIST SP 800-63B-4 §3.1.1.2: length counted in code points, a maximum of at
least 64, no composition rules, the whole password compared with words tied
to the account, and a blocklist — the Pwned Passwords range API, queried by a
five-character SHA-1 prefix with padding. When the blocklist cannot be
reached the password is refused (8892), never accepted unchecked.

### Second factor

```php
// illustrative — $totpProvider comes from your application or an earlier example
use KaririCode\Authenticator\Core\LoginOrchestrator;
use KaririCode\Authenticator\Core\Mfa\MfaChallenges;
use KaririCode\Authenticator\Core\Mfa\MfaProviders;
use KaririCode\Authenticator\Core\SecondFactor;
use KaririCode\Authenticator\Core\Security\AccountLockout;
use KaririCode\Authenticator\Enum\AuthenticationLevel;
use KaririCode\Authenticator\Enum\LoginStatus;
use KaririCode\Authenticator\Enum\MfaMethod;

$secondFactor = new SecondFactor(
    new MfaProviders($totpProvider, $backupCodeProvider),
    new MfaChallenges($challengeStorage),       // server-side, 5 minutes, single use
    new AccountLockout($counters),              // wrong codes lock the second factor
    $trustedDevices,                            // optional
);
$login = new LoginOrchestrator($providers, $guard, $secondFactor, $events);

$result = $login->login($credentials, $context, $deviceCookie);
if ($result->status === LoginStatus::MfaRequired) {
    // show the methods: $secondFactor->methods($result->challengeToken)
    $result = $login->completeMfa($result->challengeToken, MfaMethod::Totp, $code, $context);
}
$result->level;   // AuthenticationLevel::Mfa
```

Enrolment: `TotpEnroller::begin()` returns the secret, the `otpauth://` URI
and ten recovery codes, and stores nothing until `confirm()` receives a valid
code. TOTP follows RFC 6238 (SHA-1, 6 digits, 30 s, ±1 step) with each code
accepted once; `new TotpVerifier($counters, driftSteps: 0)` accepts the
current step only, the 30-second lifetime of ASVS 5.0 6.5.5. Recovery codes
are stored hashed and consumed atomically.
A trusted device (`TrustedDevices`) skips the prompt but leaves the login at
`AuthenticationLevel::Password`: NIST SP 800-63B-4 §5.1 does not let a
"remember my browser" feature replace authentication.

### Sessions

| `SessionPolicy` | Default | Rule |
|---|---|---|
| `idleSeconds` | 1 800 | renewed by every `resume()` |
| `absoluteSeconds` | 86 400 | counted from the session's start, never moved |

```php
// illustrative — $sessions comes from your application or an earlier example
$token = $sessions->start($identity);            // kss_ + 256 random bits
$identity = $sessions->resume($cookieValue);     // renews the idle timeout
$new = $sessions->regenerate($cookieValue);      // after a privilege change (CWE-384)
$sessions->endAll($subject);                     // after a password change
```

Only authentication state is kept; application data belongs in the
application's own session.

### Remember me

```php
// illustrative — $rememberStorage comes from your application or an earlier example
use KaririCode\Authenticator\Core\Session\RememberMe;

$rememberMe = new RememberMe($rememberStorage, $revocations);   // RevocationStore
$cookie = $rememberMe->issue($identity)->value;
$restored = $rememberMe->restore($cookieValue);   // RememberedLogin: identity + the next token
```

Each use hands out the next token of a family. The replaced token keeps
working for 30 s (`RememberMePolicy`, 0–60 s) for requests already in flight;
if it comes back later, two parties hold the family and the whole family is
revoked. A restored login is at `AuthenticationLevel::Remembered`: ask for the
password before anything sensitive.

### Issuing tokens

```php
// illustrative — $privateKeyPem comes from your application or an earlier example
use KaririCode\Authenticator\Core\Token\JwtIssuer;
use KaririCode\Authenticator\Core\Token\JwtTokens;
use KaririCode\Authenticator\Core\Token\OpenSslJwtSigner;

$issuer = new JwtIssuer(new OpenSslJwtSigner($privateKeyPem, 'ES256', '2026-12'), 'https://auth.example.com', 'orders-api');
$tokens = new JwtTokens($issuer, $revocations, $users);

$pair = $tokens->issuePair($identity);            // at+jwt (15 min) and refresh+jwt (14 days)
$refreshed = $tokens->refresh($pair->refreshToken->value);   // rotation; reuse revokes the family
$validator = $tokens->accessTokenValidator();     // JwtValidator behind RevocationCheckingValidator
```

To replace the signing key, pass the new signer and keep the old key for
verification until its last token expires (14 days by default, at most 30):

```php
// illustrative — $newPrivateKeyPem and $oldPublicKeyPem come from your application
use KaririCode\Authenticator\Core\Token\JwtIssuer;
use KaririCode\Authenticator\Core\Token\OpenSslJwtSigner;
use KaririCode\Authenticator\Core\Token\RetiredKey;

$issuer = new JwtIssuer(
    new OpenSslJwtSigner($newPrivateKeyPem, 'ES256', '2027-03'),
    'https://auth.example.com',
    'orders-api',
    retiredKeys: [new RetiredKey('2026-12', 'ES256', $oldPublicKeyPem)],
);
```

Leave a compromised key out: every token it signed fails at once.

`PurposeTokens` issues single-use tokens for password resets, e-mail
verification and login links; `OpaqueTokens` issues random `kat_`/`krt_`
tokens kept as digests, verified by `OpaqueTokenValidator`.

### Social login

```php
// illustrative — $externalAccounts comes from your application or an earlier example
use KaririCode\Authenticator\Core\SocialLogin;

$social = new SocialLogin($externalAccounts, null, $googleAdapter, $githubAdapter);

$pending = $social->begin('google');           // keep $pending in the session, redirect to $pending->url

// on /login/google/callback: each provider has a redirect URI of its own
$result = $social->complete($pending, $code, $state, 'google');
$result = $login->afterFirstFactor($result, 'social:google', $context, $deviceCookie);
```

The authorization code flow with PKCE (S256) and a 256-bit state; the
provider comes from the pending login, never from the callback. With more
than one provider, `complete()` also needs the provider whose redirect URI
received the response, and refuses one that differs (8803) before the code
reaches a token endpoint: the mix-up defence of RFC 9700 §4.4.2. Without it,
`complete()` answers `ProviderUnavailable` with 8882. Adapters implement
`SocialProvider` (`authorizationUrl()`, `exchange()`); your
`ExternalAccounts` follows links by the provider's stable identifier and
decides, for verified e-mails only, whether an unlinked identity gets an
account.

### Audit events

```php
// illustrative — $logger comes from your application or an earlier example
use KaririCode\Authenticator\Event\EventSink;
use KaririCode\Authenticator\Integration\LoginAuditTrail;

$events = new EventSink((new LoginAuditTrail($logger))(...));
$events = new EventSink(static fn(object $event) => $dispatcher->dispatch($event));   // PSR-14
```

Each answer emits `LoginSucceeded`, `SecondFactorRequested` or `LoginFailed`
(account, provider, status, AU code, request context). No secret, token or
exception message is logged, and a listener failure never changes a login.

### Storage

| Port | Bridges |
|---|---|
| `CounterStore` — limiters, lockout, revocation, TOTP replay | `InMemoryCounterStore`, `RedisCounterStore` |
| `OpaqueTokenStorage` — opaque tokens, sessions, remember-me, devices, MFA challenges | `InMemoryOpaqueTokenStorage`, `PdoOpaqueTokenStorage` (`createTableStatements()`, `purgeExpired()`), `RedisOpaqueTokenStorage` |
| `UserProvider`, `ExternalAccounts`, `TotpSecretStore`, `BackupCodeStore` | your user store |

Stores receive SHA-256 digests of tokens, never the tokens. Give each service
its own table or prefix: `endAll()` and `forgetAll()` remove every token of
the subject in their storage.

## Limits

- JWT key checks parse the PEM on every validation; there is no key cache ([ADR-005](docs/adr/ADR-005-jwt-validation-hardening.md)).
- A client that never received the answer to a refresh and retries it looks like a reused token: its family is revoked ([ADR-016](docs/adr/ADR-016-deep-review-hardening.md)).
- `JwtTokens::refresh()` builds the new access token from the account as it is now; scopes granted only to the first pair are not carried over.
- `OpaqueTokens::refresh()` keeps the identity stored at login: call `revokeAll()` when roles change or an account is removed.
- The gRPC interceptor needs kariricode/grpc installed ([ADR-007](docs/adr/ADR-007-adapter-trust-boundaries.md)).
- A failure of the `Unauthenticated` family (an authentication that failed, a refused login, a locked account) that reaches an edge encoding failures by category answers 401; a throttled login answers 429 with Retry-After (`ResourceExhausted`); a dependency that could not answer is `Runtime` ([ADR-013](docs/adr/ADR-013-families-of-contract-2-14.md), [ADR-014](docs/adr/ADR-014-specification-4-8-1.md)).

## Architecture

```
Verification (every request)
source ──▶ CredentialExtractor ──▶ TokenValidator ──▶ IdentityProvider ──▶ AuthenticationResult
           HTTP / gRPC / WS         JWT, opaque, API     claims + scheme       authenticated, identity,
           (protocol-aware)         key, Basic, mTLS     → Identity            reason, detail, scheme

Login (once per sign-in)
Credentials ──▶ LoginGuard ──▶ LoginProvider ──▶ SecondFactor ──▶ LoginResult ──▶ Sessions / JwtTokens /
                limits,        password, or       TOTP, recovery    Succeeded,      OpaqueTokens / RememberMe
                lockout        your own           codes, devices    MfaRequired, …
                                    ▲
                SocialLogin ── OAuth 2.0 + PKCE ──┘ (afterFirstFactor)
```

```
Contract/            verification: Authenticator, Credential, CredentialExtractor, TokenValidator,
                     IdentityProvider, ReplayGuard, RevocationList, AuthenticationObserver
                     login: Login, LoginProvider, UserProvider, PasswordHasher, BreachedPasswordChecker,
                     AccountLockoutPolicy, CounterStore, TokenIssuer, OpaqueTokenStorage, MfaProvider,
                     TotpSecretStore, BackupCodeStore, SocialProvider, ExternalAccounts
Core/Credential/     BearerToken, BasicCredential, ApiKeyCredential, ClientCertCredential
Core/Extractor/      HttpCredentialExtractor, MetadataCredentialExtractor,
                     HandshakeCredentialExtractor, ChainExtractor
Core/Validator/      JwtValidator, JwtValidationPolicy, RevocationCheckingValidator, OpaqueTokenValidator,
                     ApiKeyValidator, BasicValidator, ClientCertValidator, ChainValidator, InMemoryReplayGuard
Core/Identity/       Identity, AnonymousIdentity, ClaimsIdentityProvider
Core/Result/         AuthenticationResult, ValidationResult, LoginResult, RefreshResult
Integration/         HttpAuthenticationMiddleware (PSR-15), GrpcAuthenticationInterceptor,
                     ContextPublishingAuthenticator, InMemory/Redis CounterStore,
                     InMemory/Pdo/Redis OpaqueTokenStorage, IdentityCodec, LoginAuditTrail
Core/Observability/  ObservedAuthenticator, AuthenticationMetrics
Core/                LoginOrchestrator, LoginGuard, ProviderRegistry, SecondFactor, SocialLogin
Provider/            PasswordProvider
Core/Security/       Argon2idHasher, BcryptHasher, PasswordPolicyEnforcer, HibpBreachedPasswordChecker,
                     AccountLockout, CredentialStuffingDetector, RevocationStore
Core/Token/          JwtIssuer, HmacJwtSigner, OpenSslJwtSigner, RetiredKey, JwtTokens,
                     PurposeTokens, OpaqueTokens, …
Core/Session/        Sessions, RememberMe, TrustedDevices
Core/Mfa/            Totp, TotpVerifier, TotpEnroller, TotpMfaProvider, BackupCodeMfaProvider,
                     MfaProviders, MfaChallenges, Base32
Event/               EventSink, LoginSucceeded, LoginFailed, SecondFactorRequested
ValueObject/         Credentials, UserAccount, HashedPassword, policies, tokens, …
Enum/                AuthenticationScheme, FailureReason, AuthenticationLevel, LoginStatus, MfaMethod,
                     TokenType, HashAlgorithm
Exception/           AuthenticatorException → six categories (AuthenticationException,
                     ConfigurationException, LoginFailedException, AccountLockedException,
                     MfaFailedException, PasswordRejectedException), one final class per code
                     (see Errors); DiagnosticText
```

## Errors

Each code has its final class, built by named constructors with fixed
texts; what a handler needs is typed data (ADR-015). A `catch` of a
category takes every class of its block.

| Code | Class | Meaning |
|---|---|---|
| 8400–8407 | `NoSigningKeysException`, `InvalidSigningKeyException`, `UnsupportedSigningAlgorithmException`, `EmptyAlgorithmAllowlistException`, `InvalidClockSkewException`, `InvalidApiKeyEntryException`, `InvalidUserEntryException`, `InvalidRealmException` | the configuration of the verification layer: no keys, empty key, unsupported algorithm (including `none`), empty allowlist, clock skew outside 0–300 s, API key entry, Basic user entry, realm |
| 8410–8426 | one class per `FailureReason`, from `MissingCredentialException` (8410) to `RevokedCredentialException` (8426) | an authentication that failed; `AuthenticationException::forFailure()` builds the class of a reason |
| 8800 | `LoginDeniedException` | invalid credentials — wrong password and unknown account alike |
| 8801 | `ForeignIdentityException` | a social provider answered with the identity of another provider |
| 8802 | `AccountNotFoundException` | no account: a social login without a link or a registration, a refresh for a deleted account |
| 8803 | `LoginContextExpiredException` | login context expired: an unknown MFA challenge, an OAuth state mismatch, a response received for another provider |
| 8805 | `LoginProviderFailedException` | the provider failed instead of answering (cause attached) |
| 8810 / 8811 | `AccountTemporarilyLockedException` / `AccountPermanentlyLockedException` | account locked until `$lockedUntil` / until an administrator unlocks it |
| 8834 | `TokenRevokedException` | a retired refresh token came back: its family is revoked |
| 8860 / 8864 | `InvalidMfaCodeException` / `MfaNotEnrolledException` | wrong second-factor code / no such second factor enrolled |
| 8870 | `RateLimitExceededException` | login rate limit (with the wait for `Retry-After`) |
| 8880–8883 | `ProviderNotRegisteredException`, `InvalidPolicyException`, `InvalidValueException`, `UnusableSigningKeyException` | the configuration of the login layer |
| 8890–8892 | `PasswordPolicyViolationException`, `BreachedPasswordException`, `BreachCheckUnavailableException` | length or context words / breached password / breach check unavailable |

Package range: AU **8400–8499** (verification) and **8800–8899** (login),
registered in CODE-BLOCKS.md of kariricode/exception. Families: the login
and authentication failures are `Unauthenticated`, the login rate limit
`ResourceExhausted`, the password rules and the breach list `Validation`, the
configuration and a foreign identity `Configuration` (ADR-013). A dependency
that could not answer is `Runtime`: `AuthenticationUnavailableException`,
`LoginProviderFailedException` and `BreachCheckUnavailableException`
([ADR-014](docs/adr/ADR-014-specification-4-8-1.md), [ADR-015](docs/adr/ADR-015-one-class-per-failure.md)). A login code from 4.1
maps by adding 1790 (7010 → 8800); ADR-012 lists the codes that were dropped.

## Conformance

This revision declares KaririCode Specification 4.8.1, ARFA 1.3 level 1 and ASVS 5.0 level 2 (`composer.json`, `extra.kariricode`). Its quality record, measured on the CI run of the revision, is [QD-V480-COMPLIANCE](docs/quality/QD-V480-COMPLIANCE.md); the records of earlier versions stay in [docs/quality](docs/quality).

| ARFA 1.3 principle | How |
|---|---|
| P1 Immutable State | value objects and services `final readonly`; state only in stores and metrics |
| P2 Flow Composition | extract → validate → resolve; guard → provider → second factor; chains and decorators |
| P4 Protocol Agnosticism | protocol logic only in extractors and adapters; no HTTP or cookie type in the login layer |
| P5 Observability | `ObservedAuthenticator`, `AuthenticationMetrics`, login events, stable codes |

| OWASP ASVS 5.0 | Status |
|---|---|
| V6 Authentication — password rules, breached passwords, throttling and lockout, generic answers, MFA (TOTP, recovery codes) | implemented in the login layer |
| V7 Session Management — server-side sessions, 256-bit tokens stored as digests, idle and absolute timeouts, regeneration, revoke-all | implemented (`Core/Session/`) |
| 9.1.1 verify before use · 9.1.2 allowlist + key-confusion control · 9.1.3 trusted keys | implemented |
| 9.2.1 `exp`/`nbf` · 9.2.2 token type · 9.2.3 audience | implemented (type/audience via policy) |
| 9.2.4 audience restriction at the issuer | `JwtIssuer` binds one audience per issuer |
| V10 OAuth and OIDC — client side | PKCE S256, state, mix-up defence through the callback's provider (`SocialLogin`); ID token validation is the adapter's |
| V16 Security Logging — authentication events without sensitive data, messages that cannot forge log lines | `EventSink`, `LoginAuditTrail`, `DiagnosticText` |

Requirement by requirement, with what stays with the application and the
tests behind each row: [SECURITY.md](SECURITY.md#asvs-50-requirement-map).

`composer.json` declares the levels as KaririCode Specification 4.8.1 §4 requires:

```json
"extra": { "kariricode": { "arfa": { "version": "1.3", "level": 1 },
                           "asvs": { "version": "5.0", "level": 2 },
                           "spec": "4.8.1",
                           "error-code-range": "AU 8400–8499, 8800–8899" } }
```

kariricode/contract 2.14: `Identity` and `AnonymousIdentity` implement
`KaririCode\Contract\Security\Identity` (including its semantics: a present `null` claim reads as
`null`, roles and scopes without duplicates); every configuration failure
implements the `Configuration` family (ADR-009). Secrets come from
`random_bytes()` rather than an injected engine — a declared exception to Spec
§19.2 (ADR-012).

Standards implemented: RFC 7515/7518/7519 (JWS/JWA/JWT), RFC 8725 (JWT BCP),
RFC 9110 §11 (HTTP authentication), RFC 6750 (bearer), RFC 7617 (Basic),
RFC 6455 (WebSocket), RFC 4226/6238 (HOTP/TOTP), RFC 4648 (Base32), RFC 7636
(PKCE), RFC 9700 (OAuth 2.0 Security BCP), NIST SP 800-63B-4,
PSR-3/7/14/15/16/17/18/20.

## Compatibility

The 171 public types tagged `@api` are covered: within 7.x, a release does not remove or rename a type, a public method, a public property, a constant or an enum case, and does not change a signature in a way that breaks a caller (KaririCode Specification 4.8.1 §32.3). A member to be removed is deprecated first, in a minor release, with its replacement named in its `@deprecated` tag, and goes in the next major ([ADR-015](docs/adr/ADR-015-one-class-per-failure.md) lists what 7.0.0 removed and renamed). Message texts, performance and cache or serialized formats are not part of the promise.

## Development

```bash
composer install            # the runtime and the PSR test packages, from composer.lock
kcode init                  # the toolchain pinned in devkit.php, into .kcode/
composer check              # cs-check + phpstan + psalm + complexity + the three suites + mutation
composer test-conformance   # Spec rules (AST), fail-closed security suite, error codes
composer security           # validate, audit of both locks, secret scan
composer perf-cachegrind    # instruction lanes of a JWT validation and of the pipeline (needs Valgrind)
composer sbom               # CycloneDX 1.5 → sbom.cdx.json
```

The tools come from the signed, admitted [KaririCode DevKit](https://github.com/KaririCode-PHP/devkit)
1.14.0 with the configs committed at the root (ADR-011). Its first-party
cognitive complexity rule applies the E-099 numerical reference without
changing the existing method, class or dependency ceilings. CI also runs `kcode spec:check`,
`kcode perf:audit` and `kcode docs:examples:run`. The measured results of this
revision are in [docs/quality/QD-V480-COMPLIANCE.md](docs/quality/QD-V480-COMPLIANCE.md);
those of 6.0.0 in [QD-V460-COMPLIANCE](docs/quality/QD-V460-COMPLIANCE.md), and
those of 5.0.0 and 5.1.0 in [QD-V433-COMPLIANCE](docs/quality/QD-V433-COMPLIANCE.md).

An application authenticates every request it serves, so `composer
perf-cachegrind` keeps the speed of a JWT validation and of the whole
pipeline: it counts the instructions of the lanes in
[tools/quality](tools/quality), with OPcache and with the JIT, and fails when
one grows more than 1% over the baseline committed in
`tools/quality/devkit-instructions.json` (KaririCode Specification 4.8.1
§13.4). Preserve the baseline's PHP 8.4.28 and
`opcache.file_update_protection=0` setup when checking the historical
instruction counts ([ADR-014](docs/adr/ADR-014-specification-4-8-1.md)).

## Documentation

- [SPEC-001: KaririCode Authenticator — Verification and Login Layers](docs/spec/SPEC-001-authenticator-architecture.md)
- [Architecture decision records](docs/adr) (16)
- [QD-V480-COMPLIANCE: kariricode/authenticator](docs/quality/QD-V480-COMPLIANCE.md)
- [QD-V460-COMPLIANCE: kariricode/authenticator](docs/quality/QD-V460-COMPLIANCE.md)
- [QD-V433 Compliance — kariricode/authenticator 5.0.0 and 5.1.0](docs/quality/QD-V433-COMPLIANCE.md)

## Security

Report a vulnerability privately, as [SECURITY.md](SECURITY.md) describes;
please do not open a public issue.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Pull requests must pass
`composer check` and `composer security`.

Questions and bug reports go to
[GitHub issues](https://github.com/KaririCode-PHP/authenticator/issues).

## Changelog

See [CHANGELOG.md](CHANGELOG.md). 5.0.0 merges the login layer and breaks
both earlier code bases; the changelog has the migration table.

## License

[MIT](LICENSE) © Walmir Silva / KaririCode Framework
