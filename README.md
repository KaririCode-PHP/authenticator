# KaririCode Authenticator

[![CI](https://github.com/KaririCode-PHP/authenticator/actions/workflows/ci.yml/badge.svg)](https://github.com/KaririCode-PHP/authenticator/actions/workflows/ci.yml)
[![Packagist](https://img.shields.io/packagist/v/kariricode/authenticator)](https://packagist.org/packages/kariricode/authenticator)
[![PHP](https://img.shields.io/badge/PHP-%5E8.4-777BB4)](composer.json)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![ARFA](https://img.shields.io/badge/ARFA-1.3%20level%201-blue)](#conformance)
[![ASVS](https://img.shields.io/badge/ASVS-5.0%20level%202-blue)](SECURITY.md)
[![Spec](https://img.shields.io/badge/Spec-4.11.0-blue)](https://github.com/KaririCode-PHP/specification/releases/tag/v4.11.0)

Request verification over HTTP, gRPC and WebSocket, and login with passwords, MFA, sessions and tokens.

An application has to answer two questions about its callers: who is this
request from, and how did that person sign in. This library answers both, with
one identity type. It checks the token, key, password or certificate that
arrives with a request, and it runs the sign-in that hands those tokens and
sessions out. With it you build an API that accepts JWTs and partner API keys,
a website login with a second factor and "remember me", the token endpoint of
your own mobile app, or password-reset and login links.

It needs no framework: the adapters are PSR-15 middleware, a gRPC interceptor
and a reader of WebSocket handshakes. Checking a JWT, a key or a certificate
needs no running service; sessions need a store that
your processes share, Redis or a SQL database; lockout and revocation need
Redis or a counter store you write.

## Contents

- [Overview](#overview)
- [Features](#features)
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

The package has two layers, and you can use either one alone. *Verification*
runs on every request: find a credential, check it, resolve an identity.
*Login* runs once per sign-in: throttle, check the password, ask for the
second factor, then start a session or issue tokens.

Both answer with a typed result: a wrong password, an expired token or a
locked account is a value your code reads, not an exception. A verification
step that throws becomes a 503, never an authenticated request.

| You want to … | Use | See |
|---|---|---|
| protect an HTTP API with the JWTs of an identity server | the verification pipeline and the PSR-15 middleware | [Usage](#verify-the-tokens-of-another-issuer) |
| accept people with tokens and partners with API keys on one route | a chain of validators | [Several schemes at once](#several-schemes-at-once) |
| let only known services call each other | client certificates checked by name and fingerprint | [mTLS client certificates](#mtls-client-certificates) |
| sign users in on a website and keep them signed in | password login, server-side sessions, remember-me | [Log users in](#log-users-in), [Sessions](#sessions) |
| ask for an authenticator-app code after the password | the TOTP second factor with recovery codes | [Second factor](#second-factor) |
| give a mobile app an access token it can renew | JWT or opaque token pairs | [Issuing tokens](#issuing-tokens) |
| send a password-reset, e-mail verification or login link | single-use purpose tokens | [Issuing tokens](#issuing-tokens) |
| offer "sign in with …" | the social login flow, with an adapter you write for the provider | [Social login](#social-login) |

What stays in your application: the user table, the registration and reset
forms, the cookies and TLS, the limits of each rate limiter, and what an
identity may do. Neighbouring packages cover some of it:
[kariricode/authorization](https://github.com/KaririCode-PHP/authorization)
decides access from the same identity,
[kariricode/rate-limiter](https://github.com/KaririCode-PHP/rate-limiter)
implements the limiters the login needs, and
[kariricode/saml](https://github.com/KaririCode-PHP/saml) signs users in
through a company's SAML identity provider. The identity implements
`KaririCode\Contract\Security\Identity`, so handlers type against
kariricode/contract instead of this package.

## Features

### Verify a request

What each protocol adapter reads:

| Credential | HTTP (PSR-7) | gRPC | WebSocket handshake | Checked by |
|---|---|---|---|---|
| JWT | `Authorization` | `authorization` metadata | `Authorization`, or a subprotocol for browsers | signature (HS, RS or ES, 256 to 512), expiry, and the issuer, audience and type you set |
| Opaque token | `Authorization` | `authorization` metadata | as a JWT | lookup in your token storage |
| API key | `X-API-Key`; a query parameter only if you name one | no | `X-API-Key` | SHA-256 digests, several keys valid at once for rotation |
| HTTP Basic | `Authorization` | no | no | a map of password hashes, or your own check |
| Client certificate | a request attribute set after TLS | metadata, only if you trust it | no | Subject DN allowlist, fingerprint pinning, roles by common name |

- **Adapters.** PSR-15 middleware that answers 401 or 503 as RFC 9457 problem
  details, and a gRPC interceptor; both can let anonymous callers through
  ([HTTP](#usage), [gRPC](#grpc), [WebSocket](#websocket-handshake)).
- **Identity.** Subject, roles, scopes and claims, straight from the token or
  resolved by your own provider; readable anywhere in the request through the
  request context ([Request context](#request-context)).
- **Revocation and replay.** Refuse a token before it expires, by token or by
  subject, and optionally accept each token id once
  ([Revocation](#revocation), [JWT validation policy](#jwt-validation-policy)).
- **Metrics and tracing.** Time and count every attempt by scheme and by
  reason of failure, and send it to your own observer
  ([Observability](#observability)).

### Sign a user in

- **Password login.** Argon2id or bcrypt, each verifying the other's hashes
  and rehashing outdated ones; other sources, such as LDAP, plug in as your
  own provider ([Password login](#password-login-and-throttling)).
- **Protection from guessing.** Limits by address and by account, a growing
  lockout, an optional detector of one address trying many accounts, and the
  same answer for an unknown account and a wrong password
  ([Password login](#password-login-and-throttling)).
- **Password rules.** Length and context words as NIST SP 800-63B-4 sets
  them, and a search in Have I Been Pwned that never sends the password
  ([Password rules](#password-rules-and-breached-passwords)).
- **Second factor.** Authenticator apps (TOTP) and recovery codes are
  included, from enrolment to removal; SMS, e-mail and WebAuthn have a place
  in the interface but no implementation. A device can be trusted for up to
  30 days ([Second factor](#second-factor)).
- **Sessions.** Server-side, with an idle and an absolute timeout, a new token
  after a privilege change, and an end-all for one user
  ([Sessions](#sessions)).
- **Remember me.** A token replaced on every use; a copy that comes back later
  revokes the family ([Remember me](#remember-me)).
- **Social login.** The OAuth 2.0 authorization code flow with PKCE, state
  and the mix-up defence; no adapter for a particular provider is included
  ([Social login](#social-login)).
- **Audit events.** Success, failure and second-factor request, to a PSR-3
  log or to any listener ([Audit events](#audit-events)).

### Issue tokens

| | JWT pairs | Opaque pairs | Purpose tokens |
|---|---|---|---|
| For | several services that verify on their own | one service, or services that share the storage | reset, e-mail verification and login links |
| Verified with | a key: HMAC, RSA or ECDSA | a lookup in the storage | the signing key and the revocation store |
| Revoked | at every service that reads the revocation store | at once, everywhere | consumed by the first use |
| Used refresh token returns | the whole family is revoked | only that token is refused | no refresh |
| Roles after a refresh | read again from your user store | those stored at login | no roles |

Signing keys can be replaced while the old one still verifies
([Issuing tokens](#issuing-tokens)).

### Store the state

Counters live in memory or in Redis; tokens, sessions and devices in memory,
in Redis or, through PDO, in PostgreSQL, MySQL, MariaDB or SQLite. Stores
receive digests of the package's tokens, never the tokens
([Storage](#storage)).

### Replace a part

Every step is an interface: extractor, validator, identity provider, login
provider, password hasher, second factor, token issuer and stores
([Architecture](#architecture)). The package's own helpers are public for
those classes: the JSON form of an identity, typed reading of claims, the
Base32 and base64url encodings, and escaping of request text for logs
([Core/Token](src/Core/Token), [Integration](src/Integration)). Each failure
has its own exception class and code ([Errors](#errors)).

## Requirements

| Package | Needed for |
|---|---|
| PHP ^8.4, `ext-openssl`, `ext-mbstring` | everything (RS*/ES* signing and verification, login identifiers) |
| `psr/clock` ^1.0 | everything (installed automatically) |
| `kariricode/contract` ^2.14.1 | `Security\Identity`, `Context\ContextStorage`, `Resilience\RateLimiter`, exception families |
| `psr/http-server-middleware`, `psr/http-factory` | `HttpAuthenticationMiddleware` |
| `psr/http-client`, `psr/http-factory` | `HibpBreachedPasswordChecker` (PSR-18/17) |
| `psr/simple-cache` (optional) | caching Pwned Passwords ranges |
| `psr/log` | `LoginAuditTrail` |
| `ext-pdo` | `PdoCounterStore`, `PdoOpaqueTokenStorage` (PostgreSQL, MySQL, MariaDB, SQLite 3.35 or later) |
| `ext-redis` | `RedisCounterStore`, `RedisOpaqueTokenStorage` |
| `ext-pcntl`, `ext-posix` | `StoreRules`, in the tests of a store that processes share |
| `kariricode/rate-limiter` (optional) | the two `RateLimiter` that `LoginGuard` needs; any implementation of the contract works |
| `kariricode/http` (optional) | PSR-7/17 implementation, `ClientCertificateMiddleware` for mTLS |
| `kariricode/grpc` (optional) | `GrpcAuthenticationInterceptor` |
| `kariricode/websocket` (optional) | handshake headers for `HandshakeCredentialExtractor` |

## Installation

```bash
composer require kariricode/authenticator
```

## Usage

### Protect an HTTP handler

The example signs its own token, so it runs without an identity server. It
needs a PSR-7 implementation and the PSR-15 interfaces:

```bash
composer require nyholm/psr7 psr/http-server-middleware
```

```php
<?php

declare(strict_types=1);

require 'vendor/autoload.php';

use KaririCode\Authenticator\AuthenticationPipeline;
use KaririCode\Authenticator\Core\Extractor\HttpCredentialExtractor;
use KaririCode\Authenticator\Core\Identity\ClaimsIdentityProvider;
use KaririCode\Authenticator\Core\Token\HmacJwtSigner;
use KaririCode\Authenticator\Core\Token\JwtIssuer;
use KaririCode\Authenticator\Enum\TokenType;
use KaririCode\Authenticator\Integration\HttpAuthenticationMiddleware;
use Nyholm\Psr7\Factory\Psr17Factory;
use Nyholm\Psr7\Response;
use Nyholm\Psr7\ServerRequest;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\RequestHandlerInterface;

// Issue a token for user-42, valid for 15 minutes.
$issuer = new JwtIssuer(new HmacJwtSigner(random_bytes(32)), 'https://auth.example.com', 'orders-api');
$token = $issuer->issue(TokenType::Jwt, 'user-42', ['roles' => ['admin']], 900)->value;

// Check it on every request: find it, validate it, resolve an identity.
$middleware = new HttpAuthenticationMiddleware(
    new AuthenticationPipeline(
        extractor: new HttpCredentialExtractor(),
        validator: $issuer->validator(TokenType::Jwt),
        identityProvider: new ClaimsIdentityProvider(),
    ),
    new Psr17Factory(),
    realm: 'orders',
);

$handler = new class () implements RequestHandlerInterface {
    public function handle(ServerRequestInterface $request): ResponseInterface
    {
        $identity = $request->getAttribute(HttpAuthenticationMiddleware::IDENTITY_ATTRIBUTE);

        return new Response(200, [], $identity->subject . ($identity->hasRole('admin') ? ' (admin)' : ''));
    }
};

$request = new ServerRequest('GET', '/orders');
$answer = $middleware->process($request->withHeader('Authorization', 'Bearer ' . $token), $handler);
assert($answer->getStatusCode() === 200);
assert((string) $answer->getBody() === 'user-42 (admin)');

$refused = $middleware->process($request, $handler);
assert($refused->getStatusCode() === 401);
assert($refused->getHeaderLine('WWW-Authenticate') === 'Bearer realm="orders"');
```

A request without a token receives that `401`; with an invalid one,
`error="invalid_token"` is added to the header. The
body is RFC 9457 problem details, the format of every other error of the
pipeline (`{"type":"about:blank","title":"Unauthorized","status":401,"detail":"Authentication required"}`),
with `Cache-Control: no-store`; it names no reason more precise than the
detail, so a forged token cannot be told from a revoked one.

### Verify the tokens of another issuer

When an identity server signs the tokens, give the validator its public key
and the policy your API demands. The rest of the example above stays.

```php
// illustrative — $issuerPublicKeyPem comes from your identity server
use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
use KaririCode\Authenticator\Core\Validator\JwtValidator;

$validator = new JwtValidator(
    keys: ['2026-09' => $issuerPublicKeyPem],
    policy: new JwtValidationPolicy(
        allowedAlgorithms: ['ES256'],
        issuer: 'https://auth.example.com',
        audiences: ['orders-api'],
    ),
);
```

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

$counters = new InMemoryCounterStore();               // RedisCounterStore or PdoCounterStore across processes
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

The in-memory counters above forget everything when the PHP process ends: under
PHP-FPM they lock nobody out. Every refusal is a `LoginResult` with a status — `Failed`, `AccountLocked`,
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
HS* keys must be secrets of at least the hash size, never PEM nor a `file://`
path; RS* keys RSA ≥ 2048 bits; ES* keys EC on the algorithm's curve (ADR-005,
ADR-017).

```php
// illustrative — $hmacSecretOf32BytesOrMore comes from your application or an earlier example
use KaririCode\Authenticator\Core\Validator\InMemoryReplayGuard;
use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
use KaririCode\Authenticator\Core\Validator\JwtValidator;

$validator = new JwtValidator(
    keys: ['default' => $hmacSecretOf32BytesOrMore],
    policy: new JwtValidationPolicy(allowedAlgorithms: ['HS256'], tokenType: 'at+jwt'),
    replayGuard: new InMemoryReplayGuard(),   // new CounterReplayGuard($counters) under PHP-FPM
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

Name at least one DN or fingerprint: with both lists empty, every certificate
the TLS layer accepted is authenticated.

`cnRoleMapping` reads the `CN` attribute itself, not text that looks like one
inside another value, and only from a name in RFC 4514 notation. The notation
of OpenSSL (`/O=Acme/CN=billing-svc`) escapes nothing, so a name in it never
gets a role or a scope; nor does one without a `CN`. Let the TLS terminator
send RFC 4514: `$ssl_client_s_dn` in nginx, not `$ssl_client_s_dn_legacy`; no
`SSLOptions +LegacyDNStringFormat` in Apache; `ssl_c_s_dn(,0,rfc2253)` in
HAProxy. `allowedDns` compares the whole name, in either notation, and
fingerprints do not depend on it (ADR-016).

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

$interceptors = new InterceptorPipeline([new GrpcAuthenticationInterceptor($pipeline)]);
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
| Address and principal limiters | any `KaririCode\Contract\Resilience\RateLimiter`; only wrong credentials are charged, after the check; an IPv6 client counts by its /64; keys are SHA-256 digests |
| Account lockout | `AccountLockout` over a `CounterStore`: exponential, from the 5th failure by default (`LockoutPolicy`); the failure that starts a lock answers with it |
| Logins at once | an account has as many logins under check as it has failures left before its next lock, and one at a time after that; the next answers `RateLimited` (retry after 1 s) and is no failure |
| Credential stuffing | optional `CredentialStuffingDetector`: too many distinct principals failing from one address |
| Same answer | an unknown account and a wrong password both give 8800, and an unknown account still costs one hash verification |
| Rehash | a correct password stored with outdated parameters is hashed again and saved |

Hashers: `Argon2idHasher` (19 MiB, t = 2, p = 1 by default) and
`BcryptHasher` (cost 12, no prehash); each verifies the other's hashes, so a
migration needs no flag day. A provider that throws gives
`ProviderUnavailable` with its cause; your own `LoginProvider` (LDAP, a
legacy store) plugs into `ProviderRegistry`.

Two contracts are optional, and worth it when you write these parts yourself:

- `DecoyHasher`, for a `PasswordHasher`: it writes the hash that an unknown
  account is checked against. Without it the provider has to hash one, and
  under PHP-FPM every login then costs two hashes.
- `ReservingLockoutPolicy`, for an `AccountLockoutPolicy`: it counts a login
  before it is checked. Without it the lock is read before the check and
  written after it, so all the logins that arrive at once are checked.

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
are stored hashed and consumed atomically. Codes that arrive at once count
before they are checked, as logins do: `completeMfa()` can answer `RateLimited`.
Return `null` from `TotpSecretStore::find()` only for a subject without enrollment.
If the stored secret cannot be used, the subject still needs a second factor.
Use a recovery code and enroll a new secret before relying on the app again.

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
$new = $sessions->regenerate($cookieValue);      // after a privilege change (CWE-384); null: the session ended
$sessions->endAll($subject);                     // after a password change
```

`endAll()` also ends a session that is moving to a new token at that moment.

Only authentication state is kept; application data belongs in the
application's own session.

### Remember me

```php
// illustrative — $rememberStorage comes from your application or an earlier example
use KaririCode\Authenticator\Core\Session\RememberMe;

$rememberMe = new RememberMe($rememberStorage, $revocations);   // RevocationStore
$cookie = $rememberMe->issue($identity)->value;
$restored = $rememberMe->restore($cookieValue, $users);   // RememberedLogin: identity + the next token; null: log in
```

Each use hands out the next token of a family. The replaced token keeps
working for 30 s (`RememberMePolicy`, 0–60 s) for requests already in flight;
if it comes back later, two parties hold the family and the whole family is
revoked. A restored login is at `AuthenticationLevel::Remembered`: ask for the
password before anything sensitive.

`$users` is your `UserProvider`, and optional. With it the roles and claims are
those of the account now, and an account that is gone is not restored. Without it
they are those of the login, and a family that is used never ends: a role you
took away comes back with every visit until you call `forgetAll($subject)`.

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
| `CounterStore` — lockout, revocation, TOTP replay | `InMemoryCounterStore`, `PdoCounterStore` (`createTableStatements()`, `purgeExpired()`), `RedisCounterStore` |
| `ReplayGuard` — the `jti` of a single-use JWT | `CounterReplayGuard` over a `CounterStore`, `InMemoryReplayGuard` for one process |
| `RateLimiter` of kariricode/contract — the limits of `LoginGuard` and `CredentialStuffingDetector` | none; [kariricode/rate-limiter](https://github.com/KaririCode-PHP/rate-limiter) or your own |
| `OpaqueTokenStorage` — opaque tokens, sessions, remember-me, devices, MFA challenges | `InMemoryOpaqueTokenStorage`, `PdoOpaqueTokenStorage` (`createTableStatements()`, `purgeExpired()`), `RedisOpaqueTokenStorage` |
| `UserProvider`, `ExternalAccounts`, `TotpSecretStore`, `BackupCodeStore` | your user store |

Stores receive SHA-256 digests of tokens, never the tokens. Give each service
its own table or prefix: `endAll()` and `forgetAll()` remove every token of
the subject in their storage.

A store of your own has rules that fail without an error when it misses one: the
changes are atomic, a lifetime ends when it says and can be longer than 30 days,
and every byte of a key counts. `StoreRules` checks them from your tests and names
the first that is broken:

```php
// illustrative: $open makes the store with a connection of its own each time
$broken = (new StoreRules())->brokenByCounters($open);   // brokenByReplayGuard(), brokenByTokens()
self::assertNull($broken);
```

It sleeps for about four seconds and starts four processes that call the store at
once ([ADR-018](docs/adr/ADR-018-stores-that-processes-share.md)).

## Limits

- Login and the replay check need a store that all processes share: `RedisCounterStore` or `PdoCounterStore`. `InMemoryCounterStore` and `InMemoryReplayGuard` protect a single long-lived process and do not see what another one accepted ([Storage](#storage)).
- `PdoCounterStore` on the connection of the application counts in its transaction: a rollback takes back what was counted. Call it outside a transaction, or give it a connection of its own ([ADR-018](docs/adr/ADR-018-stores-that-processes-share.md)).
- `StoreRules` sees the calls that a store loses between processes, and no proof that it never loses one.
- The Redis stores take phpredis' `\Redis`, not `\RedisCluster` or Predis.
- The verification pipeline has no rate limit: HTTP Basic and API keys can be guessed at the speed your server allows, unless you put a limiter in front ([SECURITY.md](SECURITY.md#authentication-pathways)).
- Whoever sends wrong passwords for an account can keep it locked, up to an hour at a time by default ([SECURITY.md](SECURITY.md#throttling-and-lockout)).
- There is no download of an issuer's key set (JWKS) and no OpenID Connect discovery: keys are configured as PEM or as a secret. ID tokens of a social login are checked by the adapter you write.
- WebAuthn, SMS and e-mail codes are only cases of `MfaMethod`: implement `MfaProvider` to offer them. The package is no OAuth authorization server.
- `revokeAll()` of the JWT tokens cuts off those issued before the current second; one issued in the same second stays valid.
- An error of a login provider becomes `ProviderUnavailable`, but one of a limiter, a counter store or a token storage is thrown to your code. A listener that fails is ignored, so a lost audit event is silent.
- `OpaqueTokens` rotates refresh tokens without the family revocation of `JwtTokens`: a stolen refresh token that is used first keeps working for the thief until `revokeAll()`.
- JWT key checks parse the PEM on every validation; there is no key cache ([ADR-005](docs/adr/ADR-005-jwt-validation-hardening.md)).
- A client that never received the answer to a refresh and retries it looks like a reused token: its family is revoked ([ADR-016](docs/adr/ADR-016-deep-review-hardening.md)).
- `JwtTokens::refresh()` builds the new access token from the account as it is now; scopes granted only to the first pair are not carried over.
- `OpaqueTokens::refresh()` keeps the identity stored at login: call `revokeAll()` when roles change or an account is removed. `RememberMe::restore()` keeps it too, unless you pass the `UserProvider` ([Remember me](#remember-me)).
- The address and principal limiters are charged after the check, since a `RateLimiter` takes no charge back: logins for many accounts that arrive at once from one address can pass the address limit ([SECURITY.md](SECURITY.md#throttling-and-lockout)).
- The gRPC interceptor needs kariricode/grpc installed ([ADR-007](docs/adr/ADR-007-adapter-trust-boundaries.md)).
- A failure of the `Unauthenticated` family (an authentication that failed, a refused login, a locked account) that reaches an edge encoding failures by category answers 401; a throttled login answers 429 with Retry-After (`ResourceExhausted`); a dependency that could not answer is `Runtime` ([ADR-013](docs/adr/ADR-013-families-of-contract-2-14.md), [ADR-014](docs/adr/ADR-014-specification-4-8-1.md)).

## Architecture

```text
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

```text
Contract/            verification: Authenticator, Credential, CredentialExtractor, TokenValidator,
                     IdentityProvider, ReplayGuard, RevocationList, AuthenticationObserver
                     login: Login, LoginProvider, UserProvider, PasswordHasher, DecoyHasher,
                     BreachedPasswordChecker, AccountLockoutPolicy, ReservingLockoutPolicy, CounterStore,
                     TokenIssuer, OpaqueTokenStorage, MfaProvider, TotpSecretStore, BackupCodeStore,
                     SocialProvider, ExternalAccounts
Core/Credential/     BearerToken, BasicCredential, ApiKeyCredential, ClientCertCredential
Core/Extractor/      HttpCredentialExtractor, MetadataCredentialExtractor,
                     HandshakeCredentialExtractor, ChainExtractor
Core/Validator/      JwtValidator, JwtValidationPolicy, RevocationCheckingValidator, OpaqueTokenValidator,
                     ApiKeyValidator, BasicValidator, ClientCertValidator, ChainValidator, InMemoryReplayGuard,
                     CounterReplayGuard
Core/Identity/       Identity, AnonymousIdentity, ClaimsIdentityProvider
Core/Result/         AuthenticationResult, ValidationResult, LoginResult, RefreshResult
Integration/         HttpAuthenticationMiddleware (PSR-15), GrpcAuthenticationInterceptor,
                     ContextPublishingAuthenticator, InMemory/Pdo/Redis CounterStore,
                     InMemory/Pdo/Redis OpaqueTokenStorage, StoreRules, IdentityCodec, LoginAuditTrail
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
| 8410–8426 | one class per `FailureReason`, from `MissingCredentialException` (8410) to `RevokedCredentialException` (8426) | an authentication that failed; `AuthenticationException::forFailure()` builds the class of a reason. The detail for logs is `$diagnostic` |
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

This revision declares KaririCode Specification 4.11.0, ARFA 1.3 level 1 and ASVS 5.0 level 2 (`composer.json`, `extra.kariricode`). Its quality record is [QD-V4110-COMPLIANCE](docs/quality/QD-V4110-COMPLIANCE.md).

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

`composer.json` declares the levels as KaririCode Specification 4.11.0 §4 requires:

```json
"extra": { "kariricode": { "arfa": { "version": "1.3", "level": 1 },
                           "asvs": { "version": "5.0", "level": 2 },
                           "spec": "4.11.0",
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

The 176 public types tagged `@api` are covered: within a major version, a release does not remove or rename a type, a public method, a public property, a constant or an enum case, and does not change a signature in a way that breaks a caller (KaririCode Specification 4.11.0 §32.3). A member to be removed is deprecated first, in a minor release, with its replacement named in its `@deprecated` tag, and goes in the next major ([ADR-015](docs/adr/ADR-015-one-class-per-failure.md) lists what 7.0.0 removed and renamed). Message texts, performance and cache or serialized formats are not part of the promise.

There is one exception, for security. Up to 7.2.0, `JwtValidator` took the text of a `file://` path as an HMAC secret; since 7.2.1 it refuses HS* tokens for such a key, because a path is no secret and may name the public key of another algorithm ([ADR-017](docs/adr/ADR-017-a-path-is-no-secret.md)).

## Development

The commands run on [KaririCode Devkit](https://github.com/KaririCode-PHP/devkit):
install once the `kcode` release that `.github/workflows/ci.yml` pins by
version and SHA-256.

```bash
composer install            # the runtime and the PSR test packages, from composer.lock
kcode init                  # the toolchain pinned in devkit.php, into .kcode/
composer check              # cs-check + phpstan + psalm + complexity + the three suites + mutation
composer test-conformance   # Spec rules (AST), fail-closed security suite, error codes
composer security           # validate, audit of both locks, secret scan, fail-closed tests
composer perf-cachegrind    # instruction lanes of a JWT validation and of the pipeline (needs Valgrind)
composer sbom               # CycloneDX 1.5 → sbom.cdx.json
```

The tools read the configs committed at the root (ADR-011). CI also runs
`kcode spec:check`, `kcode perf:audit` and `kcode docs:examples:run`.

An application authenticates every request it serves, so `composer
perf-cachegrind` counts the instructions of a JWT validation and of the whole
pipeline ([tools/quality](tools/quality)), with OPcache and with the JIT, and
fails when one grows more than 1% over the committed baseline. That baseline
holds for the PHP version and settings it records
([ADR-014](docs/adr/ADR-014-specification-4-8-1.md)).

## Documentation

- [SPEC-001: KaririCode Authenticator — Verification and Login Layers](docs/spec/SPEC-001-authenticator-architecture.md)
- [Architecture decision records](docs/adr) (18)
- [QD-V4110-COMPLIANCE: kariricode/authenticator 7.2.1](docs/quality/QD-V4110-COMPLIANCE.md)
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
