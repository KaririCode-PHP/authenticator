# Changelog

All notable changes to this package are documented here. Format: Keep a
Changelog; versioning: Semantic Versioning.

## [Unreleased]

### Security

- Logins and second-factor codes that arrive at once count before they are
  checked. The lock was read before the check and written after it, so 40
  requests sent together had 40 passwords or codes tried. `AccountLockout` now
  lets as many be checked at once as the account has failures left before its
  next lock (5 by default), and one at a time after that. The next one answers
  `RateLimited` (8870, retry after 1 s) and is no failure, so right logins that
  come together lock nobody out. Handle `LoginStatus::RateLimited` after
  `completeMfa()` too, which did not answer it before. A counter store that does
  not count now refuses the login; before, it let it through. If you call the
  parts of `LoginGuard` yourself, call `attempt()` instead. If you wrote your
  own `AccountLockoutPolicy`, implement `ReservingLockoutPolicy`; if you wrote
  your own `CounterStore`, `increment()` must take a negative `$by`. The address
  and principal limiters are still charged after the check (SECURITY.md).
- An unknown account answers as fast as a wrong password under PHP-FPM too.
  `PasswordProvider` checks it against a decoy hash, and computed that hash on
  first need: in a process that serves one request an unknown account cost two
  hashes and a known one cost one, and the time told which accounts exist.
  `Argon2idHasher` and `BcryptHasher` now write a decoy without computing it, so
  every login costs one hash. If you wrote your own `PasswordHasher`, implement
  `DecoyHasher`: until you do, the first login of each process costs two hashes,
  for known and unknown accounts alike.
- `Sessions::endAll()`, `OpaqueTokens::revokeAll()` and
  `RememberMe::forgetAll()` also end a token that is being replaced at that
  moment. `regenerate()`, `refresh()` and `restore()` took the old token and
  then stored the new one; a call in between found neither, and the new token
  lived on after a password change. The new one is now stored first, and deleted
  again when the old one is gone. `deleteAll()` of `PdoOpaqueTokenStorage` and
  `RedisOpaqueTokenStorage` repeats until it finds no token. If you wrote your
  own `OpaqueTokenStorage` over a database or Redis, let `deleteAll()` do that
  too. A storage that fails during a replacement no longer costs the old token.
- `RememberMe::restore()` takes your `UserProvider` as second argument, and then
  the roles and claims are those of the account now and an account that is gone
  is not restored, as with `JwtTokens`. Without it nothing changes: the login
  comes back with the roles it had, and a family that is used never ends, so a
  role you took away returns with every visit. Pass the provider, or call
  `forgetAll()` when roles change or an account is disabled.
- A certificate name in the notation of OpenSSL (`/O=Acme/CN=admin`) gets no
  role or scope from `cnRoleMapping`. That notation escapes nothing: a
  certificate without a `CN` whose organization is `Acme/CN=admin` got the roles
  of `admin`. `ClientCertCredential::commonName()` and the claim `cn` are empty
  for such a name, and a name without a `CN` never maps, not even with the key
  `''`. Before you update, look at how your names arrive: if they begin with
  `/`, every certificate would lose its roles. Let the TLS terminator send RFC
  4514 names (nginx: `$ssl_client_s_dn`, not `$ssl_client_s_dn_legacy`; Apache:
  no `SSLOptions +LegacyDNStringFormat`; HAProxy: `ssl_c_s_dn(,0,rfc2253)`) and
  write `allowedDns` in that notation, because it compares the whole name.
  Allowlists and fingerprints work as before (ADR-016, amendment).
- A subject whose TOTP secret is on file but cannot be used is asked for its
  second factor. Before, `TotpMfaProvider` counted it as not enrolled and the
  login finished with the password alone: a secret under 128 bits (the
  16-character ones that other systems issue), one stored with spaces, or one
  the store could not read any more, as after a change of its encryption key.
  No code of such a secret is accepted, so the login ends with a recovery code
  or not at all: find these accounts before you update, and enrol them again.
  Your `TotpSecretStore::find()` must return null, not an empty string, for a
  subject without a secret. Update soon if you imported secrets.

### Added

- `DecoyHasher` and `ReservingLockoutPolicy`: optional contracts beside `PasswordHasher` and `AccountLockoutPolicy`,
  which `Argon2idHasher`, `BcryptHasher` and `AccountLockout` implement (ADR-012, amendment).
- `LoginGuard::attempt()`: the refusal, your check and the record of its outcome in one call.
- `RateLimitExceededException::atOnce()`.
- `CounterReplayGuard`: a `ReplayGuard` over the `CounterStore` port, so workers and servers share the identifiers
  that were used (ADR-018).
- `PdoCounterStore`: lockout, revocation and used one-time codes in PostgreSQL, MySQL, MariaDB or SQLite, with one
  atomic statement for each increment, `createTableStatements()` and `purgeExpired()`.
- `StoreRules`: runs the rules of `CounterStore`, `ReplayGuard` and `OpaqueTokenStorage` against an implementation and
  names the first that it breaks, for the tests of those who write a store.
- `JwtValidationPolicy::isHmacSecret()`.

### Breaking changes

- `HmacJwtSigner`, and `RetiredKey` for HS256, HS384 and HS512, refuse PEM text and a `file://` path as a secret
  with `UnusableSigningKeyException` (8883, `notASecret()`). `JwtValidator` refused every token signed with one, so a
  wrong configuration now fails at the start (ADR-017, amendment).
- `ReplayDetectedException::forToken()` and `$tokenId`, and `UnsupportedTokenAlgorithmException::named()` and
  `$algorithm` are gone. The library never used them: both properties were null, and the detail is in `$diagnostic`.

## [7.2.1] - 2026-12-29

### Security

- A revoked or used token stays refused through the clock skew of the
  validators. Before, `RevocationStore` forgot it at its `exp`, and for the
  clock skew after that (30 seconds by default) a revoked access token, a used
  password reset or login link, and a revoked or rotated refresh token were
  accepted again; the refresh token gave a new pair. Update soon if you use
  `JwtTokens` or `PurposeTokens`. Revocations now stay in the counter store
  300 seconds longer, and at most 100 years. If you wrote your own
  `RevocationList`, keep a revoked token until its `exp` plus the clock skew
  as well.
- With a `ReplayGuard`, a token whose `exp` is beyond the integers is used once
  as any other; before, `JwtValidator` told the guard to forget it after a
  second. `InMemoryReplayGuard` no longer fails with a `TypeError` on such a
  lifetime.
- `JwtValidator` refuses every HS* token when the configured key is a `file://`
  path, as it does for PEM text; before, the text of the path worked as the
  secret. This is an exception to the [compatibility promise](README.md#compatibility),
  for security ([ADR-017](docs/adr/ADR-017-a-path-is-no-secret.md)). If you
  configured the path of a file that holds the HMAC secret, pass the content of
  the file to the signer and to the validators: the library never read the file.
  `HmacJwtSigner` still signs with the text of the path, but every token signed
  with it is refused, so your users log in again.

### Fixed

- Composer requires `ext-mbstring`: the login identifier, the password policy
  and the diagnostic text call it, so an installation without it failed at run
  time.

### Changed

- A `CounterStore` that you wrote now receives lifetimes above 30 days:
  `revokeAll()` and the revocation of a token family ask for 30 days and 300
  seconds (2,592,300). Memcached reads a number above 30 days as a date, so a
  store that hands the seconds on to it would lose these revocations at once:
  give it `time() + $ttlSeconds`. `RedisCounterStore` and
  `InMemoryCounterStore` need no change.
- The tests that refuse a hostile credential form the group `fail-closed`, and
  `composer security` runs it.
- The package declares KaririCode Specification 4.11.0 (`extra.kariricode.spec`), and its quality
  record is [QD-V4110-COMPLIANCE](docs/quality/QD-V4110-COMPLIANCE.md). CI runs the gates with
  KaririCode DevKit 1.15.0, pinned by version and SHA-256. Applications are not
  affected.

### Documentation

- The README opens with what the library is for, its use cases and its
  feature families (Specification 4.11.0 §17.2, E-101). Its
  [limits](README.md#limits) say what needs Redis or a store of your own.
- The docblock of every public type has an example that CI runs. Those of
  `RedisCounterStore` and `RedisOpaqueTokenStorage` need a server and are only
  shown.
- [SECURITY.md](SECURITY.md) sets a target in days for the correction of a
  vulnerability, by severity (ASVS 5.0 V15.1.1).
- `ReplayDetectedException::$tokenId` and
  `UnsupportedTokenAlgorithmException::$algorithm` are documented as they are:
  null when the library raises the failure.
- The gRPC example passes the interceptor to the constructor of
  `InterceptorPipeline`, which has no `pipe()`.

## [7.2.0] - 2026-12-21

Fixes from a review of every source file, and signing key rotation
([ADR-016](docs/adr/ADR-016-deep-review-hardening.md)).

Two changes reach applications that already run 7.1. With a `ReplayGuard`,
`JwtValidator` refuses a token without `jti`, which `JwtIssuer` always
writes but another issuer may leave out. `LoginGuard` and
`CredentialStuffingDetector` count the IPv6 clients of one /64 together, so
they share its limits. Neither changes a signature or adds an exception, so
§32.3 of the Specification allows them in a minor release.

### Security

- `ClientCertCredential::commonName()` reads the `CN` attribute of the DN.
  Text such as `CN=admin` inside another attribute (`O=Acme\,CN=admin`) was
  taken for the common name, and `ClientCertValidator`'s `cnRoleMapping` gave
  it that name's roles. A name with several `CN` in OpenSSL notation, which
  escapes nothing, has no common name.
- `JwtValidator` with a `ReplayGuard` refuses a token without `jti`, which
  could be replayed.
- `HibpBreachedPasswordChecker` refuses the password (8892) when a 200 answer
  is no range, such as an empty body or a captive portal's page, instead of
  reading it as "not breached" and caching it for a day.
- `RedisOpaqueTokenStorage::deleteAll()` no longer drops the index entry of a
  token stored while it runs, which put that session out of reach of every
  later `endAll()`.
- `LoginGuard` and `CredentialStuffingDetector` count an IPv6 client by its
  /64, and an IPv4-mapped address as its IPv4 address.
- `var_dump()` and `print_r()` of `BasicCredential`, `ApiKeyCredential` and
  `BearerToken` show the password, the key and the token as `[REDACTED]`, and
  those of `JwtValidator` show its keys so. They printed them in clear, so a
  dump put them in a log. `var_export()`, `json_encode()` and `serialize()` do
  not read `__debugInfo()` and still show a credential.

### Added

- Signing key rotation: `JwtIssuer`'s `$retiredKeys` and `Core\Token\RetiredKey`
  keep verifying the tokens an older key signed.
- `InMemoryCounterStore::size()` and `InMemoryOpaqueTokenStorage::size()`.
- CI runs the Redis stores against Redis, and `PdoOpaqueTokenStorage` against
  PostgreSQL, MySQL and MariaDB.

### Fixed

- `JwtTokens::refresh()` claims the refresh token after it read the account: a
  user store that failed once no longer makes the retry look like a theft.
- `InMemoryCounterStore` and `InMemoryOpaqueTokenStorage` drop expired entries
  every 100 writes instead of only when they are read.
- A `CN` with a slash (`CN=host/db`) is read whole.
- Documentation: the supported versions, 140 test names of SECURITY.md that
  6.1.0 renamed, the directories of the README, and the parts of SPEC-001 left
  at 5.1.0.
- `GrpcAuthenticationInterceptor` loads next to kariricode/grpc 6 on PHP 8.4.
  Its `intercept()` took `callable $next` where the `Interceptor` interface
  takes `Closure $next`, a fatal "must be compatible" error on 8.4 (PHP 8.5
  accepts it). The tests ran against a copy of the gRPC API that had
  `callable`, so they passed; they now run against the package, a development
  dependency.

## [7.1.1] - 2026-12-20

### Changed

- SECURITY.md: private vulnerability reports go to security@kariricode.org,
  and a "Policy boundaries" section states what the policy covers.
  Documentation only; no runtime changes.

## [7.1.0] - 2026-12-18

### Changed

- `HttpAuthenticationMiddleware` answers 401 and 503 as RFC 9457 problem
  details (`application/problem+json`: `type`, `title`, `status`, `detail`),
  the format of every other error of a KaririCode pipeline
  (kariricode/http ADR-008); the body was `{"error", "message"}` in
  `application/json`. The challenge, `Cache-Control: no-store` and the vague
  detail stay; no component code is added, so the reasons the detail
  merges stay merged.

## [7.0.0] - 2026-12-17

One final class per failure, categories that keep one `catch` for each
block, the families ADR-014 planned, and names of the domain (ADR-015).
Codes stay; messages change only for 8801.

### Changed

- **Breaking:** each code has its own final class with a private
  constructor that fixes it in `CODE`. `ConfigurationException` gives way to
  `NoSigningKeysException`, `InvalidSigningKeyException`,
  `UnsupportedSigningAlgorithmException`, `EmptyAlgorithmAllowlistException`,
  `InvalidClockSkewException`, `InvalidApiKeyEntryException`,
  `InvalidUserEntryException`, `InvalidRealmException`,
  `ProviderNotRegisteredException`, `InvalidPolicyException`,
  `InvalidValueException` and `UnusableSigningKeyException`;
  `AuthenticationException` to one class per `FailureReason`
  (`MissingCredentialException` … `RevokedCredentialException`);
  `LoginFailedException` to `LoginDeniedException`,
  `ForeignIdentityException`, `AccountNotFoundException`,
  `LoginContextExpiredException` and `LoginProviderFailedException`;
  `AccountLockedException` to `AccountTemporarilyLockedException` and
  `AccountPermanentlyLockedException`; `MfaFailedException` to
  `InvalidMfaCodeException` and `MfaNotEnrolledException`; and
  `PasswordPolicyViolationException` keeps 8890 beside
  `BreachedPasswordException` and `BreachCheckUnavailableException`.
  ADR-015 maps every named constructor of 6.1.0 to its class.
- **Breaking:** `AuthenticationException`, `ConfigurationException`,
  `LoginFailedException`, `AccountLockedException` and `MfaFailedException`
  are abstract categories of their classes, and the new
  `PasswordRejectedException` groups the three password failures with their
  `$violations`. A `catch` of `PasswordPolicyViolationException` takes only
  8890 now. The constructor of `AuthenticatorException` is protected.
- **Breaking:** families — `AuthenticationUnavailableException` (8424),
  `LoginProviderFailedException` (8805) and `BreachCheckUnavailableException`
  (8892) are `Runtime`; `ForeignIdentityException` (8801) is `Configuration`
  (ADR-014).
- **Breaking:** 8801 says what happened:
  `ForeignIdentityException::returnedBy()`, "The login provider answered
  with the identity of another provider".
- **Breaking:** `Integration\PsrAuditLogger` is `Integration\LoginAuditTrail`.
- **Breaking:** `TokenRevokedException::REFRESH_REUSE` and
  `RateLimitExceededException::LOGIN` are `CODE`.
- **Breaking:** typed data with the name of what it holds:
  `InvalidUserEntryException::$username`, `InvalidPolicyException::$claim`,
  and `InvalidClockSkewException::$minimum` and `$maximum`
  (`outOfRange()` takes the bound of `JwtValidationPolicy`).
- `ExceptionShapeTest` lists no deviation and builds
  `AccountTemporarilyLockedException`, which it could not sample before;
  `ErrorCodeTest` and `LoginErrorCodeTest` check one class per code, its
  block, its category and its family.

### Removed

- **Breaking:** what 6.1.0 deprecated for 7.0.0: the public constructor of
  `AuthenticationException`, `AuthenticationException::expired()` and
  `fromReason()`, and the seven configuration constructors that took a text
  or a rejected value.

## [6.1.0] - 2026-12-17

Conformance with KaririCode Specification 4.8.1 (ADR-014): no caller value
reaches a message, the failures carry typed data, and two instruction lanes
gate the request path. Nothing a 6.0 caller uses is removed.

### Added

- `ConfigurationException`: one named constructor per rule, each with a
  fixed text (`clockSkewOutOfRange()`, `secretTooShort()`, `emptyKeyId()`,
  `unreadablePrivateKey()`, `rsaKeyTooWeak()`, `wrongCurve()`,
  `keyCannotSign()`, `apiKeyHashNotSha256()`, `emptyApiKey()`,
  `userEntryWithoutHash()`, `unprintableRealm()`, `policyOutsideRange()`,
  `policyBelowMinimum()`, `tokenLifetimesOutOfOrder()`,
  `sessionTimeoutsOutOfOrder()`, `passwordLengthsOutOfOrder()`,
  `reservedClaim()`, `breachCheckerRequired()`, `valueOutsideRange()`,
  `emptyValue()`, `notAJwt()`, `jtiRequired()`, `notASingleUsePurpose()`,
  `invalidTableName()`, `duplicateProvider()`, `notAPasswordHash()`,
  `tokenPairOutOfOrder()`, `callbackProviderRequired()`), and the typed data
  `$subject`, `$setting`, `$minimum`, `$maximum`, `$keyId`, `$algorithm`,
  `$curve`, `$supported`, `$provider` and `$entry`.
- `AuthenticationException::forFailure()`, and the typed data `$diagnostic`
  (the internal detail for logs), `$tokenId` (a replayed `jti`) and
  `$algorithm` (a rejected `alg`).
- `LoginFailedException::$provider`.
- Instruction lanes `authenticator-jwt` and `authenticator-pipeline`, with
  their baseline in `tools/quality/devkit-instructions.json` and
  `composer perf-cachegrind` (§13.4).
- `ExceptionShapeTest` and `TestNamesTest` in the conformance suite.

### Changed

- The message of an `AuthenticationException` is the fixed text of its
  reason, the one `clientMessage()` returns; the detail it held is
  `$diagnostic`. Configuration and login messages state their rule and no
  longer repeat a rejected value, a key id, an algorithm, a provider or a
  user name: read the typed data instead. Messages are not part of the
  compatibility promise (§32.3).
- `RememberMePolicy`, `ExternalIdentity` and `JwtIssuer` check each setting
  on its own, so the failure names the one that broke its rule.
- The verifier of `BasicValidator` is declared as returning
  `array<string, mixed>|null`, as its documentation said.
- 16 inline `@var` tags are fixed at their source and five overrides that
  silenced nothing go; the four that stay name the tool limitation beside
  them (E-077). The lanes count 0.04% to 0.35% fewer instructions than
  6.0.0 (ADR-014).
- Tests carry `#[Test]` and no `test` prefix (§19.8).
- CI runs KaririCode Devkit 1.9.0 from its release PHAR, checked by SHA-256.

### Deprecated

- The public constructor of `AuthenticationException` (private in 7.0.0),
  `AuthenticationException::expired()` and `fromReason()`: use
  `forFailure()`.
- `ConfigurationException::invalidClockSkew()`, `invalidApiKeyEntry()`,
  `invalidUserEntry()`, `invalidRealm()`, `invalidPolicy()`,
  `invalidValue()` and `unusableSigningKey()`: use the constructor of the
  rule. All of them go in 7.0.0.

## [6.0.0] - 2026-12-17

The folders of `src/` follow the project structure of the KaririCode
Specification (§31). No behaviour changes: the moved classes keep their
names and their code, and only their namespaces change.

### Changed

- **Breaking:** only the roles of §31 stay at the top of `src/`
  (`Contract`, `ValueObject`, `Core`, `Configuration`, `Exception`,
  `Event`, `Integration`, `Provider`, plus `Enum` and `Attribute`); the
  folders of the domain move under `Core/` and `Bridge` becomes
  `Integration`. Update the imports:

  | 5.x | 6.0 |
  |---|---|
  | `KaririCode\Authenticator\Bridge\` | `KaririCode\Authenticator\Integration\` |
  | `KaririCode\Authenticator\Credential\` | `KaririCode\Authenticator\Core\Credential\` |
  | `KaririCode\Authenticator\Extractor\` | `KaririCode\Authenticator\Core\Extractor\` |
  | `KaririCode\Authenticator\Identity\` | `KaririCode\Authenticator\Core\Identity\` |
  | `KaririCode\Authenticator\Mfa\` | `KaririCode\Authenticator\Core\Mfa\` |
  | `KaririCode\Authenticator\Observability\` | `KaririCode\Authenticator\Core\Observability\` |
  | `KaririCode\Authenticator\Result\` | `KaririCode\Authenticator\Core\Result\` |
  | `KaririCode\Authenticator\Security\` | `KaririCode\Authenticator\Core\Security\` |
  | `KaririCode\Authenticator\Session\` | `KaririCode\Authenticator\Core\Session\` |
  | `KaririCode\Authenticator\Token\` | `KaririCode\Authenticator\Core\Token\` |
  | `KaririCode\Authenticator\Validator\` | `KaririCode\Authenticator\Core\Validator\` |

- The tests mirror the new folders and `tests/` keeps only the three
  suites of §31 with the prelude of the examples and the fixtures and
  support they share (`Fixtures` becomes `Fixture`, `Stubs` becomes
  `Support`).
- Every method call, static call and `new` with three or more arguments
  in `src/` names them (§30): 80 calls.
- **Breaking for implementations:** a class that implements an interface
  of the package keeps the parameter names the interface declares. The
  package calls
  `KaririCode\Authenticator\Contract\CounterStore::increment()`,
  `KaririCode\Authenticator\Contract\CounterStore::put()`,
  `KaririCode\Authenticator\Contract\OpaqueTokenStorage::store()`,
  `KaririCode\Authenticator\Contract\RevocationList::isRevoked()` and
  `KaririCode\Authenticator\Contract\SocialProvider::authorizationUrl()`
  with named arguments (§30), and PHP binds a named argument by the name
  the implementation gives. The calls to phpredis in `RedisCounterStore` and
  `RedisOpaqueTokenStorage` stay positional: the extension does not
  promise the names of its parameters.
- `GrpcAuthenticationInterceptor` follows kariricode/grpc 5.0, which moved
  its messages to `KaririCode\Grpc\Core\Message\`; the suggestion names
  kariricode/grpc ^5.0, and the stand-ins the tests load move with it.
- The lock moves to kariricode/contract 2.16.1.

### Added

- `tests/Conformance/ProjectStructureTest.php` keeps the folders of
  `src/` and `tests/` to §31, and `NamedArgumentsTest.php` keeps the calls
  to §30, on every run.

## [5.2.0] - 2026-12-12

### Fixed

- `AuthenticationException`, `LoginFailedException`, `MfaFailedException`,
  `TokenRevokedException` and `AccountLockedException` implement
  `Unauthenticated`, and `RateLimitExceededException` implements
  `ResourceExhausted`, the families kariricode/contract 2.14 adds for 401 and
  429. Without a family, an edge that encodes failures by category (KaririCode
  Specification ADR-001) answered them 500 and reported them as defects
  (ADR-013). Codes, messages and factories do not change.

### Changed

- Requires kariricode/contract `^2.14.1`.

## [5.1.0] - 2026-12-07

Writing the requirement-level ASVS 5.0 map in `SECURITY.md` found three gaps
in 5.0.0 (ADR-012, amendment). A minor version: `complete()` and
`TotpVerifier` take new optional arguments; the one behaviour change, for
applications with two or more social providers, closes a security gap.

### Security

- `SocialLogin::complete()` takes the provider whose redirect URI received
  the response, as a fourth argument. With more than one provider registered
  it is required, and a response for another provider is refused (8803)
  before the code reaches a token endpoint: the mix-up defence of RFC 9700
  §4.4.2, which the pending login alone did not give.
- Exception messages and the `detail` of `ValidationResult` and
  `AuthenticationResult` escape control and bidirectional characters and stop
  after 512 characters (`Exception\DiagnosticText`, CWE-117). The unverified
  `alg` and `kid` header values are no longer repeated (E-047), and the
  subject of an unresolved identity is quoted.

### Added

- `TotpVerifier(driftSteps: 0)` accepts the current 30-second step only, the
  lifetime of ASVS 5.0 6.5.5; the default stays at one step either side.
- `SECURITY.md`: threat model, authentication pathways, throttling and
  lockout, lifetimes, and the ASVS 5.0 requirement map.

### Changed

- With two or more social providers, `complete()` without the callback's
  provider answers `ProviderUnavailable` with `ConfigurationException` 8882
  instead of redeeming the code.
- Detail texts: `The alg header names an algorithm outside the allowlist`,
  `No key for the kid header`, `No kid header and no default key`, and
  `No identity for subject "…"` with the subject quoted.

### Fixed

- The example of `RememberedLogin` called `consume()`; the method is
  `restore()`.
- The docblock of `AuthenticatorException` named the 8500–8599 range; the
  package owns AU 8400–8499 and 8800–8899.

## [5.0.0] - 2026-12-07

The login layer joins the verification layer: one package, one identity
type, one JWT verifier, one revocation store (ADR-010, executed as ADR-012).
5.0.0 is the first tag after 4.1.0 — 4.2.0 was never tagged, and its changes
ship here. It breaks the users of both earlier code bases.

### Breaking — verification layer (4.2.0)

- `Contract\Identity`, deprecated in 4.2.0, is removed: type against
  `KaririCode\Contract\Security\Identity`.
- `AuthenticationScheme` gains `Password` and `Federated`; exhaustive
  `match` expressions need the new cases.

### Breaking — login layer (4.1): migration

| 4.1 | 5.0.0 |
|---|---|
| `Contract\Authenticator` (login facade) | `Contract\Login`: `login()`, `completeMfa()`, `afterFirstFactor()` |
| `Core\AuthenticationOrchestrator` | `Core\LoginOrchestrator` with `Core\LoginGuard` |
| `authenticate($credentials, $context)` | `login($credentials, $context, $deviceToken = null)` |
| `verifyToken($token)` | the verification layer: `JwtTokens::accessTokenValidator()` in an `AuthenticationPipeline` |
| `logout()`, `revokeAllSessions()` | `Sessions::end()`/`endAll()`, `RememberMe::forget()`/`forgetAll()`, `JwtTokens::revoke()`/`revokeAll()` |
| `stepUp($credentials, $context, $level)` | `login()` again, then `LoginResult::satisfies($level)` |
| `Contract\IdentityProvider` (user lookup) | `Contract\UserProvider`, returning `ValueObject\UserAccount` |
| `ValueObject\Identity{id, tenantId, email, roles, attributes, authenticatedAt}` | `Identity\Identity{subject, scheme, roles, scopes, claims}` with `tid`, `email`, `auth_time` claims |
| `ValueObject\AuthenticationResult`, `Enum\AuthenticationStatus` | `Result\LoginResult`, `Enum\LoginStatus` |
| `Contract\AuthenticationProvider` (`supports`, `authenticate`, `providerKey`) | `Contract\LoginProvider` (`key`, `login`) |
| `Provider\CredentialAuthProvider` | `Provider\PasswordProvider` |
| `Provider\TokenAuthProvider` | removed: tokens are verified by the verification layer |
| `ProviderRegistry::register()` | `new ProviderRegistry(...$providers)` |
| `Core\MfaOrchestrator`, `Contract\MfaGateway` | `Core\SecondFactor`, `Mfa\MfaProviders`, `Mfa\MfaChallenges` |
| `Core\MfaEnrollmentOrchestrator`, `Contract\MfaEnrollmentGateway` | `Mfa\TotpEnroller` |
| `Core\SocialAuthOrchestrator::handleCallback()` (eight arguments) | `Core\SocialLogin::begin()` and `complete($pending, $code, $state)` |
| `Contract\SocialAuthProvider` | `Contract\SocialProvider`: `authorizationUrl($state, $codeChallenge, $scopes)`, `exchange($code, $codeVerifier)` |
| `Contract\IdentityLinker` | `Contract\ExternalAccounts`: `find()`, `register()` |
| `ValueObject\OAuthIdentity` | `ValueObject\ExternalIdentity` (`verifiedEmail` set only when verified) |
| `Contract\AuditLogger`, `LoggingBridge`, `CompositeAuditLogger`, `EventDispatcherBridge` | `Event\EventSink` and `Bridge\PsrAuditLogger` |
| the eight events of `Event/` | `LoginSucceeded`, `LoginFailed`, `SecondFactorRequested` |
| `Contract\TokenProvider`, `JwtEngine`, `JwtTokenProvider`, `AsymmetricJwtTokenProvider` | `Token\JwtIssuer`, the signers and `Token\JwtTokens` |
| `Contract\PurposeTokenProvider`, `Contract\LoginLinkProvider` | `Token\PurposeTokens` |
| `Contract\SessionRegistry`, `Contract\SessionStorage`, `StorageSessionRegistry`, `PdoSessionStorage`, `RedisSessionStorage`, `PhpNativeSessionStorage` | `Session\Sessions` over `Contract\OpaqueTokenStorage` (in-memory, PDO, Redis bridges) |
| `Contract\RememberMe`, `SplitTokenRememberMe`, `Contract\RememberMeStorage` | `Session\RememberMe` |
| `DeviceTrustRegistry`, `Contract\TrustedDeviceStorage` | `Session\TrustedDevices` |
| `JtiBlacklistPair`, `RevocationNoncePair`, `TotpReplayPair`, `LockoutStore`, `CacheBridge` | `Contract\CounterStore` with `Security\RevocationStore`, `Security\AccountLockout`, `Mfa\TotpVerifier` |
| `Attribute/`, `WebAuthnCredential` | removed |
| error codes 7010–7109 | 8800–8899, each code + 1790; the codes of conditions that no longer raise (expired tokens and sessions, MFA required as an exception, …) are gone — README §8 lists every code in use |

### Added

- Password login: `LoginOrchestrator`, `LoginGuard` (address and principal
  limiters, credential-stuffing verdict, exponential lockout),
  `PasswordProvider` (one answer for unknown accounts and wrong passwords,
  decoy verification, transparent rehash), `Argon2idHasher`,
  `BcryptHasher`.
- Password rules after NIST SP 800-63B-4 §3.1.1.2 (`PasswordPolicy`,
  `PasswordPolicyEnforcer`) and the Pwned Passwords range API
  (`HibpBreachedPasswordChecker`, PSR-18/17, optional PSR-16 cache).
- Second factor: RFC 6238 TOTP with replay protection, hashed recovery
  codes, two-step enrolment (`TotpEnroller`), server-side challenges, a
  second-factor lockout, trusted devices.
- Sessions with idle and absolute timeouts and regeneration; remember-me
  with rotation, a grace period and family revocation; trusted devices.
- Token issuance: HMAC, RSA and EC signers, `JwtIssuer`, `JwtTokens`
  (access and refresh pairs, refresh families, reuse detection),
  `PurposeTokens`, `OpaqueTokens` with `Validator\OpaqueTokenValidator`,
  `RevocationStore`.
- Social login with PKCE S256 and a bound provider (`SocialLogin`).
- Audit events through `EventSink`; `PsrAuditLogger` (PSR-3).
- Storage ports `CounterStore` and `OpaqueTokenStorage` with in-memory,
  PDO and Redis bridges.
- `composer.json`: `error-code-range` `AU 8400–8499, 8800–8899`;
  `psr/http-client`, `psr/simple-cache` and `psr/log` in `require-dev` and
  `suggest`; `ext-redis` and `ext-pdo` suggested. CI loads `redis` and
  `pdo_sqlite`.

### Security

Defects of the 4.1 login code fixed by the port:

- The bcrypt prehash broke verification across hashers and invited
  password shucking; no prehash now.
- `PasswordPolicy::strict()` imposed composition rules and a history depth
  that was never enforced, against NIST SP 800-63B-4.
- The password hash travelled in the identity's attributes, towards
  sessions and tokens.
- The MFA challenge token was the subject itself, no challenge was issued
  after a password login, and recovery codes were never stored.
- Device trust rested on an IP and user-agent fingerprint any browser of
  the same make behind the same address shared.

## [4.2.0] - 2026-11-27

Never tagged: these changes ship in 5.0.0 (ADR-012).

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
