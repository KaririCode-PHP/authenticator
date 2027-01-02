# Security Policy

## Policy boundaries

This policy covers official KaririCode releases and this repository's
published material. An upstream flaw is in scope even if first found in a
downstream application. Use synthetic data in reports; do not send credentials,
customer data, or production dumps.

Application teams review their integrations and operate their own deployments.
This policy does not offer incident response for third-party systems, a fixed
service level, or any additional warranty. It does not change the applicable
license, separate written agreements, or rights and obligations under
applicable law. This policy is not permission to test any system.

## Supported versions

| Version | Supported |
|---|---|
| 7.x | yes |
| < 7.0 | no |

## Reporting a vulnerability

Report it privately through GitHub's
[security advisories](https://github.com/KaririCode-PHP/authenticator/security/advisories/new),
or by e-mail to [security@kariricode.org](mailto:security@kariricode.org). Please do not open a public
issue.

## Risk-based remediation targets

For supported releases, a confirmed vulnerability in this package, in a runtime
dependency or in the tools that build a release is corrected within these
calendar days, counted from the day its severity is confirmed (ASVS 5.0 V15.1.1):

| Priority | Remediation target |
|---|---|
| Critical or actively exploited | Immediate triage; within 7 days |
| High | Within 30 days |
| Medium | Within 90 days |
| Low | Within 180 days |

They are targets, not guarantees. Specification §24.6 applies as well: a report is
acknowledged within 7 days and triaged within 14, in private, and disclosure is
coordinated. A stricter deadline of another policy comes first. An exception
records its reason, the mitigation, an owner and an expiry date.

## Threat model

The package decides who a request or a login belongs to. It sees passwords,
second-factor codes, tokens, certificates and OAuth responses, and it hands
out the secrets that later stand in for them.

| Threat | Defence |
|---|---|
| A forged JWT through algorithm confusion, `none`, or a key named in the header (`jku`, `x5u`, `jwk`) | an algorithm allowlist per validator; `none` cannot be configured (8402); each algorithm needs its key type (RSA from 2048 bits, EC on its curve, HMAC keys as long as the hash and never PEM text or a `file://` path); keys come from configuration only (ADR-005, ADR-017) |
| A token minted for one purpose used for another: a refresh token as an access token, a reset link as a login link | every token type has its own `typ`; the validators `JwtIssuer` builds demand it, with the issuer and the audience (RFC 8725 §3.11); a policy built by hand names them itself |
| A stolen refresh token | `JwtTokens` rotates refresh tokens in a family; a used one that comes back revokes the family (8834). `OpaqueTokens` rotates them too, without the family revocation |
| A token used after logout or revocation | `RevocationCheckingValidator` on every edge that accepts the issuer's JWTs; `revokeAll()` cuts off every token of the subject issued before that second |
| Password guessing and credential stuffing | address and principal limiters refuse before any credential is checked; exponential lockout, which counts the logins under check too, so a burst gets no more tries than one after the other; an optional detector for one address trying many accounts; counter keys are SHA-256 digests |
| Account enumeration | unknown accounts, accounts without a password and wrong passwords all answer 8800 after one hash verification, in a process that serves one request too; unknown principals are throttled and locked like known ones |
| Weak or breached passwords | NIST SP 800-63B-4 lengths, words tied to the account, and the Pwned Passwords range API with padding; an outage, or an answer that is no range, refuses the password (8892) |
| Offline cracking after a database leak | Argon2id for passwords and recovery codes; tokens, challenges and devices are stored as SHA-256 digests |
| Replayed or guessed second-factor codes | a TOTP step passes once per subject; recovery codes are consumed atomically; wrong codes lock the second factor, and codes sent at once count before they are checked; challenge tokens are 256-bit, server-side and single use |
| Session fixation or a stolen session token | 256-bit tokens stored by digest; `regenerate()`; idle and absolute timeouts; `endAll()`, which also reaches a token that is being replaced at that moment |
| A stolen remember-me cookie | the family rotates on every use; a replaced token that returns after the grace period revokes the family; `forgetAll()` also reaches a token that is being replaced at that moment |
| A role or an account taken away, and a remember-me cookie that still has it | `RememberMe::restore()` with the `UserProvider` reads the account again; without it the identity of the login comes back until `forgetAll()` |
| OAuth CSRF, code injection and mix-up | a 256-bit state compared in constant time; PKCE S256; the provider comes from the pending login, and with more than one provider the provider whose redirect URI received the response must match it before the code is redeemed (RFC 9700 §4.4.2) |
| Account takeover through a social identity | links follow the provider and its stable identifier, never the e-mail; only verified e-mails reach registration; an identity naming another provider is refused (8801) |
| A client claiming a certificate through headers or gRPC metadata | certificate metadata is ignored unless trusted explicitly; once fingerprints are pinned, a credential without one is refused (ADR-002, ADR-007) |
| A certificate whose organization or another free field holds `CN=admin` | the common name is read as an attribute of an RFC 4514 name, with its escapes and quotes; a name in the OpenSSL notation, which escapes nothing, and one without a `CN` give no role or scope (ADR-016) |
| API keys in URLs, logs and Referer headers | keys are read from the query string only when a parameter name is configured |
| Forged log lines through usernames, headers or token fields | audit messages are fixed text with client data in the context; exception messages and result details escape control and bidirectional characters; rejected header values are never repeated (E-047) |
| A second factor that vanishes because its secret is corrupt, too short or no longer readable | a secret on file keeps the subject enrolled: it accepts no code, and the login never finishes at the password |
| Failing open when a dependency breaks | a throwing stage is an `InternalError` (503), never an authenticated request; a throwing provider is `ProviderUnavailable`; listener and observer failures change nothing |
| Timing side channels | `hash_equals()` for signatures, API key digests (every entry is compared), fingerprints, OAuth states and TOTP codes; TOTP tries every step of its window |

Out of scope, by design:

- TLS, and the attributes of the cookies that carry the package's tokens
  (`Secure`, `HttpOnly`, `SameSite`, the `__Host-` prefix).
- The user store, registration, password change and reset forms, and user
  notifications. The package gives the parts: `PasswordHasher`,
  `PasswordPolicyEnforcer`, `PurposeTokens`, the events.
- Authorization decisions: kariricode/authorization.
- ID token validation for social login: the `SocialProvider` adapter.
- An OAuth authorization server or OpenID provider: the package is neither.

## Authentication pathways

| Pathway | Entry point | Strength reached | Controls |
|---|---|---|---|
| Password | `LoginOrchestrator::login()` with `PasswordProvider` | `Password`; `Mfa` after the second factor | limiters, lockout, decoy hash, generic answer |
| Social login | `SocialLogin::complete()`, then `Login::afterFirstFactor()` | `Password` (scheme `Federated`); `Mfa` after the second factor | state, PKCE, callback provider, links by provider identifier |
| Second factor | `Login::completeMfa()` | `Mfa` | single-use codes and challenges; wrong codes lock `mfa:` and the subject |
| Trusted device | the device token passed to `login()` | `Password`: the prompt is skipped, the level is not raised | 256-bit token bound to one subject, at most 30 days |
| Remember me | `RememberMe::restore()` | `Remembered` by contract: `RememberedLogin` carries no level, so the application holds it there | family rotation and theft detection; the account read again with a `UserProvider` |
| Login link, e-mail verification, password reset | `PurposeTokens::consume()` | what the application grants; a login link proves access to the mailbox only | signed, typed, single use, lifetime per token |
| Bearer token | `AuthenticationPipeline` with `JwtTokens::accessTokenValidator()` or `OpaqueTokenValidator` | the login that minted it (`auth_time`) | signature, `typ`, issuer, audience, expiry, revocation |
| API key | `AuthenticationPipeline` with `ApiKeyValidator` | a machine credential | SHA-256 digests, every entry compared |
| HTTP Basic | `AuthenticationPipeline` with `BasicValidator` | one factor | a dummy hash for unknown users; no limiter of its own |
| Client certificate | `AuthenticationPipeline` with `ClientCertValidator` | the certificate the TLS layer verified | Subject DN allowlist, fingerprint pinning |

The verification pipeline has no limiter. Basic credentials and API keys
reach it unthrottled unless the application puts a rate limiter in front.

## Throttling and lockout

| Control | Counted by | Default | Stops |
|---|---|---|---|
| Address limiter | SHA-256 of the client address, the /64 for IPv6 | the application's `RateLimiter` quota | one address guessing passwords or accounts |
| Principal limiter | SHA-256 of the trimmed, lower-cased principal | the application's `RateLimiter` quota | many addresses guessing one account |
| Account lockout | `AccountLockout` over a `CounterStore` | from the 5th failure: 1 s, doubling per failure, at most 1 hour; failures kept 24 hours after the last one (`LockoutPolicy`) | slow guessing under the limiters |
| Logins at once | the same `AccountLockout` | as many under check as failures left before the next lock, then one at a time; the next waits 1 s | guessing in a burst, before the first failure is written |
| Credential stuffing | `CredentialStuffingDetector`, pairs of address and principal | two `RateLimiter` quotas of the application | one address trying many accounts once each |
| Second factor | the lockout, keyed `mfa:` and the subject | the same `LockoutPolicy` | guessing TOTP or recovery codes |

Only wrong credentials are charged; a refusal, a lock or an unavailable
provider is not. A success resets the principal's limiter and lockout, never
the address limiter.

A login takes one of the checks of its account before the password or the code
is looked at, and gives it back with the outcome. Right logins that come at once
lock nobody out: the ones too many are refused for a second. A counter store
that does not count, or fails, lets nothing be checked. A lockout policy of your
own does this when it implements `ReservingLockoutPolicy`. The limiters and the
stuffing detector cannot: a `RateLimiter` takes no charge back, and charging
before the check would count every right login behind a shared address. They are
charged after it, so a burst from one address across many accounts can pass them
by as many logins as are checked at that moment. Put a limiter that counts every
request in front of the login route.

Locks are temporary. While one lasts, the right password
is refused too, so whoever can send wrong passwords for an account can keep
it locked, one lock of at most an hour at a time. The limiters slow that from
any single address, and every lock is an `AccountLocked` failure event the
application can alert on. An application that cannot accept it lowers
`maxLockSeconds`, raises `threshold`, or puts a challenge (a CAPTCHA, proof
of work) before the login once the detector or the principal limiter nears
its quota.

## Lifetimes

| Secret | Default | Bounds | Notes |
|---|---|---|---|
| Session `kss_` | 30 minutes idle, 24 hours absolute | 60 s ≤ idle ≤ absolute ≤ 30 days | within NIST SP 800-63B-4's AAL2 reauthentication: 1 hour idle, 24 hours overall |
| Access JWT `at+jwt` | 15 minutes | 1 s ≤ access < refresh | revocable at every edge |
| Refresh token `refresh+jwt`, `krt_` | 14 days | at most 30 days | the family keeps the login's `auth_time` |
| Remember me `krm_` | 30 days; the replaced token works 30 s more | 60 s to 30 days; grace 0–60 s | restores at `Remembered`, below `Password` |
| Trusted device `kdt_` | 30 days | 60 s to 30 days | skips the prompt, never the password |
| MFA challenge `kmc_` | 5 minutes | 60 s to 15 minutes | single use |
| TOTP code | 30 s step, one step either side | drift 0 or 1 step | each step passes once per subject |
| Purpose tokens | set on each `issue()` | 1 s to 30 days | keep reset tokens short |

Remember-me and refresh tokens outlive the 24 hours after which NIST SP
800-63B-4 asks AAL2 sessions to reauthenticate. A remembered login stays below
`Password`, so sensitive actions still ask for the password; a refresh family
carries the original `auth_time`, so a service can refuse a token whose login
is older than its limit.

## ASVS 5.0 requirement map

The target is level 2 (`extra.kariricode.asvs`). ASVS verifies applications,
so each row names what the package does toward a requirement and what stays
with the application; rows at level 3 are controls the package has anyway.
Chapters the package does not touch (encoding, files, authorization, data
protection) are left out, and so are V10.4 to V10.7, written for OAuth
authorization servers and OpenID providers. Evidence names tests in
`tests/`; "code" marks a control only the code shows. Requirement texts:
[OWASP ASVS 5.0.0](https://github.com/OWASP/ASVS/tree/v5.0.0).

| Requirement | Level | What the package does | Left to the application | Evidence |
|---|---|---|---|---|
| V2.4.1 anti-automation | 2 | `LoginGuard` refuses before any credential check once the address or principal limiter is spent or the stuffing detector flags the address (8870) | set the quotas; throttle registration, reset and the verification pipeline | `LoginGuardTest::exhaustedAddressRefusesFirst`, `LoginGuardTest::suspectedStuffingRefuses`, `LoginOrchestratorTest::rateLimitRefusesBeforeTheProvider` |
| V3.3.1 `Secure` cookies | 1 | no cookie type; session, remember-me and device tokens are values the application sets | `Secure` and the `__Host-` or `__Secure-` prefix on the cookies that carry them | — |
| V3.3.4 `HttpOnly` cookies | 2 | — | `HttpOnly` on those cookies, the value sent only in `Set-Cookie` | — |
| V6.1.1 throttling documented | 1 | "Throttling and lockout" above: each control, its defaults, and how far a malicious lockout goes | record the quotas it chose | `AccountLockoutTest::defaultsLockAfterFiveFailuresForUpToAnHour`, `LoginGuardTest::successClearsThePrincipalButNotTheAddress` |
| V6.1.2 context words documented | 2 | `PasswordPolicyEnforcer::enforce($password, ...$contextWords)` takes the list on each call | keep and document the list: service and product names, the account's own identifiers | `PasswordPolicyTest::theWholePasswordIsComparedWithTheContextWords` |
| V6.1.3 pathways documented | 2 | "Authentication pathways" above, with the strength each reaches | document the pathways it enables | — |
| V6.2.1 minimum length | 1 | `PasswordPolicy::singleFactor()` asks for 15 characters, `withSecondFactor()` for 8; no policy goes below 8 | pick the factory that matches the account | `PasswordPolicyTest::factoriesFollowNist`, `PasswordPolicyTest::policyBoundsAreValidated` |
| V6.2.2, V6.2.3 password change | 1 | the parts: `PasswordHasher::verify()` for the current password, `PasswordPolicyEnforcer` for the new one | the change form, asking for both | — |
| V6.2.4 common passwords | 1 | the breach check covers far more than the 3,000 most common passwords | call `enforce()` at registration and change | `PasswordPolicyTest::breachedPasswordIsRefused`, `HibpBreachedPasswordCheckerTest::passwordInTheRangeIsBreached` |
| V6.2.5 no composition rules | 1 | none exist; length counts code points | — | `PasswordPolicyTest::lengthsCountCodePoints`, `PasswordPolicyTest::cleanPasswordPasses` |
| V6.2.6, V6.2.7 masked input, paste allowed | 1 | — | `type=password`; paste and password managers allowed | — |
| V6.2.8 password verified as received | 1 | only the principal is trimmed and lower-cased; the secret reaches the provider whole; Argon2id reads every byte | bcrypt reads 72 bytes: keep `Argon2idHasher`, or refuse longer passwords with `BcryptHasher` | `LoginOrchestratorTest::credentialsReachTheProviderNormalizedAndWhole` |
| V6.2.9 64 characters allowed | 2 | the maximum is 64 by default and can only be raised | — | `PasswordPolicyTest::policyBoundsAreValidated` |
| V6.2.10 no forced rotation | 2 | passwords never expire in the package | — | code: `PasswordPolicy` has no age rule |
| V6.2.11 context words used | 2 | a password equal to a context word, case-folded beyond ASCII, is refused; one that only contains it passes | pass the documented words on every call | `PasswordPolicyTest::theWholePasswordIsComparedWithTheContextWords` |
| V6.2.12 breached passwords | 2 | `HibpBreachedPasswordChecker`: five hex digits of the SHA-1 leave the process, padded entries are ignored, a range is cached for a day; an outage refuses the password (8892) | — | `HibpBreachedPasswordCheckerTest::onlyTheFirstFiveHexDigitsLeaveTheProcess`, `HibpBreachedPasswordCheckerTest::failedCallRefusesThePassword`, `PasswordPolicyTest::blocklistOutageRefusesThePassword` |
| V6.3.1 brute-force controls | 1 | the guard runs before the provider; only wrong credentials are charged; the failure that reaches the threshold answers with the lock; logins at once are checked only as often as the account has failures left | the guard on every password login | `LoginOrchestratorTest::wrongPasswordIsChargedAndAudited`, `LoginOrchestratorTest::failureThatLocksAnswersWithTheLockAndRefusesTheNextTry`, `LoginOrchestratorTest::attemptsAtOnceAreCheckedOnlyAsOftenAsTheAccountHasFailuresLeft`, `AccountLockoutTest::twoAttemptsNeverShareTheLastCheckInWhateverOrderTheyRun` |
| V6.3.2 no default accounts | 1 | ships no accounts | none in its user store or Basic map | — |
| V6.3.3 multi-factor | 2 | `SecondFactor` challenges every enrolled subject; `LoginResult::satisfies(AuthenticationLevel::Mfa)` tells whether a login reached it | enrol every user and require `Mfa` | `SecondFactorTest::enrolledSubjectGetsAChallenge`, `SecondFactorTest::rightCodeFinishesTheLoginAtMfaLevelOnce`, `LoginResultTest::successCarriesTheIdentityAndItsLevel` |
| V6.3.4 consistent pathways | 2 | a first factor checked elsewhere (social login) gets the same second step and audit through `afterFirstFactor()` | send every pathway through `Login`; a limiter in front of Basic | `LoginOrchestratorTest::firstFactorCheckedElsewhereGoesThroughTheSameSecondStep` |
| V6.3.5 suspicious attempts | 3 | every answer is an event with account, provider, status, code, address and user agent | decide what is unusual and notify | `AuditTest::failureIsLoggedAtWarningWithItsCodeAndNoMessage`, `AuditTest::secondFactorRequestIsLoggedAtInfo` |
| V6.3.8 no user enumeration | 3 | one answer (8800) and one hash verification for unknown accounts (a decoy), accounts without a password and wrong passwords; `BasicValidator::fromHashMap()` verifies unknown users against a dummy hash of the same cost | the same for registration and reset | `PasswordProviderTest::theFirstAttemptCostsTheSameForEveryAccount`, `PasswordProviderTest::unknownAccountCostsOneVerificationAgainstADecoy`, `PasswordProviderTest::accountWithoutPasswordAnswersLikeAnUnknownOne`, `HasherTest::argon2idDecoyHasTheShapeOfAHashAndMatchesNothing`, `ValidatorTest::basicRejectsUnknownUser` |
| V6.4.1 activation codes | 1 | `PurposeTokens` for e-mail verification and login links: signed, typed, a random `jti`, consumed on first use | short lifetimes; never a long-term password | `PurposeTokensTest::tokenIsConsumedOnce`, `PurposeTokensTest::aConsumedTokenIsRefusedWithinTheClockSkew`, `PurposeTokensTest::claimRaceLeavesOneWinner`, `PurposeTokensTest::expiredTokenFails` |
| V6.4.2 no hints or secret questions | 1 | none exist | — | — |
| V6.4.3 password reset | 2 | reset tokens of their own type, single use, voided by `revokeAll()`; `SecondFactor::begin()` can follow the reset | ask an enrolled second factor before the new password is set; end sessions, remembered logins and trusted devices afterwards | `PurposeTokensTest::purposesDoNotOpenEachOther`, `PurposeTokensTest::revokeAllInvalidatesPendingTokens` |
| V6.4.4 lost factor | 2 | recovery codes; `TotpEnroller::disable()` | identity proofing before a factor is replaced | `MfaTest::codesCanBeRegeneratedAndTheFactorDisabled` |
| V6.5.1 single use | 2 | a TOTP step is claimed per subject, the enrolment code included; recovery codes are consumed atomically; a challenge is redeemed once | — | `MfaTest::codePassesOnceWithinTheWindow`, `MfaTest::enrolmentIsSavedOnlyAfterAValidCode`, `MfaTest::backupCodeFailsWhenWrongMalformedOrLostInARace`, `SecondFactorTest::challengeFinishedConcurrentlyIsRefused` |
| V6.5.2 hashed lookup secrets | 2 | recovery codes hold 64 bits and are stored through the `PasswordHasher` (salted Argon2id) | — | `MfaTest::codeSetHoldsSixtyFourBitCodesAndHidesThem` |
| V6.5.3 CSPRNG for codes and seeds | 2 | `random_bytes()` for recovery codes and 160-bit TOTP secrets; ADR-012 keeps it out of injection | — | `MfaTest::enrolmentIsSavedOnlyAfterAValidCode`, `MfaTest::codeSetHoldsSixtyFourBitCodesAndHidesThem` |
| V6.5.4 20 bits at least | 2 | recovery codes: 64 bits | out-of-band codes: 20 bits at least | `MfaTest::codeSetHoldsSixtyFourBitCodesAndHidesThem` |
| V6.5.5 code lifetimes | 2 | partial by default: 30 s TOTP steps, but the adjacent steps pass too (RFC 6238 §5.2), so a code can pass up to 30 s after its step; `TotpVerifier(driftSteps: 0)` holds it to its step. MFA challenges live 5 minutes (60 s to 15 minutes) | `driftSteps: 0` where 6.5.5 applies as written; out-of-band codes under 10 minutes | `MfaTest::codePassesOnceWithinTheWindow`, `MfaTest::driftCanBeTurnedOff`, `MfaChallengesTest::lifetimeMustStayWithinBounds` |
| V6.5.6 factors revocable | 3 | `TotpEnroller::disable()` and `regenerateBackupCodes()`; `TrustedDevices::forget()` and `forgetAll()` | offer them to users and support | `MfaTest::codesCanBeRegeneratedAndTheFactorDisabled`, `TrustedDevicesTest::forgetAndForgetAll` |
| V6.5.8 trusted time for TOTP | 3 | the server's PSR-20 clock, never the client's time | a synchronised clock | `MfaTest::systemClockIsTheDefault` |
| V6.6.1, V6.6.2, V6.6.3 out-of-band codes | 2 | no SMS or e-mail factor ships; `SecondFactor::challenge()` asks a method to deliver its code, and wrong codes lock the subject for every method. A `MfaProvider` sees the subject, not the challenge | an out-of-band provider: validated numbers, a stronger method offered, codes tied to the login and rate limited | `SecondFactorTest::challengeAsksAnEnrolledMethodToDeliverACode`, `SecondFactorTest::wrongCodesLockTheSecondFactor`, `SecondFactorTest::codesAnsweredAtOnceAreCheckedOnlyAsOftenAsTheSubjectHasFailuresLeft` |
| V6.8.1 identity providers apart | 2 | `ExternalAccounts::find()` follows the provider and its stable identifier, never the e-mail; an identity naming another provider is refused (8801) | links unique per provider and identifier; joining an existing account by e-mail is its own policy | `SocialLoginTest::identityNamingAnotherProviderIsRefused`, `SocialLoginTest::linkNeedsNoVerifiedEmailAndSkipsRegistration`, `SocialLoginTest::unverifiedEmailNeverReachesRegistration` |
| V6.8.2 signed assertions | 2 | a JWT's signature is checked before any claim is read; `none` cannot be configured | social ID tokens: the `SocialProvider` adapter | `JwtValidatorTest::rejectsInvalidSignature`, `JwtValidatorTest::rejectsTamperedPayload`, `FailClosedTest::noneAlgorithmCannotBeConfigured` |
| V6.8.4 IdP strength and recency | 2 | logins carry their `AuthenticationLevel` and `auth_time`, which refreshes keep | the adapter maps `acr` and `amr`; the application checks them where it matters | `SocialLoginTest::linkedIdentityLogsItsAccountIn`, `JwtTokensTest::pairCarriesTheAccessClaimsAndAFamily` |
| V7.1.1 timeouts documented | 2 | "Lifetimes" above, with why remember-me and refresh tokens outlive 24 hours | document the values it sets | `SessionsTest::defaultsUseThePolicyDefaultsAndTheSystemClock`, `TokenValueTest::policyDefaults` |
| V7.1.2 concurrent sessions | 2 | no limit; each session is its own token; `endAll()` ends them together | a limit, if it wants one, documented | — |
| V7.1.3 federated sessions | 2 | social login opens a local login; the provider's session is not followed | document how they relate | — |
| V7.2.1 server-side verification | 1 | sessions, opaque tokens and JWTs are verified on the server | — | `SessionsTest::resumeRenewsTheIdleTimeoutUpToTheAbsoluteOne`, `OpaqueTokensTest::validatorReadsTheStoredIdentity` |
| V7.2.2 dynamic tokens | 1 | sessions and tokens are minted per login; API keys serve machines, not sessions | — | `SessionsTest::startStoresTheIdentityByHashWithItsStartTime` |
| V7.2.3 128-bit reference tokens | 1 | session, opaque, remember-me, device and challenge tokens carry 256 random bits and are stored as SHA-256 | — | `SessionsTest::startStoresTheIdentityByHashWithItsStartTime`, `OpaqueTokensTest::pairIsRandomPrefixedAndStoredByHashOnly`, `RememberMeTest::issueStoresAFamilyTokenByHash`, `TrustedDevicesTest::trustStoresARandomTokenByHash` |
| V7.2.4 new token on login | 1 | `start()` mints a token per login; `regenerate()` moves a session to a new token and ends the old one | end the previous session at login; `regenerate()` on a privilege change | `SessionsTest::regenerateMovesTheSessionToANewToken` |
| V7.3.1 inactivity timeout | 2 | `SessionPolicy::$idleSeconds`, renewed by each `resume()` | — | `SessionsTest::resumeRenewsTheIdleTimeoutUpToTheAbsoluteOne` |
| V7.3.2 absolute lifetime | 2 | `SessionPolicy::$absoluteSeconds`, counted from the start and never moved | — | `SessionsTest::sessionEndsAtTheAbsoluteTimeout` |
| V7.4.1 termination | 1 | `Sessions::end()` deletes the session; a revoked JWT fails wherever `RevocationCheckingValidator` runs; opaque tokens are deleted | `RevocationCheckingValidator` on every edge that accepts JWTs | `SessionsTest::endAndEndAll`, `JwtTokensTest::revokedTokenFailsAtTheEdge`, `JwtTokensTest::aRevokedTokenIsRefusedWithinTheClockSkew`, `OpaqueTokensTest::revokeAndRevokeAllRemoveTokens` |
| V7.4.2 disabled accounts | 1 | `endAll()`, `revokeAll()` and `forgetAll()` per subject, also while a token is being replaced; a refresh for a deleted account fails (8802), and `RememberMe::restore()` with the `UserProvider` gives null | call them when it disables or deletes an account; pass the `UserProvider` | `SessionsTest::endAndEndAll`, `SessionsTest::endAllLeavesNoSessionWhateverARegenerationIsDoing`, `OpaqueTokensTest::revokeAllLeavesNoTokenWhateverARefreshIsDoing`, `RememberMeTest::forgetAllLeavesNoTokenWhateverARestoreIsDoing`, `RememberMeTest::anAccountThatIsGoneIsNotRestored`, `JwtTokensTest::revokeAllInvalidatesEarlierAccessTokens`, `JwtTokensTest::refreshFailsWhenTheAccountIsGone` |
| V7.4.3 end other sessions after a change | 2 | the same calls; `revokeAll()` cuts off earlier seconds only, so the session started right after the change survives | offer it after a password or second-factor change | `RevocationStoreTest::revokeAllCutsOffEarlierSecondsOnly`, `RememberMeTest::forgetAllRemovesTheSubjectsTokens`, `TrustedDevicesTest::forgetAndForgetAll` |
| V7.4.4 visible logout | 2 | — | a logout on every authenticated page | — |
| V7.4.5 administrators end sessions | 2 | per user: the subject-wide calls | for all users: empty the session store and replace the signing key without listing the old one in `retiredKeys` | — |
| V7.5.1 reauthentication for account changes | 2 | `LoginResult::satisfies()` and the `auth_time` claim | a fresh login before e-mail, phone, second-factor or recovery data change | `LoginResultTest::successCarriesTheIdentityAndItsLevel` |
| V7.5.2 sessions visible to the user | 2 | no listing; `end()` per token, `endAll()` per subject | an index of the subject's sessions | — |
| V9.1.1 signature before contents | 1 | the signature or MAC is verified before the payload is read | — | `JwtValidatorTest::rejectsInvalidSignature`, `JwtValidatorTest::rejectsTamperedPayload` |
| V9.1.2 algorithm allowlist | 1 | an allowlist per validator; `none` refused at configuration (8402); RS* needs an RSA key, ES* a key on its curve, HS* a secret as long as its hash, never PEM text or a `file://` path | — | `JwtValidationPolicyTest::rejectsUnsupportedAlgorithms`, `FailClosedTest::algorithmConfusionIsRejected`, `JwtValidatorTest::rsaAlgorithmsRejectEcKeys`, `JwtValidatorTest::thePathOfAKeyFileIsNeverAnHmacSecret` |
| V9.1.3 trusted keys | 1 | keys come from configuration only; `kid` picks among them; `jku`, `x5u` and `jwk` are ignored | — | `JwtValidatorTest::keysNamedInTheHeaderAreIgnored`, `JwtValidatorTest::rejectsUnknownKidWithMultipleKeys` |
| V9.2.1 validity window | 1 | `exp` and `nbf` with a skew of 0–300 s; `exp` required unless the policy says otherwise | — | `JwtValidatorTest::rejectsExpiredToken`, `JwtValidatorTest::rejectsNotYetValidToken`, `FailClosedTest::malformedOrMissingExpirationIsRejected` |
| V9.2.2 token type | 2 | `JwtIssuer::validator()` demands the type's `typ`: `at+jwt`, `refresh+jwt` and one per purpose; a `JwtValidationPolicy` checks `typ` when `tokenType` is set | set `tokenType` in the policies it builds | `JwtIssuerTest::validatorAcceptsItsOwnTypeOnly`, `JwtTokensTest::accessValidatorAcceptsAccessTokensOnly`, `PurposeTokensTest::purposesDoNotOpenEachOther` |
| V9.2.3 audience | 2 | `aud` checked against `JwtValidationPolicy::$audiences` when it lists any; `JwtIssuer::validator()` always sets it | list its audiences in the policies it builds | `JwtValidatorTest::rejectsWrongAudience`, `JwtValidatorTest::rejectsMissingAudienceWhenRequired` |
| V9.2.4 audience restriction | 2 | `JwtIssuer` writes one audience and refuses an empty one | one issuer per audience | `JwtIssuerTest::issuerAndAudienceAreRequired`, `JwtIssuerTest::validatorDemandsTheIssuerTheAudienceAndTheKey` |
| V10.1.2 values from the same flow | 2 | the state and the PKCE verifier stay in the pending login; the state is compared in constant time before the code is redeemed | keep the pending login in the user's session | `SocialLoginTest::stateMismatchIsRefusedBeforeTheCodeIsRedeemed` |
| V10.2.1 CSRF in the code flow | 2 | PKCE S256 with a 256-bit verifier, and a 256-bit state | — | `SocialLoginTest::beginDrawsAStateAndAnS256Pkce` |
| V10.2.2 mix-up | 2 | the provider comes from the pending login; with more than one provider, `complete()` needs the provider whose redirect URI received the response and refuses another one (8803) before the code is redeemed | a redirect URI of its own for each provider | `SocialLoginTest::responseReceivedForAnotherProviderIsRefusedBeforeTheCodeIsRedeemed`, `SocialLoginTest::withSeveralProvidersTheCallbackMustNameItsProvider` |
| V10.3.1 resource server audience | 2 | as V9.2.3 | as V9.2.3 | `JwtValidatorTest::rejectsWrongAudience` |
| V10.3.3 user from `iss` and `sub` | 2 | `JwtValidationPolicy::$issuer` pins one issuer when set, so `sub` names one user within it; `JwtIssuer::validator()` always sets it | set the issuer; with several issuers, key users by `iss` and `sub` | `JwtValidatorTest::rejectsWrongIssuer` |
| V10.3.4 strength and recency in tokens | 2 | `auth_time` travels in access tokens and refresh families; `TokenPolicy::$copiedClaims` can add `acr` or `amr` | check them where strength or recency matters | `JwtTokensTest::pairCarriesTheAccessClaimsAndAFamily` |
| V10.4.5 refresh token replay | 1 | not an authorization server, but its refresh tokens follow the rule: `JwtTokens` rotates them and revokes the family when a used one returns (8834); `OpaqueTokens` rotates them without the family revocation | `JwtTokens` for public clients | `JwtTokensTest::refreshTokenUsedTwiceRevokesItsFamily`, `OpaqueTokensTest::refreshConsumesTheTokenOnce` |
| V10.5.1 ID token replay | 2 | no `nonce` is sent: the ID token comes from the token endpoint, for a code redeemed with the PKCE verifier | an adapter that takes ID tokens from the front channel sends and checks a nonce | `SocialLoginTest::beginDrawsAStateAndAnS256Pkce` |
| V10.5.2 user from `sub` | 2 | `ExternalIdentity` is keyed by the provider's stable identifier, never the e-mail | map `sub` in the adapter | `SocialLoginTest::externalIdentityNeedsItsProviderAndId` |
| V10.5.3, V10.5.4 issuer metadata, ID token audience | 2 | — | the adapter: the metadata issuer matches the configured one, `aud` equals its `client_id` (the `SocialProvider` contract asks for both) | — |
| V11.2.1 validated implementations | 2 | OpenSSL for RSA and EC, `hash_hmac()`, `password_hash()`, `random_bytes()`; no cryptography of its own | — | `SignerTest::asymmetricSignaturesVerifyWithThePublicKey` |
| V11.2.3 128-bit security | 2 | partial: HMAC keys at least as long as the hash, EC on P-256 to P-521, but RSA from 2048 bits (about 112 bits) | ES256, or RSA keys of 3072 bits and more | `SignerTest::hmacSecretShorterThanTheHashIsRefused`, `FailClosedTest::weakRsaKeyIsRejected` |
| V11.2.4 constant time | 3 | `hash_equals()` for signatures, API key digests, fingerprints, states and TOTP codes; no early exit in the API key scan or the TOTP window | — | code |
| V11.4.1 approved hashes | 1 | SHA-256 for digests and counter keys, SHA-2 in every signature and HMAC; SHA-1 only where a protocol fixes it: TOTP's HMAC (RFC 6238) and the Pwned Passwords range prefix | — | `RevocationStoreTest::keysAreHashed`, `TotpTest::totpMatchesRfc6238AppendixBForSha1` |
| V11.4.2 password hashing | 2 | Argon2id at 19 MiB, t = 2, p = 1 (OWASP's first option), or bcrypt cost 12 (10–16); an outdated hash is replaced at the next right password | — | `HasherTest::argon2idDefaultsAreOwaspsFirstOption`, `HasherTest::bcryptCostIsBounded`, `PasswordProviderTest::outdatedHashIsReplacedAfterARightPassword` |
| V11.4.3 collision resistance | 2 | SHA-256 or longer in every algorithm it accepts | — | `JwtValidatorTest::everyHmacVariantVerifies` |
| V11.5.1 128-bit random values | 2 | `random_bytes()` for every secret: 256-bit tokens, states and PKCE verifiers, 128-bit `jti` and families, 160-bit TOTP secrets; 64-bit recovery codes are hashed as passwords (V6.5.2) | — | `JwtIssuerTest::tokenCarriesTheRegisteredClaimsAndItsType`, `SocialLoginTest::beginDrawsAStateAndAnS256Pkce` |
| V12.1.3 trusted mTLS certificates | 2 | `ClientCertValidator` relies on the TLS layer's chain check; with pinned fingerprints a credential without one is refused; certificate metadata is ignored unless trusted explicitly | verify the chain in the TLS terminator; trust metadata or headers only behind a component that strips client values | `ValidatorTest::certPinningFailsClosedWithoutFingerprint`, `FailClosedTest::certificateMetadataIsUntrustedByDefault` |
| V14.2.1 no secrets in URLs | 1 | API keys are read from the query string only when a parameter name is configured | keep it off; purpose tokens travel in e-mailed links by design and die at first use | `ExtractorTest::httpIgnoresQueryApiKeyByDefault` |
| V14.3.2 no caching | 2 | rejections from `HttpAuthenticationMiddleware` carry `Cache-Control: no-store` | the same on responses that carry tokens | `HttpAuthenticationMiddlewareTest::missingCredentialGetsABearerChallengeWithoutErrorCode` |
| V16.2.1 log metadata | 2 | events carry the account or subject, provider, status, AU code, address, user agent, request id and tenant | the logger adds the time | `AuditTest::failureIsLoggedAtWarningWithItsCodeAndNoMessage` |
| V16.2.5 sensitive data in logs | 2 | no password, code, token or exception message is logged | — | `AuditTest::failureIsLoggedAtWarningWithItsCodeAndNoMessage` |
| V16.3.1 authentication logged | 2 | one event per login answer: `LoginSucceeded`, `SecondFactorRequested`, `LoginFailed`; `ObservedAuthenticator` hands each verification decision to its observers | log the verification decisions through an observer | `LoginOrchestratorTest::wrongPasswordIsChargedAndAudited`, `ObservedAuthenticatorTest::everyObserverSeesTheResultAndADuration` |
| V16.3.3 bypass attempts logged | 2 | refusals by the limiters and the lockout are `LoginFailed` events with their status | — | `LoginOrchestratorTest::rateLimitRefusesBeforeTheProvider`, `LoginOrchestratorTest::failureThatLocksAnswersWithTheLockAndRefusesTheNextTry` |
| V16.4.1 log injection | 2 | fixed audit messages with client data in the context only; exception messages and result details escape control and bidirectional characters; rejected header values are not repeated (E-047) | a logger that encodes context values, such as a JSON formatter | `AuditTest::failureIsLoggedAtWarningWithItsCodeAndNoMessage`, `DiagnosticTextTest::exceptionMessagesAndResultDetailsCannotForgeALogLine`, `JwtValidatorTest::rejectedHeaderValuesAreNotRepeated` |
| V16.5.1 generic errors | 2 | clients get `clientMessage()` only; the HTTP and gRPC adapters never send details | the same in its own handlers | `AuthenticationExceptionTest::clientMessageNeverRevealsInternalDetail`, `HttpAuthenticationMiddlewareTest::invalidTokenGetsInvalidTokenChallenge` |
| V16.5.2 external failures | 2 | a breach-check outage refuses the password (8892); a throwing provider is `ProviderUnavailable`; a failing listener changes nothing | — | `PasswordPolicyTest::blocklistOutageRefusesThePassword`, `LoginOrchestratorTest::throwingProviderIsReportedUnavailableWithItsCause`, `AuditTest::listenerFailureNeverEscapes` |
| V16.5.3 no fail-open | 2 | an exception in any pipeline stage is an `InternalError` (503), never an authenticated request | — | `FailClosedTest::stageExceptionsFailClosed`, `AuthenticationPipelineTest::extractorExceptionFailsClosed` |

## Supply chain

- Runtime dependencies: `kariricode/contract` (shared interfaces and exception
  families), `psr/clock` (the clock that the application can pass in), and the
  PHP extensions openssl (RSA and ECDSA signatures) and mbstring (passwords and
  account names as characters, not bytes). The application installs the packages
  of the [optional parts](README.md#requirements) that it uses.
- `composer.lock` and `devkit.lock` are committed. `composer security` audits
  the runtime and the toolchain, scans the tree for secrets and runs the
  fail-closed tests.
- `composer sbom` writes a CycloneDX 1.5 document; CI keeps it as a build
  artifact.
- CI checks the SHA-256 of KaririCode DevKit before it runs, pins every action
  by its full commit SHA and the images of the test servers by their digest,
  and runs the dependency review on pull requests.
- Each release is a signed tag (Specification 4.11.0 §32.2).

## Hardening checklist

- Keep `Argon2idHasher`; use `BcryptHasher` for hashes another system wrote.
- Set `issuer`, `audiences` and `tokenType` in every `JwtValidationPolicy`
  it builds; `JwtIssuer::validator()` does so for the package's own tokens.
- Share one `CounterStore` and one `OpaqueTokenStorage` (Redis, PDO or your own)
  and the state of your `RateLimiter`s between all workers, and give the replay
  check `CounterReplayGuard`; the in-memory stores and `InMemoryReplayGuard` see
  one process only.
- Run `StoreRules` in the tests of a store of your own: one that is not atomic,
  or forgets too early, fails without an error.
- Give each service its own table or key prefix: `endAll()` and
  `forgetAll()` remove every token of the subject in their storage.
- Carry tokens in `Secure`, `HttpOnly`, `SameSite` cookies named with the
  `__Host-` prefix.
- With more than one social provider, give each its own redirect URI and pass
  the provider of the callback to `SocialLogin::complete()`.
- Send every first factor through `Login`, so the second factor and the audit
  apply; rate-limit Basic credentials and API keys in front of the pipeline.
- After a password change, a reset or a second-factor change, call
  `Sessions::endAll()`, `RememberMe::forgetAll()`,
  `TrustedDevices::forgetAll()` and `JwtTokens::revokeAll()`, then start a
  new session.
- Require `AuthenticationLevel::Mfa` and a recent `auth_time` before
  sensitive actions, and hold a remembered login at `Remembered`.
- Use `TotpVerifier(driftSteps: 0)` where ASVS 6.5.5's 30 seconds apply as
  written, and ES256 or RSA keys of 3072 bits where 128-bit strength is
  required.
- Trust certificate metadata or headers only behind a component that strips
  the client's values.
- Log the events through `LoginAuditTrail` with a formatter that encodes the
  context.
