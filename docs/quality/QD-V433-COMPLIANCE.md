# QD-V433 Compliance — kariricode/authenticator 5.0.0

- **Status: PASS pending CI** (item 1)
- **Date:** 2026-12-07
- **Specification:** KaririCode Spec v4.3.3 · ARFA 1.3 Level 1 · OWASP ASVS 5.0 Level 2
- **Authors:** Walmir Silva <walmir.silva@kariricode.org>

5.0.0 merges the login layer into the verification layer (ADR-010,
ADR-012). Every automated gate of §29.1 passes locally on the merged code;
the project's CI runs once, when `main` moves to the release commit.

## 1. Gates (§29.1)

Measured locally on 2026-12-07: PHP 8.4.28 with pcov 1.0.12, KaririCode
Devkit 1.3.1 with the root configs (ADR-011), kariricode/contract 2.12.1
from Packagist.

| Gate | Command | Result |
|---|---|---|
| Tests | `composer test` | 1,500 tests, 9,160 assertions: unit 685, integration 17, conformance 798 |
| Static analysis | `composer phpstan` | level max with the strict rules and the cognitive-complexity rule (≤ 15): 0 errors |
| Types | `composer psalm` | level 1: 0 errors; 99.55 % of types inferred |
| Style | `composer cs-check` | PER Coding Style (`@PER-CS`): 0 of 209 files to fix |
| Complexity | `composer complexity`, conformance suite | 526 methods within cyclomatic ≤ 10, nesting ≤ 3, parameters ≤ 4; one accepted breach, `Identity::__construct` (ADR-011); the conformance suite also accepts the private `LoginResult` constructor and `JwtValidationPolicy` |
| Mutation | `composer mutation` | 2,247 mutants: 2,168 killed, 3 timed out, 75 escaped, 1 skipped, none uncovered; MSI and covered MSI 96.7 %; mutation code coverage 100 % |
| Coverage | PHPUnit + pcov, unit and integration | lines 99.2 % (1,545/1,557), methods 97.6 % (457/468) |
| Security | `composer security` | manifest valid; no advisories in the runtime lock or in `.kcode/composer.lock`; secret scan clean, self-test ok |
| SBOM | `composer sbom` | CycloneDX 1.5: 2 runtime components (kariricode/contract, psr/clock), 118 development |
| Declaration | `extra.kariricode` (G4) | arfa 1.3 / level 1, asvs 5.0 / level 2, spec 4.3.3, error-code-range AU 8400–8499, 8800–8899 |

Each of the seven merge stages passed the same gates on its own files
before its commit, with no escaped mutant left in the code it added beyond
the equivalents below.

### Escaped mutants

| Where | Count | Review |
|---|---|---|
| Verification layer (`JwtValidator` 39, other validators, extractors, `ObservedAuthenticator`) | 67 | carried from 4.2.0, which measured 67; not reviewed one by one |
| `OpenSslJwtSigner` (DER length byte, two `integerOf` defaults), `RevocationStore` (family marker value), `ClaimReader` (default), `LockoutPolicy` (loop early exit), `Totp` (`??=`), `Base32` (cast) | 8 | reviewed: equivalent — none changes an observable result |

## 2. Declared Exception

Spec §19.2 asks for injectable randomness. Secrets come from
`random_bytes()` instead, because an injected engine could make them
predictable (CWE-330, CWE-338) and NIST SP 800-63B-4 §5.1 asks for an
approved random bit generator; tests check format, uniqueness and storage by
digest (ADR-012). Time is injectable everywhere (PSR-20).

## 3. Open Items

This blocks PASS:

| # | Item | Closes when |
|---|---|---|
| 1 | CI on the release commit | the run on `main` is green on PHP 8.4 (gates) and 8.5 (lowest dependencies) |

These do not block PASS:

| # | Item | Note |
|---|---|---|
| 2 | Release tag `v5.0.0` | created from the GitHub UI it is not signed; `git tag -s v5.0.0` signs it |
| 3 | AU rows of CODE-BLOCKS.md (kariricode/exception) | 8400–8499 and 8800–8899 claimed for 5.0.0; they move to released once `v5.0.0` is tagged |
| 4 | Exceptions are not on the kariricode/exception bases | they move when kariricode/contract decides on a 401 family (ADR-009, ADR-011) |
| 5 | Independent review of the login layer (G3) | a reviewer who did not write it; the security tables of SPEC-001 §9 and ADR-012 are the checklist |
| 6 | Redis bridges | `RedisCounterStore` and `RedisOpaqueTokenStorage` are tested against a mocked `\Redis`; no live Redis ran in this measurement |
| 7 | PER-CS 3.1 | php-cs-fixer ships rule sets up to PER-CS 3.0 |
