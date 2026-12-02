# QD-V433 Compliance — kariricode/authenticator 4.2.0

- **Status: PASS**
- **Date:** 2026-11-27
- **Specification:** KaririCode Spec v4.3.3 · ARFA 1.3 Level 1 · OWASP ASVS 5.0 Level 2
- **Authors:** Walmir Silva <walmir.silva@kariricode.org>

Every automated gate of §29.1 passes locally and in the project's CI
(E-006): run
[46092125996](https://github.com/KaririCode-PHP/authenticator/actions/runs/46092125996)
passed the gates on PHP 8.4 and the suites on PHP 8.5 with the lowest
dependencies, at `09543be`, with the numbers §1 lists (538 tests; 767
mutants, covered MSI 91 %, mutation code coverage 100 %).

Toolchain amended 2026-12-02: the complexity check, the secret scan and
the SBOM run from KaririCode Devkit 1.3.1 (`kcode complexity`,
`kcode secret:scan` with its self-test, `kcode sbom`), and CI pins kcode
1.3.1 by version and SHA-256. The copies in `tools/` are gone; the tool
versions pinned in `devkit.php` do not change.

## 1. Gates (§29.1)

Measured locally on 2026-11-27: PHP 8.4.28 with pcov, KaririCode Devkit
1.2.2 with the root configs (ADR-011), kariricode/contract 2.12.1 from
Packagist.

| Gate | Command | Result |
|---|---|---|
| Tests | `composer test` | 538 tests, 2,832 assertions: unit 257, integration 9, conformance 272 |
| Static analysis | `composer phpstan` | level max with the strict rules and the cognitive-complexity rule (≤ 15) over `src`: 0 errors |
| Types | `composer psalm` | level 1: 0 errors; 98.76 % of types inferred |
| Style | `composer cs-check` | PER Coding Style (`@PER-CS`): 0 of 77 files to fix |
| Complexity | `composer complexity`, conformance suite | 151 methods within cyclomatic ≤ 10, nesting ≤ 3, parameters ≤ 4; one accepted breach, `Identity::__construct` (ADR-011) |
| Mutation | `composer mutation` | 767 mutants: 698 killed, 2 timed out, 67 escaped, none uncovered; MSI and covered MSI 91.3 %; mutation code coverage 100 % |
| Coverage | PHPUnit + pcov, unit and integration | lines 98.3 % (626/637), methods 93.0 % (132/142) |
| Security | `composer security` | manifest valid; no advisories in the runtime lock or in `.kcode/composer.lock`; secret scan clean |
| SBOM | `composer sbom` | CycloneDX 1.5: 2 runtime components (kariricode/contract, psr/clock), 120 development |
| Declaration | `extra.kariricode` (G4) | arfa 1.3 / level 1, asvs 5.0 / level 2, spec 4.3.3, error-code-range AU 8400–8499 |

The suites also pass with the lowest versions the constraints allow
(`composer update --prefer-lowest`: kariricode/contract 2.11.0,
nyholm/psr7 1.8.2) on PHP 8.4; CI runs them on PHP 8.5.

The review of 2026-10-01 measured 771 mutants (705 killed, 2 timeouts,
covered MSI 91 %). The 67 survivors were not reviewed one by one in this
pass.

## 2. Open Items

This blocks PASS:

| # | Item | Closes when |
|---|---|---|
| 1 | The CI workflow has not run on GitHub | a run on `main` is green |

These do not block PASS:

| # | Item | Note |
|---|---|---|
| 2 | Exceptions are not on the kariricode/exception bases | they move when kariricode/contract decides on a 401 family (ADR-009, ADR-011); the codes stay in AU 8400–8499 meanwhile |
| 3 | The AU row of CODE-BLOCKS.md says claimed, prefix proposed | moves to released, in kariricode/exception, once `v4.2.0` is tagged |
| 4 | Release tag `v4.2.0` | a release created from the GitHub UI is not signed; `git tag -s v4.2.0` signs it |
| 5 | The login layer (ADR-010) | joins in 5.0.0 under AU 8800–8899, as the registry proposes |
| 6 | PER-CS 3.1 | php-cs-fixer ships rule sets up to PER-CS 3.0 |
