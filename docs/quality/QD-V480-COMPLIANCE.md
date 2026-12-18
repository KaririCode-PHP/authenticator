# QD-V480-COMPLIANCE: kariricode/authenticator

Quality record against KaririCode Specification 4.8.1 (§29.4), written from
measured runs: a local run of the pull request at `9ddb4e30fb35ba25433df35dfba8ab8728e5e365`
(2026-12-17), on PHP 8.4.28 with KaririCode Devkit 1.9.0 (`kcode.phar`, SHA-256
`a60e91f4e53086d371afae19967cfca9de83092665de304c2cfe7f8d24176d4b`) and the
tools locked in `devkit.lock`; the CI run of `main` replaces it before
the release.

**Status: PENDING** — the local run passed every check it could run; type coverage, the unit tests and mutation wait for the CI run.

**Standards:** Specification 4.8.1; ARFA 1.3 level 1; ASVS 5.0 level 2 (`composer.json`, `extra.kariricode`).

## Gates (§29.1)

| Check | Command | Budget | Measured | Result |
|---|---|---|---|---|
| Code style | `composer cs-check` | 0 files to fix, @PER-CS3x0 | Found 0 of 257 files to fix | pass |
| Static analysis | `composer phpstan` | level max, 0 errors, no baseline | no errors | pass |
| Type coverage | `composer psalm` | error level 1, 0 errors, no baseline | the CI run, which has the Redis extension and Argon2; the local PHP lacks both | pending |
| Complexity | `composer complexity` | §13 budgets | 611 methods within the §13 budgets of the Specification 4.8.0; 1 accepted breaches | pass |
| Algorithmic cost | `kcode perf:audit` | 0 findings outside the baseline | 170 file(s) in 158 ms, 0 finding(s), 0 accepted by the baseline | pass |
| Instruction counts | `composer perf-cachegrind` | every lane within 1% of the baseline (§13.4) | authenticator-jwt 8,849,898 (opcache, +0.03%) and 7,946,431 (jit, +0.12%), authenticator-pipeline 10,383,914 (opcache, −0.02%) and 9,033,095 (jit, +0.03%) instructions per steady pass against the baseline of 6.1.0, PHP 8.4.28, with `opcache.file_update_protection=0` (local run; ADR-014) | pass |
| Unit tests | `composer test` | every suite passes; failOn* set | 1829 tests locally; the 7 that hash with Argon2 need the CI run, whose PHP has it | pending |
| Mutation | `composer mutation` | MSI and covered MSI ≥ 80% | the CI run (Infection needs the whole suite green, Argon2 included) | pending |
| Security | `composer security` | no advisory; secret scan clean | no advisory, secret-scan: 0 finding(s) | pass |
| Specification | `kcode spec:check` | 0 failed | passed (7 passed, 1 warning(s), 0 failed, 0 incomplete) | pass |
| Examples (§17.3) | `kcode docs:examples:run` | 0 failed | 21 examples: 1 passed, 0 failed, 20 illustrative not run. | pass |

PHPStan and Psalm run without a baseline, and the `perf:audit` baseline is empty. Complexity accepts 1 legacy breach(es) of the §13 budgets, listed in `tools/complexity-baseline.json` (§13.2).

The warning of `kcode spec:check` says that kcode 1.9.0 checks against the
4.8.0 manifest it bundles while the component declares 4.8.1, a patch that
changes no rule (E-093).

## Reproduction

CI repeats every row above but the instruction counts on each push to `main`
and on each pull request
(the local run).
CI does not install Valgrind: `composer perf-cachegrind` runs where it is
installed, against the baseline in `tools/quality/devkit-instructions.json`
(PHP 8.4.28, OPcache with and without the JIT; ADR-014).

## Not automated

Open, not scored (E-006):

- G2: the content criteria C1–C5 of the documentation, beyond the examples
  that run.
- G3: a manual review for P0 issues.
- The coverage floors of §19.5: CI does not publish a coverage report.

## Open items

| Item | Owner |
|---|---|
| Signed tag for the release (§32.2) | author |
