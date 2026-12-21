# QD-V480-COMPLIANCE: kariricode/authenticator

Quality record against KaririCode Specification 4.8.1 (§29.4), written from
measured runs: the CI run of `main` at `3e79be9f2ba6134b99a9b6faf7ecccc49b7dae13`
(2026-12-21), [run 50904210841](https://github.com/KaririCode-PHP/authenticator/actions/runs/50904210841), on PHP 8.4.29 with
KaririCode Devkit 1.9.0 (`kcode.phar`, SHA-256
`a60e91f4e53086d371afae19967cfca9de83092665de304c2cfe7f8d24176d4b`) and the
tools locked in `devkit.lock`. The component version is 7.2.0, released from this revision.

**Status: PASS** — every §29.1 check that applies ran and passed.

**Standards:** Specification 4.8.1; ARFA 1.3 level 1; ASVS 5.0 level 2 (`composer.json`, `extra.kariricode`).

## Gates (§29.1)

| Check | Command | Budget | Measured | Result |
|---|---|---|---|---|
| Code style | `composer cs-check` | 0 files to fix, @PER-CS3x0 | Found 0 of 256 files to fix | pass |
| Static analysis | `composer phpstan` | level max, 0 errors, no baseline | no errors | pass |
| Type coverage | `composer psalm` | error level 1, 0 errors, no baseline | no errors | pass |
| Complexity | `composer complexity` | §13 budgets | 626 methods within the §13 budgets of the Specification 4.8.0; 1 accepted breaches | pass |
| Algorithmic cost | `kcode perf:audit` | 0 findings outside the baseline | 172 file(s) in 95 ms, 0 finding(s), 0 accepted by the baseline | pass |
| Instruction counts | `composer perf-cachegrind` | every lane within 1% of the baseline (§13.4) | authenticator-jwt 8,964,268 (opcache, −0.17%) and 8,017,589 (jit, +0.13%), authenticator-pipeline 10,603,938 (opcache, +0.08%) and 9,155,256 (jit, −0.06%) instructions per steady pass against 7.1.1 measured on the same build, PHP 8.4.21, with `opcache.file_update_protection=0` (local run; ADR-014). On that build the gate reports incomplete, because the baseline comes from PHP 8.4.28 | pass |
| Unit tests | `composer test` | every suite passes; failOn* set | 1917 tests, 11698 assertions, 7 skipped: the tests that need a Redis or database server, which the Stores job runs against Redis, PostgreSQL, MySQL and MariaDB with `--fail-on-skipped` (24 tests, 85 assertions) | pass |
| Mutation | `composer mutation` | MSI and covered MSI ≥ 80% | covered-code MSI 96%, mutation code coverage 100%, 87 escaped | pass |
| Security | `composer security` | no advisory; secret scan clean | no advisory, secret-scan: 0 finding(s) | pass |
| Specification | `kcode spec:check` | 0 failed | passed (7 passed, 1 warning(s), 0 failed, 0 incomplete) | pass |
| Examples (§17.3) | `kcode docs:examples:run` | 0 failed | 22 examples: 1 passed, 0 failed, 21 illustrative not run. | pass |

PHPStan and Psalm run without a baseline, and the `perf:audit` baseline is empty. Complexity accepts 1 legacy breach(es) of the §13 budgets, listed in `tools/complexity-baseline.json` (§13.2).

The warning of `kcode spec:check` says that kcode 1.9.0 checks against the
4.8.0 manifest it bundles while the component declares 4.8.1, a patch that
changes no rule (E-093).

## Reproduction

CI repeats every row above but the instruction counts on each push to `main`
and on each pull request
([run 50904210841](https://github.com/KaririCode-PHP/authenticator/actions/runs/50904210841)).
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
