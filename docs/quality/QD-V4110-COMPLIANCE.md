# QD-V4110-COMPLIANCE: kariricode/authenticator

Quality record of version 7.2.1 against KaririCode Specification 4.11.0 (§29.4).
The gates ran on 2026-12-29 on revision [`3d30f71b2`](https://github.com/KaririCode-PHP/authenticator/commit/3d30f71b20cbaf4a2894cadfb25c9e184fd8a8b9),
with PHP 8.4.29, the official KaririCode DevKit 1.15.0 (`kcode.phar`, SHA-256
`27d68088e0d467b7c1f2a3349dab10608198415d88ef086192c7b56169a1bc9a`) and the tools locked in `devkit.lock`.
The commits after it add these results, the day of the release and corrections of documents, and change nothing else.

- **Status: PASS** (G1, G4 and G5)

**Standards:** Specification 4.11.0; ARFA 1.3 level 1; ASVS 5.0 level 2 (`composer.json`, `extra.kariricode`).

G6, the security gate of §24, runs on the exact commit of the release, so its result cannot be
in this file: the GitHub release carries its evidence.

## Gates (§29.1)

| Check | Command | Budget | Measured | Result |
|---|---|---|---|---|
| Static analysis | `composer phpstan` | level max, no error, no baseline | no error | pass |
| Code style | `composer cs-check` | no file to fix (`@PER-CS3x0`) | 0 of 256 files | pass |
| Complexity | `composer complexity` | budgets of §13, cognitive complexity included | 627 methods within the budgets, 1 accepted | pass |
| Algorithmic cost | `composer perf-audit` | no finding outside the baseline (§13.3) | 172 files, 0 findings, 0 accepted | pass |
| Instruction counts | `composer perf-cachegrind` | each lane within 1% of its baseline (§13.4) | authenticator-jwt: 8,789,571 opcache (-0.65%), 7,884,012 jit (-0.67%); authenticator-pipeline: 10,310,606 opcache (-0.73%), 8,951,208 jit (-0.88%) instructions per steady pass | pass |
| Unit tests | `composer test` | every suite passes; no failure, warning, deprecation or risky test | 1,928 tests, 11,740 assertions | pass |
| Coverage | `kcode test --coverage` | §19.5: 90% of the domain, 80% overall | lines: 99.60% (1,738 of 1,745), domain 99.41% (1,188 of 1,195); branches: 98.65% (1,675 of 1,698), domain 98.92% (1,186 of 1,199); counted on a copy of `src/` in which the 83 unqualified calls of functions such as `substr()` have a leading backslash, because PHP 8.4 compiles each of them to two paths and the second one, a function of that name in the namespace, does not exist (a lower bound: 6 tests that Xdebug cannot follow in a useful time left out of the branch count) | pass |
| Mutation | `composer mutation` | MSI and covered-code MSI at least 80% (§19.4) | covered-code MSI 96%, 2,565 mutants, 87 not detected | pass |
| Conformance | `composer test-conformance` | the rules of §29.2 pass | 1073 tests, 9,310 assertions, part of the suite above | pass |
| Type coverage | `composer psalm` | error level 1, no error, no baseline | no error | pass |
| Security | `composer security` | no advisory, no secret, the fail-closed suite passes (§24) | no advisory in the project and toolchain locks, 0 secrets, 175 fail-closed tests | pass |
| Specification | `kcode spec:check` | nothing failed | 8 checks passed, 0 warnings | pass |
| Examples (§17.3) | `kcode docs:examples:run` | every example that is not illustrative runs | 171 run, 23 illustrative | pass |

Complexity accepts 1 legacy breach (§13.2), listed in `tools/complexity-baseline.json`:

- `Identity::__construct` (parameters): The value object of an authenticated identity: subject, scheme and claims promoted, plus the role and scope lists, which the constructor stores deduplicated as kariricode/contract's Identity requires, so they cannot be promoted.

## Reproduction

[CI run 52435832282](https://github.com/KaririCode-PHP/authenticator/actions/runs/52435832282) ran every check above except coverage and the instruction counts,
which CI does not repeat. Coverage ran on the same revision in a container without network, with PCOV for lines and Xdebug for branches, PHP 8.4.27: `kcode test --coverage`, and PHPUnit with `--path-coverage`. Xdebug 3.4.5 had one correction there, a bounds check that it lacks when a generator resumes and without which it can end the process.
The instruction counts ran in a container without network, with Valgrind 3.24.0 and PHP 8.4.28, the build of the baseline.

## Not automated

An independent reviewer decided these gates on 2026-12-29, on revision
`3d30f71b20cbaf4a2894cadfb25c9e184fd8a8b9`. The reviewer is an AI agent (Claude) that wrote
two tests (commit 3d30f71), the section on the supply chain in SECURITY.md and the wording of the
corrections it asked for, and none of the other changes. The tests hold that only a key that starts
with file:// counts as a path, and that a revocation is remembered for 100 years at most; with them
the suite notices four small faults that it let pass before. The coordinating agent read them line
by line before they were committed.

| Gate | Decision | What it rests on |
|---|---|---|
| G2, the content: C1–C5 of §17.1, the README rules of §17.2, and whether each document serves its kind (§17.6) | Accepted | Every document that changed since 7.2.0 was read against the code, and the corrections of this review are part of it. ADR-017, the README under Compatibility and the changelog say the same about the keys that are refused and since when. |
| G3: a manual review for P0 issues | Accepted, no P0 | 48,000 random tokens and keys got the answer of 7.2.0 in all nine algorithms, except HS* tokens under a file:// key, which ADR-017 refuses. In 177,000 decisions over random lifetimes no revoked or used token was accepted and no valid one was refused. |
| G4: the declared levels have evidence | Accepted | All 117 tests that the ASVS map names exist, the fail-closed group passes, and the rows V6.4.1, V7.4.1, V9.1.1 and V9.1.2 are true of the code. Each test that came with a correction fails on the code of 7.2.0 or on the commit that it corrects. |

The decision covers the commits after that revision as well: they add one correction of documents in the reviewer's own words and this record,
and change nothing else.

The review ran on PHP 8.4.21 without ext-redis: the two Redis stores were read, and CI runs their tests against a server. Static analysis and the mutation run were not repeated, because CI runs them; CI does not count instructions, and measured here both lanes grew by less than 0.5 % over 7.2.0. An application with a CounterStore or a RevocationList of its own has to read the changelog before the update. As before, the included replay guard sees one process only, and the only shared counter store is the one for Redis.
