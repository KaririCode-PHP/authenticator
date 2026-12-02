# ADR-011: Quality Gates through KaririCode Devkit, with the Root Configs

## Status

Accepted; amended 2026-12-02 (KaririCode Devkit 1.3.1) — V4.2.0 (2026-11-27)

## Date

2026-11-27

## Context

The 4.2.0 review ran the gates of Spec v4.3.3 §29.1 from `require-dev`
(PHPUnit 11, PHPStan with the strict rules, Psalm, PHP-CS-Fixer, Infection,
cognitive complexity in a second PHPStan config) and ignored
`composer.lock`, because kariricode/contract 2.11.0 was not on Packagist.

Since then the ecosystem moved its toolchain to KaririCode Devkit: kcode
1.2.x installs the versions pinned in `devkit.php` into `.kcode/`, with a
lock of its own, and runs the configs a component commits when
`devkit.php` sets `'root_configs' => true`. kariricode/router, exception,
async-primitives, circuit-breaker, dependency-injection, authorization and
the transport packages run their gates this way and share one
`tools/complexity.php`. kariricode/contract 2.11.0 and 2.12.x are on
Packagist.

## Decision

| Item | Before | Now |
|---|---|---|
| Tools | `require-dev` | `devkit.php`: PHPUnit 11.5.56, PHPStan 2.3.7 with phpstan-strict-rules 2.1.2 and tomasvotruba/cognitive-complexity 1.2.0, Psalm 6.19.1, PHP-CS-Fixer 3.95.27, Infection 0.35.5 |
| `require-dev` | the toolchain and the PSR-7/15/17 packages | the PSR-7/15/17 packages only (`nyholm/psr7` ^1.8.2 and the four PSR interfaces): the HTTP middleware tests need them, and they resolve in the runtime's tree |
| Cognitive complexity | `phpstan.complexity.neon` | `phpstan.neon`, in the same pass as level max and the strict rules |
| Cyclomatic, nesting, parameters | the complexity test of the conformance suite | the same test, plus the ecosystem's `kcode complexity` behind `composer complexity`; its baseline accepts `Identity::__construct`, whose role and scope lists are stored deduplicated, as the contract requires, and so cannot be promoted |
| Mutation testing | `composer infection` | `composer mutation`, every thread, on the unit and integration suites |
| `composer security` | audit, secret scan | `composer validate --strict`, the audit of the runtime lock and of `.kcode/composer.lock`, the secret scan |
| `composer.lock` | ignored | committed with the runtime and the PSR test packages, resolved from Packagist with a clean Composer home; `export-ignore` |
| `extra.kariricode` | arfa, asvs, spec | plus `error-code-range`: AU 8400–8499, the block CODE-BLOCKS.md of kariricode/exception registers for the verification layer |
| Test suites | `Unit`, `Integration`, `Conformance` | `unit`, `integration`, `conformance`, run in random order |

CI installs kcode by version and SHA-256, runs the gates on PHP 8.4 and the
suites again on PHP 8.5 with the lowest versions the constraints allow
(kariricode/contract 2.11.0, nyholm/psr7 1.8.2). Actions are pinned by
commit SHA; pull requests run dependency review.

The exceptions stay as ADR-009 left them. kariricode/exception has no base
outside the six contract families, and ADR-009 keeps
`AuthenticationException` out of every family until the contract decides
on a 401 family; moving `ConfigurationException` alone would split the
package's codes across two models.

Amended 2026-12-02: the complexity check, the secret scan and the SBOM
run from KaririCode Devkit 1.3.1 (`kcode complexity`, `kcode secret:scan`,
`kcode sbom`), which ships them since 1.3.0. The copies in `tools/` are
gone, `tools/complexity-baseline.json` lists the accepted breaches, CI
pins kcode 1.3.1 by version and SHA-256, and the tool versions pinned in
`devkit.php` do not change.

## Consequences

### Positive

- The same gates, with the same commands, as the other components.
- The lock file and a reproducible CI install exist.

### Negative

- `composer install` alone does not bring the tools; contributors install
  kcode once (CONTRIBUTING.md).
- The exception model differs from the components already on
  kariricode/exception until the contract settles the 401 family.

## Alternatives Considered

1. **Keep the tools in `require-dev`** — rejected: their dependencies would
   enter the component's lock and audit surface, and versions would drift
   between components.
2. **Move the exceptions now, `AuthenticationException` through the
   `CarriesErrorCode` trait** — deferred: it would fix a class hierarchy
   that the 401 family decision may change again.

## References

- KaririCode Spec v4.3.3 §13, §19, §29, §32.
- ADR-009 (no contract family for 401).
- kariricode/circuit-breaker ADR-005 and kariricode/async-primitives ADR-008 (the same move).
- KaririCode Devkit 1.3.1: https://github.com/KaririCode-PHP/devkit/releases/tag/v1.3.1
