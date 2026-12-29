# Contributing to KaririCode Authenticator

## Requirements

- PHP 8.4+ with ext-mbstring and ext-openssl; pcov or Xdebug for `composer mutation`
- [KaririCode Devkit](https://github.com/KaririCode-PHP/devkit) (`kcode`), the release that `.github/workflows/ci.yml` pins by version and SHA-256
- Composer 2.x

## Setup

```bash
composer install     # the runtime and the PSR test packages, from composer.lock
kcode init           # the toolchain pinned in devkit.php, into .kcode/ (ADR-011)
```

## Quality Gates (Spec v4.11.0 §29.1)

Every pull request must pass `composer check` and `composer security`.

| Gate | Command | Configuration |
|---|---|---|
| Style | `composer cs-check` (`cs-fix` to apply) | `.php-cs-fixer.dist.php` — PER Coding Style |
| Static analysis | `composer phpstan` | `phpstan.neon` — level max + strict rules |
| Types | `composer psalm` | `psalm.xml` — error level 1 |
| Complexity | `composer complexity` | `kcode complexity` and the conformance test (cyclomatic, nesting, parameters); cognitive ≤ 15 in `phpstan.neon` |
| Tests | `composer test` | `phpunit.xml.dist` — unit, integration, conformance |
| Mutation | `composer mutation` | `infection.json5` — MSI and covered MSI ≥ 80 % |
| Security | `composer security` | `composer validate --strict`, audit of `composer.lock` and `.kcode/composer.lock`, `kcode secret:scan`, `kcode test --group=fail-closed` |
| SBOM | `composer sbom` | `kcode sbom` → `sbom.cdx.json` (CycloneDX 1.5) |

## Code Standards

1. `declare(strict_types=1)`, one type per file, PSR-4 paths.
2. Concrete classes `final`; value objects and stateless services `readonly`.
   Only `AuthenticatorException` is abstract.
3. No `toArray()`/`fromArray()`/`jsonSerialize()`, getters, magic methods,
   static properties or generic exceptions.
4. Expected outcomes are results; configuration errors are exceptions at
   construction. Exceptions implement one kariricode/contract family where
   one fits.
5. Security paths fail closed; a new `catch` in `src/` must be listed in
   `ArfaConformanceTest::REVIEWED_CATCHES`.
6. Budgets: cyclomatic ≤ 10, cognitive ≤ 15, nesting ≤ 3, parameters ≤ 4.
7. Shared types come from kariricode/contract (`Security\Identity`,
   `Context\ContextStorage`, exception families); clocks from PSR-20.

### Documentation (Spec v4.11.0 §17)

Each type's docblock: domain role (C1), the ARFA 1.3 principle and Spec
classification, then the labelled sections `Preconditions:` and
`Thread-safety:` (C2), `Side effects:` (C3), `Example:` (C4), `References:`
plus an `@see` URL (C5). No `@package`/`@author`/`@license`/`@since`.
Section markers are exactly 72 characters.

### Testing

- Every fix has a regression test; security fixes go to
  `tests/Conformance/FailClosedTest.php`.
- A test that puts a fault or a hostile input into a control of SECURITY.md
  and checks the refusal carries `#[Group('fail-closed')]`; run them with
  `kcode test --group=fail-closed`.
- Doubles only at non-deterministic or I/O boundaries (PSR-20 clocks,
  `ContextStorage`, `RevocationList`).
- The Redis, PostgreSQL, MySQL and MariaDB stores also run against servers
  named by `AUTHENTICATOR_TEST_REDIS` (`host:port`) and
  `AUTHENTICATOR_TEST_PGSQL`, `_MYSQL` and `_MARIADB` (`dsn|user|password`).
  Without them those tests are skipped; the CI job `Stores` sets them.
- The gRPC interceptor is tested against kariricode/grpc, a development
  dependency; do not copy its API into the tests.

## Architecture Decisions

Read `docs/adr/` before structural changes; new decisions get an ADR (Status,
Date, Context, Decision, Consequences, Alternatives Considered, References).

## Error Codes

kariricode/authenticator owns AU 8400–8499 and 8800–8899, registered in
CODE-BLOCKS.md of kariricode/exception (ADR-010, ADR-012):

| Range | Use |
|---|---|
| 8400–8409 | `ConfigurationException` (verification) |
| 8410–8429 | `AuthenticationException` (one code per `FailureReason`) |
| 8430–8499 | reserved (verification layer) |
| 8800–8879 | login exceptions, ten codes per exception (`LoginErrorCodeTest`) |
| 8880–8889 | `ConfigurationException` (login) |
| 8890–8899 | `PasswordPolicyViolationException` |

8500–8599 belongs to kariricode/processor-pipeline; CODE-BLOCKS.md is the
source of truth for every other package's block.
