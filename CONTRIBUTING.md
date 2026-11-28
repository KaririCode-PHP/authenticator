# Contributing to KaririCode Authenticator

## Requirements

- PHP 8.4+ with ext-openssl; pcov or Xdebug for `composer mutation`
- [KaririCode Devkit](https://github.com/KaririCode-PHP/devkit) 1.2.2 (`kcode`), checked against its published SHA-256
- Composer 2.x

## Setup

```bash
composer install     # the runtime and the PSR test packages, from composer.lock
kcode init           # the toolchain pinned in devkit.php, into .kcode/ (ADR-011)
```

## Quality Gates (Spec v4.3.3 §29.1)

Every pull request must pass `composer check` and `composer security`.

| Gate | Command | Configuration |
|---|---|---|
| Style | `composer cs-check` (`cs-fix` to apply) | `.php-cs-fixer.dist.php` — PER Coding Style |
| Static analysis | `composer phpstan` | `phpstan.neon` — level max + strict rules |
| Types | `composer psalm` | `psalm.xml` — error level 1 |
| Complexity | `composer complexity` | `tools/complexity.php` and the conformance test (cyclomatic, nesting, parameters); cognitive ≤ 15 in `phpstan.neon` |
| Tests | `composer test` | `phpunit.xml.dist` — unit, integration, conformance |
| Mutation | `composer mutation` | `infection.json5` — MSI and covered MSI ≥ 80 % |
| Security | `composer security` | `composer validate --strict`, audit of `composer.lock` and `.kcode/composer.lock`, `tools/secret-scan.php` |
| SBOM | `composer sbom` | `tools/sbom.php` → `sbom.cdx.json` (CycloneDX 1.5) |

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

### Documentation (Spec v4.3.3 §17)

Each type's docblock: domain role (C1), the ARFA 1.3 principle and Spec
classification, then the labelled sections `Preconditions:` and
`Thread-safety:` (C2), `Side effects:` (C3), `Example:` (C4), `References:`
plus an `@see` URL (C5). No `@package`/`@author`/`@license`/`@since`.
Section markers are exactly 72 characters.

### Testing

- Every fix has a regression test; security fixes go to
  `tests/Conformance/FailClosedTest.php`.
- Doubles only at non-deterministic or I/O boundaries (PSR-20 clocks,
  `ContextStorage`, `RevocationList`).
- `tests/Stubs/Grpc` mirrors the kariricode/grpc 4.0 API until that package
  is on Packagist.

## Architecture Decisions

Read `docs/adr/` before structural changes; new decisions get an ADR (Status,
Date, Context, Decision, Consequences, Alternatives Considered, References).

## Error Codes

kariricode/authenticator owns 8400–8599 (ADR-010, to be registered):

| Range | Use |
|---|---|
| 8400–8409 | `ConfigurationException` |
| 8410–8429 | `AuthenticationException` (one code per `FailureReason`) |
| 8430–8499 | reserved (verification layer) |
| 8500–8599 | login layer (KC Authenticator 7010–7109 after the merge) |

Known allocation: AsyncHelper 1000–1499, EventLoop 2000–2499, Async
3000–3049, Queue 4000–4099, Template 7000–7099, CircuitBreaker 7100–7199,
Authorization 7300–7499, EventDispatcher 8100–8199, Observability 8200–8249,
RateLimiter 8300–8399, Authenticator 8400–8599.
