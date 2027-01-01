# ADR-018: Stores That Processes Share, and the Rules They Keep

**Status:** Accepted
**Date:** 2027-01-01

## Context

Under PHP-FPM each worker has its own memory. Lockout, revocation, used one-time
codes and the replay check of a `jti` hold only when the workers share what they
count. Up to 7.2.1 the package had such a counter store for Redis only, and no
replay guard but the one in memory: an application with a SQL database, or with a
single-use JWT, had to write its own. The contracts ask for atomic changes, exact
expiry and lifetimes above 30 days. A store that misses one of them fails without
an error: a lockout forgets, or a token is accepted twice.

## Decision

- **`CounterReplayGuard`** is a `ReplayGuard` over the `CounterStore` port. An
  identifier is accepted when its increment answers 1. Every other answer refuses
  it, 0 included, which `RedisCounterStore` gives when nothing was counted. It
  counts the SHA-256 of the identifier, whose length the issuer chooses.
- **`PdoCounterStore`** keeps counters in PostgreSQL, MySQL, MariaDB or SQLite 3.35.
  An increment is one statement that adds to a live row and starts an expired one
  again, so the database puts the callers in order. MySQL has no `RETURNING`: the
  statement hands the value to `LAST_INSERT_ID(expr)`, which belongs to the
  connection. The table holds the SHA-256 of a key, because a key can name a
  subject, and a collation can take `a` and `A` for one key.
- **`StoreRules`** runs the rules of `CounterStore`, `ReplayGuard` and
  `OpaqueTokenStorage` against any implementation and returns the first broken one
  as text. It needs no test framework, so a runtime dependency is not added. Time
  passes through a closure: it sleeps, or moves the clock of the store. Atomic
  changes are seen with processes that are forked and each open the store.

## Consequences

- An application with only a SQL database needs no store of its own for login.
- Every stored attempt is a write to the database: purge the table from a scheduled
  job, as the one of the tokens.
- On the connection of the application the count belongs to its transaction, and a
  rollback takes it back. The documents say so; the store begins no transaction.
- `StoreRules` shows lost calls and proves no atomicity. Without `ext-pcntl` it says
  that it did not see the rule, and does not pass.

## Alternatives Considered

- **Read, then write, inside a transaction.** Rejected: under the default isolation
  of each database two readers see the same value.
- **A test case for PHPUnit.** Rejected: the package would choose the framework and
  its version for the application.
- **`INSERT` of the identifier with a unique key for the replay check.** Rejected:
  a second table and a second adapter for what a counter does.

## ARFA 1.3

P4 (Protocol Agnosticism): two adapters and a check over the ports that exist.

## References

- CWE-362, CWE-367.
- PostgreSQL 17, INSERT; MySQL 8.4, §14.15 `LAST_INSERT_ID(expr)`; SQLite, RETURNING.
- [ADR-012](ADR-012-login-layer-merged.md).
