<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Integration;

use KaririCode\Authenticator\Contract\CounterStore;
use KaririCode\Authenticator\Exception\InvalidValueException;
use Psr\Clock\ClockInterface;

/**
 * Counters in a database table, shared by every process of the application,
 * through PDO: PostgreSQL, MySQL, MariaDB or SQLite.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): the CounterStore port over SQL; the
 * clock is injected.
 *
 * Spec v4.3.3: final adapter. increment() is one statement, which adds to a
 * live row and starts an expired one again, so the database serializes the
 * callers (CWE-367). A row holds the SHA-256 of its key, because a key can
 * name a subject and a collation can take two keys for one; the value; and
 * the expiry in Unix seconds. purgeExpired() removes what expired; run it from
 * a scheduled job.
 *
 * Preconditions: PDO in exception mode (PHP 8's default); SQLite 3.35 or later;
 * the table from {@see createTableStatements()}; a table name of letters,
 * digits and underscores, at most 55 characters. Call it outside a
 * transaction of the application, or give it a connection of its own: a
 * rollback takes back what was counted, and until the commit the next caller
 * waits for the row.
 *
 * Thread-safety: immutable; share one connection per process.
 *
 * Side effects: SQL statements.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Security\AccountLockout;
 * use KaririCode\Authenticator\Integration\PdoCounterStore;
 *
 * $pdo = new PDO('sqlite::memory:');
 * foreach (PdoCounterStore::createTableStatements() as $sql) {
 *     $pdo->exec($sql);
 * }
 * $counters = new PdoCounterStore($pdo);
 * $lockout = new AccountLockout($counters);
 * $lockout->recordFailure('ana@example.com');   // counted by every process of the application
 *
 * assert($counters->increment('otp.claimed.42', 1, ttlSeconds: 90) === 1);
 * assert($counters->increment('otp.claimed.42', 1, ttlSeconds: 90) === 2);
 * ```
 *
 * References: ADR-018; CWE-367; PostgreSQL 17 INSERT; MySQL 8.4 §15.2.7.2.
 *
 * @see https://www.postgresql.org/docs/17/sql-insert.html
 *
 * @api
 */
final readonly class PdoCounterStore implements CounterStore
{
    public function __construct(
        private \PDO $pdo,
        private string $table = 'auth_counters',
        private ?ClockInterface $clock = null,
    ) {
        self::checkTable($table);
    }

    /**
     * The statements that create the table.
     *
     * @return list<string>
     */
    public static function createTableStatements(string $table = 'auth_counters'): array
    {
        self::checkTable($table);

        return ["CREATE TABLE {$table} (counter_key CHAR(64) NOT NULL PRIMARY KEY, counter_value BIGINT NOT NULL, expires_at BIGINT NOT NULL)"];
    }

    #[\Override]
    public function increment(string $key, int $by, int $ttlSeconds): int
    {
        $now = $this->now();
        $expiresAt = self::after($now, $ttlSeconds);
        $added = "CASE WHEN {$this->table}.expires_at > ? THEN {$this->table}.counter_value + ? ELSE ? END";

        if (!$this->isMySql()) {
            return self::integer($this->run(
                "INSERT INTO {$this->table} (counter_key, counter_value, expires_at) VALUES (?, ?, ?)"
                . " ON CONFLICT (counter_key) DO UPDATE SET counter_value = {$added}, expires_at = ? RETURNING counter_value",
                [self::hash($key), $by, $expiresAt, $now, $by, $by, $expiresAt],
            )->fetchColumn());
        }

        // The statement gives its result to this connection only; SIGNED, because LAST_INSERT_ID() reads a negative one as a great number.
        $this->run(
            "INSERT INTO {$this->table} (counter_key, counter_value, expires_at) VALUES (?, CAST(LAST_INSERT_ID(?) AS SIGNED), ?)"
            . " ON DUPLICATE KEY UPDATE counter_value = CAST(LAST_INSERT_ID({$added}) AS SIGNED), expires_at = ?",
            [self::hash($key), $by, $expiresAt, $now, $by, $by, $expiresAt],
        );

        return self::integer($this->run('SELECT CAST(LAST_INSERT_ID() AS SIGNED)', [])->fetchColumn());
    }

    #[\Override]
    public function get(string $key): int
    {
        return self::integer($this->run("SELECT counter_value FROM {$this->table} WHERE counter_key = ? AND expires_at > ?", [self::hash($key), $this->now()])->fetchColumn());
    }

    #[\Override]
    public function put(string $key, int $value, int $ttlSeconds): void
    {
        $expiresAt = self::after($this->now(), $ttlSeconds);
        $conflict = $this->isMySql() ? 'ON DUPLICATE KEY UPDATE' : 'ON CONFLICT (counter_key) DO UPDATE SET';

        $this->run(
            "INSERT INTO {$this->table} (counter_key, counter_value, expires_at) VALUES (?, ?, ?) {$conflict} counter_value = ?, expires_at = ?",
            [self::hash($key), $value, $expiresAt, $value, $expiresAt],
        );
    }

    #[\Override]
    public function delete(string $key): void
    {
        $this->run("DELETE FROM {$this->table} WHERE counter_key = ?", [self::hash($key)]);
    }

    /** Deletes the expired rows and returns how many there were. */
    public function purgeExpired(): int
    {
        return $this->run("DELETE FROM {$this->table} WHERE expires_at <= ?", [$this->now()])->rowCount();
    }

    /**
     * @param list<int|string> $parameters
     */
    private function run(string $sql, array $parameters): \PDOStatement
    {
        $statement = $this->pdo->prepare($sql);

        foreach ($parameters as $index => $value) {
            // An integer as an integer: MySQL adds a text as a floating-point number
            $statement->bindValue(param: $index + 1, value: $value, type: is_int($value) ? \PDO::PARAM_INT : \PDO::PARAM_STR);
        }

        $statement->execute();

        return $statement;
    }

    private function isMySql(): bool
    {
        return $this->pdo->getAttribute(\PDO::ATTR_DRIVER_NAME) === 'mysql';
    }

    private function now(): int
    {
        return ($this->clock?->now() ?? new \DateTimeImmutable())->getTimestamp();
    }

    private static function after(int $now, int $seconds): int
    {
        return $now + min($seconds, PHP_INT_MAX - $now);
    }

    private static function hash(string $key): string
    {
        return hash('sha256', $key);
    }

    /** What the driver gives for a BIGINT: an integer or its digits, and false without a row. */
    private static function integer(mixed $value): int
    {
        return is_int($value) || is_string($value) ? (int) $value : 0;
    }

    private static function checkTable(string $table): void
    {
        if (preg_match('/\A[A-Za-z_][A-Za-z0-9_]{0,54}\z/', $table) !== 1) {
            throw InvalidValueException::invalidTableName('PdoCounterStore');
        }
    }
}
