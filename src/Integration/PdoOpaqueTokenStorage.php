<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Integration;

use KaririCode\Authenticator\Contract\OpaqueTokenStorage;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Exception\InvalidValueException;
use Psr\Clock\ClockInterface;

/**
 * Opaque tokens, sessions and device tokens in a database table, through
 * PDO: PostgreSQL, MySQL, MariaDB or SQLite.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): the OpaqueTokenStorage port over
 * portable SQL; the clock is injected.
 *
 * Spec v4.3.3: final adapter. A row holds the token's SHA-256, the subject,
 * the identity as JSON ({@see IdentityCodec}) and the expiry in Unix
 * seconds; expired rows read as absent. consume() returns the identity only
 * when its own DELETE removed the row, so one concurrent caller wins without
 * dialect-specific SQL. extend() updates live rows only. deleteAll() deletes
 * until it finds no row, because a DELETE does not see one that is committed
 * while it runs. purgeExpired() removes what expired; run it from a scheduled
 * job.
 *
 * Preconditions: PDO in exception mode (PHP 8's default); the table from
 * {@see createTableStatements()}; a table name of letters, digits and
 * underscores, at most 55 characters; subjects of at most 255 characters.
 *
 * Thread-safety: immutable; share one connection per process.
 *
 * Side effects: SQL statements.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Core\Session\Sessions;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Integration\PdoOpaqueTokenStorage;
 *
 * $pdo = new PDO('sqlite::memory:');
 * foreach (PdoOpaqueTokenStorage::createTableStatements('auth_sessions') as $sql) {
 *     $pdo->exec($sql);
 * }
 * $sessions = new Sessions(new PdoOpaqueTokenStorage($pdo, 'auth_sessions'));
 *
 * $token = $sessions->start(new Identity('u-42', AuthenticationScheme::Password));
 *
 * assert($sessions->resume($token->value)?->subject === 'u-42');
 * ```
 *
 * References: ADR-012; CWE-362; OWASP Session Management Cheat Sheet.
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
 *
 * @api
 */
final readonly class PdoOpaqueTokenStorage implements OpaqueTokenStorage
{
    /** Where deleteAll() stops: in a transaction a database may show rows that are gone. */
    private const int MAX_PASSES = 10;

    public function __construct(
        private \PDO $pdo,
        private string $table = 'auth_tokens',
        private ?ClockInterface $clock = null,
    ) {
        self::checkTable($table);
    }

    /**
     * The statements that create the table and its subject index.
     *
     * @return list<string>
     */
    public static function createTableStatements(string $table = 'auth_tokens'): array
    {
        self::checkTable($table);

        return [
            "CREATE TABLE {$table} (token_hash CHAR(64) NOT NULL PRIMARY KEY, subject VARCHAR(255) NOT NULL, identity_json TEXT NOT NULL, expires_at BIGINT NOT NULL)",
            "CREATE INDEX {$table}_subject ON {$table} (subject)",
        ];
    }

    #[\Override]
    public function store(string $tokenHash, Identity $identity, \DateTimeImmutable $expiresAt): void
    {
        $this->run(
            "INSERT INTO {$this->table} (token_hash, subject, identity_json, expires_at) VALUES (?, ?, ?, ?)",
            [$tokenHash, $identity->subject, IdentityCodec::encode($identity), $expiresAt->getTimestamp()],
        );
    }

    #[\Override]
    public function find(string $tokenHash): ?Identity
    {
        return IdentityCodec::decode(
            $this->run("SELECT identity_json FROM {$this->table} WHERE token_hash = ? AND expires_at > ?", [$tokenHash, $this->now()])->fetchColumn(),
        );
    }

    #[\Override]
    public function consume(string $tokenHash): ?Identity
    {
        $identity = $this->find($tokenHash);
        $deleted = $this->run("DELETE FROM {$this->table} WHERE token_hash = ? AND expires_at > ?", [$tokenHash, $this->now()])->rowCount();

        return $deleted === 1 ? $identity : null;
    }

    #[\Override]
    public function extend(string $tokenHash, \DateTimeImmutable $expiresAt): void
    {
        $this->run(
            "UPDATE {$this->table} SET expires_at = ? WHERE token_hash = ? AND expires_at > ?",
            [$expiresAt->getTimestamp(), $tokenHash, $this->now()],
        );
    }

    #[\Override]
    public function delete(string $tokenHash): void
    {
        $this->run("DELETE FROM {$this->table} WHERE token_hash = ?", [$tokenHash]);
    }

    #[\Override]
    public function deleteAll(string $subject): void
    {
        $passes = 0;
        do {
            $this->run("DELETE FROM {$this->table} WHERE subject = ?", [$subject]);
        } while (++$passes < self::MAX_PASSES && $this->hasToken($subject));
    }

    /** Deletes the expired rows and returns how many there were. */
    public function purgeExpired(): int
    {
        return $this->run("DELETE FROM {$this->table} WHERE expires_at <= ?", [$this->now()])->rowCount();
    }

    private function hasToken(string $subject): bool
    {
        return $this->run("SELECT 1 FROM {$this->table} WHERE subject = ? LIMIT 1", [$subject])->fetchColumn() !== false;
    }

    /**
     * @param list<int|string> $parameters
     */
    private function run(string $sql, array $parameters): \PDOStatement
    {
        $statement = $this->pdo->prepare($sql);
        $statement->execute($parameters);

        return $statement;
    }

    private function now(): int
    {
        return ($this->clock?->now() ?? new \DateTimeImmutable())->getTimestamp();
    }

    private static function checkTable(string $table): void
    {
        if (preg_match('/\A[A-Za-z_][A-Za-z0-9_]{0,54}\z/', $table) !== 1) {
            throw InvalidValueException::invalidTableName();
        }
    }
}
