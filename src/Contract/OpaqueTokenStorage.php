<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

use KaririCode\Authenticator\Core\Identity\Identity;

/**
 * Where opaque tokens live: the identity each token stands for, under the
 * token's hash.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): a port; Redis, a database table or a
 * cache implements it.
 *
 * Spec v4.3.3: contract. The storage receives the SHA-256 of each token,
 * never the token, so a leaked store holds no usable credential.
 *
 * Preconditions: consume() is atomic (Redis GETDEL, DELETE … RETURNING):
 * exactly one concurrent caller receives the identity (CWE-362); extend()
 * moves the expiry of a live token and never revives a removed or expired
 * one; deleteAll() needs an index of the subject's tokens, and removes one that
 * is stored while it runs as well: over SQL or Redis it goes on until it finds
 * none. Whoever replaces a token stores the new one before taking the old one,
 * so that deleteAll() at any moment leaves neither.
 *
 * Thread-safety: implementations must allow concurrent calls.
 *
 * Side effects: writes to the backing store.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Integration\InMemoryOpaqueTokenStorage;
 *
 * $ana = new Identity('u-42', AuthenticationScheme::Password);
 * $storage = new InMemoryOpaqueTokenStorage();
 * $hash = hash('sha256', 'kat_order-service-token');
 *
 * $storage->store($hash, $ana, new DateTimeImmutable('+15 minutes'));
 *
 * assert($storage->find($hash)?->subject === 'u-42');
 * $storage->deleteAll('u-42');
 * assert($storage->find($hash) === null);
 * ```
 *
 * References: ADR-012; OWASP Session Management Cheat Sheet (session ID
 * storage); CWE-362.
 *
 * @see https://cwe.mitre.org/data/definitions/362.html
 *
 * @api
 */
interface OpaqueTokenStorage
{
    public function store(string $tokenHash, Identity $identity, \DateTimeImmutable $expiresAt): void;

    /** The identity of a live token, or null. */
    public function find(string $tokenHash): ?Identity;

    /** Removes a live token and returns its identity, for one caller only. */
    public function consume(string $tokenHash): ?Identity;

    /** Moves the expiry of a live token; nothing happens to an unknown or expired one. */
    public function extend(string $tokenHash, \DateTimeImmutable $expiresAt): void;

    public function delete(string $tokenHash): void;

    /** Removes every token of the subject, also one that is stored while it runs. */
    public function deleteAll(string $subject): void;
}
