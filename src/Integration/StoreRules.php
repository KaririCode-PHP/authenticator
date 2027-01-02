<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Integration;

use KaririCode\Authenticator\Contract\CounterStore;
use KaririCode\Authenticator\Contract\OpaqueTokenStorage;
use KaririCode\Authenticator\Contract\ReplayGuard;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use Psr\Clock\ClockInterface;

/**
 * Runs the rules of the storage contracts against an implementation, and names
 * the first one that it breaks. For the tests of whoever writes a store: one
 * that misses a rule fails without an error, as a lockout that forgets or a
 * token that two callers consume.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): it knows the ports only, and no test
 * framework.
 *
 * Spec v4.3.3: final service. Each method takes a closure that opens the store
 * and gives back the broken rule, or null. The last rule of each needs
 * processes that call the store at once: they are forked, and each opens the
 * store for itself, so the closure makes a new connection every time.
 *
 * Preconditions: a store for tests, where it writes under random names; what a
 * ReplayGuard remembers stays there for 30 days. $wait lets so many seconds
 * pass: it sleeps, or moves the clock of the store, which is $clock then. With
 * $processes at 2 or more it needs ext-pcntl and ext-posix, and says so as a
 * broken rule without them; 1 leaves that rule out, for a store that serves one
 * process. To see no call lost is no proof that the store is atomic.
 *
 * Thread-safety: immutable; one call at a time.
 *
 * Side effects: writes to the store, waits, forks.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Integration\InMemoryCounterStore;
 * use KaririCode\Authenticator\Integration\StoreRules;
 * use Psr\Clock\ClockInterface;
 *
 * $clock = new class implements ClockInterface {
 *     public int $second = 1_800_000_000;
 *
 *     public function now(): DateTimeImmutable
 *     {
 *         return new DateTimeImmutable('@' . $this->second);
 *     }
 * };
 * $wait = static function (int $seconds) use ($clock): void {
 *     $clock->second += $seconds;
 * };
 * $rules = new StoreRules($clock, $wait, processes: 1);   // new StoreRules() for a store that processes share
 *
 * assert($rules->brokenByCounters(static fn () => new InMemoryCounterStore($clock)) === null);
 * ```
 *
 * References: ADR-018; CWE-362; CWE-367.
 *
 * @see https://cwe.mitre.org/data/definitions/367.html
 *
 * @api
 */
final readonly class StoreRules
{
    /** More than 30 days, after which Memcached reads a lifetime as a date. */
    private const int LONG_SECONDS = 2_592_300;

    /** How often each process calls the store, one call after the other. */
    private const int ROUNDS = 50;

    /** @var \Closure(int): mixed */
    private \Closure $wait;

    /** @param (\Closure(int): mixed)|null $wait */
    public function __construct(
        private ?ClockInterface $clock = null,
        ?\Closure $wait = null,
        private int $processes = 4,
    ) {
        $this->wait = $wait ?? sleep(...);
    }

    /** @param \Closure(): CounterStore $open */
    public function brokenByCounters(\Closure $open): ?string
    {
        $key = self::name();

        return self::firstBroken($this->counters($open(), $key)) ?? $this->atOnce(
            rule: 'two processes that increment a key at once both count',
            work: static function () use ($open, $key): int {
                $store = $open();
                $last = 0;

                for ($round = 0; $round < self::ROUNDS; ++$round) {
                    $last = $store->increment(key: $key . '.shared', by: 1, ttlSeconds: 60);
                }

                return $last;
            },
            isKept: fn(array $last): bool => in_array(needle: self::ROUNDS * $this->processes, haystack: $last, strict: true),
        );
    }

    /** @param \Closure(): ReplayGuard $open */
    public function brokenByReplayGuard(\Closure $open): ?string
    {
        $jti = self::name();

        return self::firstBroken($this->identifiers($open(), $jti)) ?? $this->atOnce(
            rule: 'of the processes that present an identifier at once one is accepted',
            work: static function () use ($open, $jti): int {
                $guard = $open();

                return \count(array_filter(range(1, self::ROUNDS), static fn(int $round): bool => $guard->consume($jti . '.shared.' . $round, 60)));
            },
            isKept: static fn(array $accepted): bool => array_sum($accepted) === self::ROUNDS,
        );
    }

    /** @param \Closure(): OpaqueTokenStorage $open */
    public function brokenByTokens(\Closure $open): ?string
    {
        $name = self::name();
        $hash = static fn(string $token): string => hash('sha256', $name . $token);
        $storage = $open();
        $broken = self::firstBroken($this->tokens(storage: $storage, hash: $hash, subject: $name));

        for ($round = 1; $broken === null && $round <= self::ROUNDS; ++$round) {
            $storage->store(tokenHash: $hash('shared' . $round), identity: self::identity($name), expiresAt: $this->in(60));
        }

        return $broken ?? $this->atOnce(
            rule: 'of the processes that consume a token at once one gets its identity',
            work: static function () use ($open, $hash): int {
                $storage = $open();

                return \count(array_filter(range(1, self::ROUNDS), static fn(int $round): bool => $storage->consume($hash('shared' . $round)) !== null));
            },
            isKept: static fn(array $consumed): bool => array_sum($consumed) === self::ROUNDS,
        );
    }

    /** @return iterable<string, bool> each rule, and whether the store keeps it */
    private function counters(CounterStore $store, string $key): iterable
    {
        $add = static fn(string $name, int $by, int $ttl): int => $store->increment(key: $key . $name, by: $by, ttlSeconds: $ttl);
        $put = static function (string $name, int $value, int $ttl) use ($store, $key): void {
            $store->put(key: $key . $name, value: $value, ttlSeconds: $ttl);
        };
        $get = static fn(string $name): int => $store->get($key . $name);
        $names = self::similar();

        yield 'a key that is missing reads 0' => $get('') === 0;
        yield 'increment() adds and answers the new value' => [$add('', 2, 60), $add('', 3, 60), $get('')] === [2, 5, 5];
        yield 'increment() by a negative number goes below zero' => [$add('', -6, 60), $add('', 4, 60)] === [-1, 3];
        $put('', 9, 60);
        yield 'put() replaces the value' => [$get(''), $add('', 1, 60)] === [9, 10];
        $store->delete($key);
        yield 'delete() removes the key' => [$get(''), $add('', 1, 60)] === [0, 1];
        array_map(static fn(string $name, int $value) => $put($name, $value, 60), $names, array_keys($names));
        yield 'every byte of a key counts' => array_map($get, $names) === array_keys($names);
        $put('.long', 7, self::LONG_SECONDS);
        $add('.longer', 7, 100 * 366 * 86_400);
        yield 'a lifetime can be longer than 30 days' => [$get('.long'), $get('.longer')] === [7, 7];
        array_map(static fn(string $name) => $store->delete($key . $name), ['', '.long', '.longer', ...$names]);
        $add('.short', 1, 2);
        $add('.renewed', 1, 3);
        $put('.put', 1, 3);
        ($this->wait)(1);
        yield 'a key lives until its lifetime ends' => $get('.short') === 1;
        $add('.renewed', 1, 4);
        $put('.put', 5, 4);
        ($this->wait)(3);
        yield 'a key is gone when its lifetime ends' => [$get('.short'), $add('.short', 1, 1)] === [0, 1];
        yield 'increment() and put() begin the lifetime again' => [$get('.renewed'), $get('.put')] === [2, 5];
    }

    /** @return iterable<string, bool> */
    private function identifiers(ReplayGuard $guard, string $jti): iterable
    {
        yield 'an identifier is accepted once' => [$guard->consume($jti, 60), $guard->consume($jti, 60), $guard->consume($jti, 60)] === [true, false, false];
        $names = self::similar();
        yield 'every byte of an identifier counts' => \count(array_filter($names, static fn(string $name): bool => $guard->consume($jti . $name, 60))) === \count($names);
        yield 'a lifetime can be longer than 30 days' => [$guard->consume($jti . '.long', self::LONG_SECONDS), $guard->consume($jti . '.long', self::LONG_SECONDS)] === [true, false];
        $guard->consume($jti . '.alive', 2);
        $guard->consume($jti . '.ended', 2);
        ($this->wait)(1);
        yield 'an identifier is remembered until its lifetime ends' => !$guard->consume($jti . '.alive', 2);
        ($this->wait)(2);
        yield 'an identifier is forgotten when its lifetime ends' => $guard->consume($jti . '.ended', 1);
    }

    /**
     * @param \Closure(string): string $hash
     *
     * @return iterable<string, bool>
     */
    private function tokens(OpaqueTokenStorage $storage, \Closure $hash, string $subject): iterable
    {
        $identity = self::identity($subject);
        $other = self::identity($subject . '.other');
        $store = function (string $token, int $seconds, ?Identity $of = null) use ($storage, $hash, $identity): void {
            $storage->store(tokenHash: $hash($token), identity: $of ?? $identity, expiresAt: $this->in($seconds));
        };

        yield 'a token that is missing gives no identity' => $storage->find($hash('missing')) === null && $storage->consume($hash('missing')) === null;
        $store('a', 60);
        yield 'find() gives the identity as it was stored' => self::content($storage->find($hash('a'))) === self::content($identity);
        $first = self::content($storage->consume($hash('a')));
        yield 'consume() gives the identity once' => [$first, $storage->consume($hash('a')), $storage->find($hash('a'))] === [self::content($identity), null, null];
        $store('a', 60);
        $store('b', self::LONG_SECONDS);
        $store('c', 60);
        $store('d', 60, $other);
        yield 'a lifetime can be longer than 30 days' => $storage->find($hash('b')) !== null;
        $storage->delete($hash('a'));
        yield 'delete() removes one token' => $storage->find($hash('a')) === null && $storage->find($hash('c')) !== null;
        $storage->deleteAll($subject);
        yield 'deleteAll() removes every token of its subject, and no other' => [$storage->find($hash('b')), $storage->find($hash('c')), $storage->find($hash('d'))?->subject] === [null, null, $other->subject];
        $store('short', 2);
        $store('extended', 2);
        $storage->extend($hash('extended'), $this->in(60));
        $storage->extend($hash('never stored'), $this->in(60));
        $storage->extend($hash('a'), $this->in(60));
        ($this->wait)(1);
        yield 'a token lives until it expires' => $storage->find($hash('short')) !== null;
        ($this->wait)(2);
        yield 'a token is gone when it expires' => $storage->find($hash('short')) === null && $storage->consume($hash('short')) === null;
        yield 'extend() moves the expiry of a live token' => $storage->find($hash('extended')) !== null;
        $storage->extend($hash('short'), $this->in(60));
        yield 'extend() brings no token back' => array_filter(array_map(static fn(string $token): ?Identity => $storage->find($hash($token)), ['short', 'a', 'never stored'])) === [];
    }

    /** @param iterable<string, bool> $rules */
    private static function firstBroken(iterable $rules): ?string
    {
        foreach ($rules as $rule => $isKept) {
            if (!$isKept) {
                return $rule;
            }
        }

        return null;
    }

    /**
     * Runs $work in every process at once, and hands what each one answered to $isKept.
     *
     * @param \Closure(): int            $work
     * @param \Closure(list<int>): bool $isKept
     */
    private function atOnce(string $rule, \Closure $work, \Closure $isKept): ?string
    {
        if ($this->processes < 2) {
            return null;
        }

        if (!\function_exists('pcntl_fork') || !\function_exists('posix_kill')) {
            return $rule . ': not seen, because that needs ext-pcntl and ext-posix';
        }

        $children = [];
        $answers = [];

        for ($process = 0; $process < $this->processes; ++$process) {
            $children[] = self::fork($work);
        }

        $children = array_filter($children); // one that did not start answers nothing, and the rule is not seen kept

        foreach ($children as [$child]) {
            fwrite($child, "go\n");
        }

        foreach ($children as [$child, $id]) {
            $answers[] = (int) fgets($child);
            pcntl_waitpid($id, $status);
        }

        return $isKept($answers) ? null : $rule;
    }

    /**
     * The child waits for a line, writes its answer, and is killed, so nothing of the parent runs or closes twice.
     *
     * @param \Closure(): int $work
     *
     * @return array{resource, int}|null what the child writes to, and its process
     */
    private static function fork(\Closure $work): ?array
    {
        $pair = stream_socket_pair(STREAM_PF_UNIX, STREAM_SOCK_STREAM, 0);

        if ($pair === false) {
            return null;
        }

        [$parent, $child] = $pair;
        $id = pcntl_fork();

        if ($id === 0) {
            try {
                fgets($child);
                fwrite($child, $work() . "\n");
            } finally {
                posix_kill(posix_getpid(), SIGKILL);
            }
        }

        return [$parent, $id];
    }

    /**
     * Ends of a name that a collation, a limit of length or a trim would take for one.
     *
     * @return list<string>
     */
    private static function similar(): array
    {
        $long = str_repeat('x', 300);

        return ['a', 'A', 'á', 'a ', $long . '1', $long . '2'];
    }

    /** @return list<mixed> */
    private static function content(?Identity $identity): array
    {
        return [$identity?->subject, $identity?->scheme, $identity?->roles, $identity?->scopes, $identity?->claims];
    }

    private static function name(): string
    {
        return 'rules.' . bin2hex(random_bytes(8));
    }

    private static function identity(string $subject): Identity
    {
        return new Identity(subject: $subject, scheme: AuthenticationScheme::Password, roles: ['admin'], scopes: ['read', 'write'], claims: ['name' => 'Ana Ç 🌵', 'session_start' => 1_800_000_000]);
    }

    private function in(int $seconds): \DateTimeImmutable
    {
        return ($this->clock?->now() ?? new \DateTimeImmutable())->modify("+{$seconds} seconds");
    }
}
