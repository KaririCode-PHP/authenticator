<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\ValueObject;

use KaririCode\Authenticator\Exception\InvalidPolicyException;

/**
 * How many failed logins lock an account and for how long.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): validated at construction;
 * the lock length is a pure function of the failure count.
 *
 * Spec v4.3.3: Value Object (`final readonly`). From the threshold on, each
 * failure locks for base^(failures − threshold) seconds, capped; failures
 * are forgotten after a window without new ones.
 *
 * Preconditions: threshold >= 1, base >= 2, cap >= 60 s, window >= 60 s.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\ValueObject\LockoutPolicy;
 *
 * $policy = new LockoutPolicy(threshold: 5);
 *
 * assert($policy->lockSeconds(4) === 0);
 * assert($policy->lockSeconds(5) === 1);
 * assert($policy->lockSeconds(8) === 8);   // doubles with every further failure
 * ```
 *
 * References: ADR-012; NIST SP 800-63B-4 §3.2.2 (rate limiting).
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#throttle
 *
 * @api
 */
final readonly class LockoutPolicy
{
    public function __construct(
        public int $threshold = 5,
        public int $base = 2,
        public int $maxLockSeconds = 3600,
        public int $windowSeconds = 86400,
    ) {
        self::atLeast(parameter: 'threshold', value: $threshold, minimum: 1);
        self::atLeast(parameter: 'base', value: $base, minimum: 2);
        self::atLeast(parameter: 'maximum lock (s)', value: $maxLockSeconds, minimum: 60);
        self::atLeast(parameter: 'window (s)', value: $windowSeconds, minimum: 60);
    }

    /** Seconds of lock after $failures consecutive failures; 0 below the threshold. */
    public function lockSeconds(int $failures): int
    {
        if ($failures < $this->threshold) {
            return 0;
        }

        $seconds = 1;
        for ($step = $this->threshold; $step < $failures && $seconds < $this->maxLockSeconds; ++$step) {
            $seconds *= $this->base;
        }

        return min($seconds, $this->maxLockSeconds);
    }

    private static function atLeast(string $parameter, int $value, int $minimum): void
    {
        if ($value < $minimum) {
            throw InvalidPolicyException::belowMinimum(policy: 'LockoutPolicy', setting: $parameter, minimum: $minimum);
        }
    }
}
