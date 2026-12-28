<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

use KaririCode\Contract\Exception\Configuration;

/**
 * A token, session or password policy built with settings that contradict
 * each other or their bounds.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): raised when the policy is
 * built.
 * Spec v4.3.3 and Specification 4.8.1 §8.4: one final class per failure, one
 * named constructor per rule (ADR-015).
 * The policy, the setting and its bounds are `$subject`, `$setting`,
 * `$minimum` and `$maximum`.
 * Family Configuration; code 8881 (`CODE`).
 *
 * Preconditions: none.
 *
 * Thread-safety: immutable once built.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Exception\InvalidPolicyException;
 * use KaririCode\Authenticator\ValueObject\TokenPolicy;
 *
 * try {
 *     new TokenPolicy(accessSeconds: 0);
 * } catch (InvalidPolicyException $refused) {
 *     assert($refused->getCode() === 8881);
 *     assert($refused->subject === 'TokenPolicy' && $refused->setting === 'lifetimes');
 * }
 * assert(isset($refused));
 * ```
 *
 * References: ADR-012, ADR-014, ADR-015; NIST SP 800-63B-4.
 *
 * @see https://pages.nist.gov/800-63-4/sp800-63b/session/
 *
 * @api
 */
final class InvalidPolicyException extends ConfigurationException implements Configuration
{
    public const int CODE = 8881;

    /** The class or policy whose setting breaks its rule; empty when the rule names none. */
    public private(set) string $subject = '';

    /** The setting that breaks its rule. */
    public private(set) string $setting = '';

    /** The least value the setting accepts, when its rule is a bound. */
    public private(set) ?int $minimum = null;

    /** The greatest value the setting accepts, when its rule is a range. */
    public private(set) ?int $maximum = null;

    /** The claim a token policy may not copy, for reservedClaim(). */
    public private(set) ?string $claim = null;

    private function __construct(string $message)
    {
        parent::__construct($message, self::CODE);
    }

    public static function outsideRange(string $policy, string $setting, int $minimum, int $maximum): self
    {
        $invalid = self::policy($policy, sprintf('the %s must be between %d and %d', $setting, $minimum, $maximum));
        $invalid->setting = $setting;
        $invalid->minimum = $minimum;
        $invalid->maximum = $maximum;

        return $invalid;
    }

    public static function belowMinimum(string $policy, string $setting, int $minimum): self
    {
        $invalid = self::policy($policy, sprintf('the %s must be at least %d', $setting, $minimum));
        $invalid->setting = $setting;
        $invalid->minimum = $minimum;

        return $invalid;
    }

    public static function tokenLifetimesOutOfOrder(int $maximum): self
    {
        $invalid = self::policy('TokenPolicy', sprintf('the lifetimes need 1 <= access < refresh <= %d seconds', $maximum));
        $invalid->setting = 'lifetimes';
        $invalid->maximum = $maximum;

        return $invalid;
    }

    public static function sessionTimeoutsOutOfOrder(int $maximum): self
    {
        $invalid = self::policy('SessionPolicy', sprintf('the timeouts need 60 <= idle <= absolute <= %d seconds', $maximum));
        $invalid->setting = 'timeouts';
        $invalid->maximum = $maximum;

        return $invalid;
    }

    public static function passwordLengthsOutOfOrder(): self
    {
        return self::policy('PasswordPolicy', 'the minimum length must not exceed the maximum length');
    }

    public static function reservedClaim(string $claim): self
    {
        $invalid = self::policy('TokenPolicy', 'a claim the issuer sets cannot be copied');
        $invalid->claim = $claim;

        return $invalid;
    }

    public static function breachCheckerRequired(): self
    {
        return self::policy('PasswordPolicyEnforcer', 'the policy checks breached passwords, so a BreachedPasswordChecker is required');
    }

    /** A policy that breaks a rule this class states. */
    private static function policy(string $policy, string $rule): self
    {
        $invalid = new self(sprintf('%s: %s', $policy, $rule));
        $invalid->subject = $policy;

        return $invalid;
    }
}
