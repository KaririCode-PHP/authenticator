<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Validator;

use KaririCode\Authenticator\Core\Validator\JwtValidationPolicy;
use KaririCode\Authenticator\Exception\EmptyAlgorithmAllowlistException;
use KaririCode\Authenticator\Exception\InvalidClockSkewException;
use KaririCode\Authenticator\Exception\UnsupportedSigningAlgorithmException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class JwtValidationPolicyTest extends TestCase
{
    #[Test]
    public function secureDefaults(): void
    {
        $policy = new JwtValidationPolicy();

        self::assertSame(['RS256'], $policy->allowedAlgorithms);
        self::assertTrue($policy->requireExpiration);
        self::assertSame(30, $policy->clockSkew);
        self::assertSame([], $policy->audiences);
    }

    #[Test]
    public function rejectsEmptyAllowlist(): void
    {
        $this->expectExceptionCode(EmptyAlgorithmAllowlistException::CODE);

        new JwtValidationPolicy(allowedAlgorithms: []);
    }

    #[DataProvider('unsupportedAlgorithms')]
    #[Test]
    public function rejectsUnsupportedAlgorithms(string $algorithm): void
    {
        $this->expectExceptionCode(UnsupportedSigningAlgorithmException::CODE);

        new JwtValidationPolicy(allowedAlgorithms: ['RS256', $algorithm]);
    }

    /** @return iterable<string, array{string}> */
    public static function unsupportedAlgorithms(): iterable
    {
        yield 'none' => ['none'];
        yield 'lowercase' => ['hs256'];
        yield 'PS256 (not implemented)' => ['PS256'];
    }

    #[DataProvider('clockSkews')]
    #[Test]
    public function clockSkewBounds(int $skew, bool $valid): void
    {
        if (!$valid) {
            $this->expectExceptionCode(InvalidClockSkewException::CODE);
        }

        self::assertSame($skew, (new JwtValidationPolicy(clockSkew: $skew))->clockSkew);
    }

    /** @return iterable<string, array{int, bool}> */
    public static function clockSkews(): iterable
    {
        yield 'zero' => [0, true];
        yield 'five minutes' => [300, true];
        yield 'negative' => [-1, false];
        yield 'too large' => [301, false];
    }

    #[Test]
    public function typeMatchingFollowsRfc7515(): void
    {
        $policy = new JwtValidationPolicy(tokenType: 'at+jwt');

        self::assertTrue($policy->acceptsType('at+jwt'));
        self::assertTrue($policy->acceptsType('application/AT+JWT'));
        self::assertFalse($policy->acceptsType('JWT'));
        self::assertFalse($policy->acceptsType(null));
        self::assertTrue((new JwtValidationPolicy())->acceptsType(null));
    }
}
