<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Observability;

use KaririCode\Authenticator\Contract\AuthenticationObserver;
use KaririCode\Authenticator\Contract\Authenticator;
use KaririCode\Authenticator\Core\Observability\ObservedAuthenticator;
use KaririCode\Authenticator\Core\Result\AuthenticationResult;
use KaririCode\Authenticator\Enum\FailureReason;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class ObservedAuthenticatorTest extends TestCase
{
    #[Test]
    public function everyObserverSeesTheResultAndADuration(): void
    {
        $result = AuthenticationResult::failure(FailureReason::Expired);
        $first = $this->recorder();
        $second = $this->recorder();

        $returned = (new ObservedAuthenticator($this->fixed($result), $first, $second))->authenticate('source');

        self::assertSame($result, $returned);
        self::assertSame([$result], $first->results);
        self::assertSame([$result], $second->results);
        self::assertGreaterThanOrEqual(0.0, $first->durations[0]);
        self::assertLessThan(1.0, $first->durations[0], 'durations are seconds, not nanoseconds');
    }

    #[Test]
    public function observerFailureDoesNotChangeTheOutcome(): void
    {
        $result = AuthenticationResult::failure(FailureReason::InvalidSignature);
        $throwing = new class implements AuthenticationObserver {
            public function observe(AuthenticationResult $result, float $durationSeconds): void
            {
                throw new \RuntimeException('metrics backend down');
            }
        };
        $after = $this->recorder();

        $returned = (new ObservedAuthenticator($this->fixed($result), $throwing, $after))->authenticate('source');

        self::assertSame($result, $returned);
        self::assertFalse($returned->authenticated);
        self::assertCount(1, $after->results);
    }

    private function fixed(AuthenticationResult $result): Authenticator
    {
        return new class ($result) implements Authenticator {
            public function __construct(private readonly AuthenticationResult $result) {}

            public function authenticate(mixed $source): AuthenticationResult
            {
                return $this->result;
            }
        };
    }

    /** @return AuthenticationObserver&object{results: list<AuthenticationResult>, durations: list<float>} */
    private function recorder(): AuthenticationObserver
    {
        return new class implements AuthenticationObserver {
            /** @var list<AuthenticationResult> */
            public array $results = [];

            /** @var list<float> */
            public array $durations = [];

            public function observe(AuthenticationResult $result, float $durationSeconds): void
            {
                $this->results[] = $result;
                $this->durations[] = $durationSeconds;
            }
        };
    }
}
