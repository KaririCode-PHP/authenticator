<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Observability;

use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\Observability\AuthenticationMetrics;
use KaririCode\Authenticator\Core\Result\AuthenticationResult;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\FailureReason;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class AuthenticationMetricsTest extends TestCase
{
    #[Test]
    public function countsOutcomesBySchemeAndReason(): void
    {
        $metrics = new AuthenticationMetrics();

        $metrics->observe(AuthenticationResult::success(new Identity('u', AuthenticationScheme::Bearer), AuthenticationScheme::Bearer), 0.002);
        $metrics->observe(AuthenticationResult::failure(FailureReason::Expired, '', AuthenticationScheme::Bearer), 0.001);
        $metrics->observe(AuthenticationResult::failure(FailureReason::MissingCredential), 0.001);
        $metrics->observe(AuthenticationResult::failure(FailureReason::Expired, '', AuthenticationScheme::Bearer), 0.001);

        self::assertSame(4, $metrics->attempts);
        self::assertSame(1, $metrics->succeeded);
        self::assertSame(3, $metrics->failed);
        self::assertSame(['expired' => 2, 'missing_credential' => 1], $metrics->failuresByReason);
        self::assertSame(['Bearer' => 3, 'none' => 1], $metrics->attemptsByScheme);
        self::assertEqualsWithDelta(0.005, $metrics->totalDurationSeconds, 1e-9);
    }

    #[Test]
    public function countersAreReadOnlyFromOutside(): void
    {
        $metrics = new AuthenticationMetrics();

        $this->expectException(\Error::class);

        $metrics->attempts = 10; // @phpstan-ignore-line asymmetric visibility (private set)
    }
}
