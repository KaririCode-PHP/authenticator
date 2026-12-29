<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Observability;

use KaririCode\Authenticator\Contract\AuthenticationObserver;
use KaririCode\Authenticator\Core\Result\AuthenticationResult;

/**
 * In-process counters of authentication outcomes.
 *
 * ARFA 1.3 P5 (Continuous Observability): out-of-the-box metrics —
 * attempts, successes, failures per reason, attempts per scheme and
 * latency — readable by a health endpoint or scraped into a metrics
 * backend.
 *
 * Spec v4.3.3: Entity (`public private(set)`, PHP 8.4 asymmetric
 * visibility): readable everywhere, written only by observe(). Labels
 * are the enums' backing values, so cardinality is bounded. Counters live
 * in process memory: aggregate across workers in the metrics backend.
 *
 * Preconditions: counts only what observe() receives; aggregate across
 * workers in the metrics backend.
 *
 * Thread-safety: not synchronized: one instance per process or worker.
 *
 * Side effects: observe() updates the counters.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Identity\Identity;
 * use KaririCode\Authenticator\Core\Observability\AuthenticationMetrics;
 * use KaririCode\Authenticator\Core\Result\AuthenticationResult;
 * use KaririCode\Authenticator\Enum\AuthenticationScheme;
 * use KaririCode\Authenticator\Enum\FailureReason;
 *
 * $metrics = new AuthenticationMetrics();
 *
 * $ana = new Identity('u-42', AuthenticationScheme::Bearer);
 * $metrics->observe(AuthenticationResult::success($ana, AuthenticationScheme::Bearer), 0.002);
 * $metrics->observe(AuthenticationResult::failure(FailureReason::Expired), 0.001);
 *
 * assert($metrics->attempts === 2 && $metrics->failed === 1);
 * assert($metrics->failuresByReason === ['expired' => 1]);
 * ```
 *
 * References: ADR-006; OpenTelemetry metrics semantic conventions.
 *
 * @see https://opentelemetry.io/docs/specs/semconv/general/metrics/
 *
 * @api
 */
final class AuthenticationMetrics implements AuthenticationObserver
{
    public private(set) int $attempts = 0;

    public private(set) int $succeeded = 0;

    /** @var array<string, int> FailureReason value => count */
    public private(set) array $failuresByReason = [];

    /** @var array<string, int> AuthenticationScheme value (or "none") => count */
    public private(set) array $attemptsByScheme = [];

    public private(set) float $totalDurationSeconds = 0.0;

    public int $failed {
        get => $this->attempts - $this->succeeded;
    }

    #[\Override]
    public function observe(AuthenticationResult $result, float $durationSeconds): void
    {
        ++$this->attempts;
        $this->totalDurationSeconds += $durationSeconds;

        $scheme = $result->scheme === null ? 'none' : $result->scheme->value;
        $this->attemptsByScheme[$scheme] = ($this->attemptsByScheme[$scheme] ?? 0) + 1;

        if ($result->authenticated) {
            ++$this->succeeded;

            return;
        }

        $reason = $result->reason === null ? 'unauthenticated' : $result->reason->value;
        $this->failuresByReason[$reason] = ($this->failuresByReason[$reason] ?? 0) + 1;
    }
}
