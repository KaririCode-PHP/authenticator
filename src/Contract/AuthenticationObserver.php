<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Contract;

use KaririCode\Authenticator\Core\Result\AuthenticationResult;

/**
 * Receives the outcome of every authentication attempt for telemetry.
 *
 * ARFA 1.3 P5 (Continuous Observability): the hook through which traces,
 * metrics and structured logs are produced — typically by adapting it to
 * kariricode/observability or OpenTelemetry.
 *
 * Spec v4.3.3: Contract. Called once per attempt, after the decision is
 * made. Implementations must not throw; {@see
 * \KaririCode\Authenticator\Core\Observability\ObservedAuthenticator}
 * discards observer errors so telemetry can never change an outcome.
 * The result's `detail` may contain internal diagnostics — log it, never
 * send it to clients.
 *
 * Preconditions: observe() receives the final result and the elapsed wall
 * time in seconds (≥ 0).
 *
 * Thread-safety: called on the thread that served the attempt; an instance
 * shared across requests must be safe for that.
 *
 * Side effects: whatever the implementation emits (metrics, spans, logs); it
 * must not throw.
 *
 * Example:
 *
 *     final class LogObserver implements AuthenticationObserver
 *     {
 *         public function __construct(private LoggerInterface $log) {}
 *
 *         public function observe(AuthenticationResult $result, float $durationSeconds): void
 *         {
 *             $this->log->info('auth', ['ok' => $result->authenticated, 'reason' => $result->reason?->value]);
 *         }
 *     }
 *
 * References: ADR-006; ARFA 1.3 P5; OpenTelemetry error handling.
 *
 * @see https://opentelemetry.io/docs/specs/otel/error-handling/
 *
 * @api
 */
interface AuthenticationObserver
{
    public function observe(AuthenticationResult $result, float $durationSeconds): void;
}
