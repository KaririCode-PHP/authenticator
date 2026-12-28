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
 * ```php
 * use KaririCode\Authenticator\Contract\AuthenticationObserver;
 * use KaririCode\Authenticator\Contract\Authenticator;
 * use KaririCode\Authenticator\Core\Observability\ObservedAuthenticator;
 * use KaririCode\Authenticator\Core\Result\AuthenticationResult;
 * use KaririCode\Authenticator\Enum\FailureReason;
 *
 * $log = new class () implements AuthenticationObserver {
 *     public array $lines = [];
 *
 *     public function observe(AuthenticationResult $result, float $durationSeconds): void
 *     {
 *         $this->lines[] = $result->reason?->value ?? 'ok';
 *     }
 * };
 * $expired = new class () implements Authenticator {
 *     public function authenticate(mixed $source): AuthenticationResult
 *     {
 *         return AuthenticationResult::failure(FailureReason::Expired);
 *     }
 * };
 *
 * (new ObservedAuthenticator($expired, $log))->authenticate('request');
 *
 * assert($log->lines === ['expired']);
 * ```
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
