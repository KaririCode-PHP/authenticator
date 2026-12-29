<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Observability;

use KaririCode\Authenticator\Contract\AuthenticationObserver;
use KaririCode\Authenticator\Contract\Authenticator;
use KaririCode\Authenticator\Core\Result\AuthenticationResult;

/**
 * Times every authentication attempt and reports it to observers.
 *
 * ARFA 1.3 P5 (Continuous Observability): the measurement point for
 * traces, metrics and structured logs, added by decoration so the
 * pipeline itself stays free of telemetry code.
 *
 * Spec v4.3.3: Stateless service (`final readonly`) — a decorator. The
 * result is decided before observers run and is returned unchanged.
 * Observer throwables are discarded: telemetry must not change the
 * outcome of the operation it measures (OpenTelemetry error-handling
 * principle). This does not fail open — nothing an observer does can
 * authenticate a request.
 *
 * Preconditions: observers must not throw; their errors are discarded.
 *
 * Thread-safety: immutable.
 *
 * Side effects: notifies every observer once per attempt.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\AuthenticationPipeline;
 * use KaririCode\Authenticator\Core\Extractor\HttpCredentialExtractor;
 * use KaririCode\Authenticator\Core\Identity\ClaimsIdentityProvider;
 * use KaririCode\Authenticator\Core\Observability\AuthenticationMetrics;
 * use KaririCode\Authenticator\Core\Observability\ObservedAuthenticator;
 * use KaririCode\Authenticator\Core\Validator\ApiKeyValidator;
 * use Nyholm\Psr7\ServerRequest;
 *
 * $pipeline = new AuthenticationPipeline(
 *     new HttpCredentialExtractor(),
 *     ApiKeyValidator::fromPlaintext(['billing' => 'sk_test_orders_1']),
 *     new ClaimsIdentityProvider(),
 * );
 * $metrics = new AuthenticationMetrics();
 * $authenticator = new ObservedAuthenticator($pipeline, $metrics);
 *
 * $authenticator->authenticate(new ServerRequest('GET', '/invoices'));
 *
 * assert($metrics->failuresByReason === ['missing_credential' => 1]);
 * ```
 *
 * References: ADR-006; OpenTelemetry error handling.
 *
 * @see https://opentelemetry.io/docs/specs/otel/error-handling/
 *
 * @api
 */
final readonly class ObservedAuthenticator implements Authenticator
{
    /** @var list<AuthenticationObserver> */
    private array $observers;

    public function __construct(
        private Authenticator $inner,
        AuthenticationObserver ...$observers,
    ) {
        $this->observers = array_values($observers);
    }

    #[\Override]
    public function authenticate(mixed $source): AuthenticationResult
    {
        $started = hrtime(true);
        $result = $this->inner->authenticate($source);
        $durationSeconds = ((float) hrtime(true) - (float) $started) / 1e9;

        foreach ($this->observers as $observer) {
            try {
                $observer->observe($result, $durationSeconds);
            } catch (\Throwable) {
                // Telemetry failures never change the authentication outcome.
            }
        }

        return $result;
    }
}
