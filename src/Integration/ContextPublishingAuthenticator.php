<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Integration;

use KaririCode\Authenticator\Contract\Authenticator;
use KaririCode\Authenticator\Core\Result\AuthenticationResult;
use KaririCode\Contract\Context\ContextStorage;
use KaririCode\Contract\Security\Identity;

/**
 * Publishes the caller's identity in the request context, where every
 * component reads it by contract instead of by request attribute.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): works for HTTP, gRPC, WebSocket and
 * CLI alike, because it decorates the Authenticator rather than an adapter.
 * Spec v4.3.3 §12: request context lives behind kariricode/contract's
 * ContextStorage, one context per request, coroutine or fiber.
 *
 * Preconditions: the ContextStorage is the one of the current request,
 * coroutine or fiber, and the runtime calls clear() when the request ends.
 *
 * Thread-safety: immutable decorator; isolation between concurrent calls is
 * the ContextStorage implementation's job.
 *
 * Side effects: stores the result's identity — the anonymous identity when
 * authentication failed — under `Security\Identity::class`, replacing the
 * slot.
 *
 * Example:
 *
 *     $authenticator = new ContextPublishingAuthenticator($pipeline, $context);
 *     $authenticator->authenticate($request);
 *     $identity = $context->find(\KaririCode\Contract\Security\Identity::class); // authorization, guards
 *
 * References: ADR-009; kariricode/contract 2.11.0 ADR-005 (ContextStorage);
 * Spec v4.3.3 §12.
 *
 * @see https://opentelemetry.io/docs/specs/otel/context/
 *
 * @api
 */
final readonly class ContextPublishingAuthenticator implements Authenticator
{
    public function __construct(
        private Authenticator $inner,
        private ContextStorage $context,
    ) {}

    #[\Override]
    public function authenticate(mixed $source): AuthenticationResult
    {
        $result = $this->inner->authenticate($source);
        $this->context->store(Identity::class, $result->identity);

        return $result;
    }
}
