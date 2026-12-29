<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\ValueObject;

/**
 * The facts about a login request that are not credentials: where it came
 * from and which tenant it targets.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): plain strings, filled by whatever
 * transport received the request; rate limits and the audit log read them.
 *
 * Spec v4.3.3: Value Object (`final readonly`).
 *
 * Preconditions: empty strings mean unknown.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\ValueObject\AuthenticationContext;
 *
 * $context = new AuthenticationContext(
 *     ipAddress: '203.0.113.9',
 *     userAgent: 'ShopApp/2.1',
 *     requestId: 'req-7',
 *     tenantId: 'acme',
 * );
 *
 * assert($context->tenantId === 'acme');
 * ```
 *
 * References: ADR-012; OWASP Logging Cheat Sheet (which events to record).
 *
 * @see https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
 *
 * @api
 */
final readonly class AuthenticationContext
{
    public function __construct(
        public string $ipAddress = '',
        public string $userAgent = '',
        public string $requestId = '',
        public string $tenantId = '',
    ) {}
}
