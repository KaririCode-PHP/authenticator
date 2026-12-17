<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Integration;

use KaririCode\Authenticator\Contract\Authenticator;
use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Core\Result\AuthenticationResult;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Integration\ContextPublishingAuthenticator;
use KaririCode\Authenticator\Tests\Fixture\InMemoryContextStorage;
use KaririCode\Contract\Security\Identity as SecurityIdentity;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class ContextPublishingAuthenticatorTest extends TestCase
{
    #[Test]
    public function authenticatedIdentityIsReadableByContract(): void
    {
        $identity = new Identity('user-7', AuthenticationScheme::Bearer, roles: ['admin']);
        $context = new InMemoryContextStorage();

        $result = (new ContextPublishingAuthenticator($this->returning(AuthenticationResult::success($identity)), $context))->authenticate('source');

        self::assertTrue($result->authenticated);
        self::assertSame($identity, $context->find(SecurityIdentity::class));
    }

    #[Test]
    public function failedAttemptsPublishTheAnonymousIdentityNeverNull(): void
    {
        $context = new InMemoryContextStorage();
        $context->store(SecurityIdentity::class, new Identity('stale', AuthenticationScheme::Bearer));

        (new ContextPublishingAuthenticator($this->returning(AuthenticationResult::failure(FailureReason::Expired)), $context))->authenticate('source');

        $published = $context->find(SecurityIdentity::class);
        self::assertInstanceOf(SecurityIdentity::class, $published);
        self::assertTrue($published->isAnonymous());
    }

    private function returning(AuthenticationResult $result): Authenticator
    {
        return new class ($result) implements Authenticator {
            public function __construct(private readonly AuthenticationResult $result) {}

            public function authenticate(mixed $source): AuthenticationResult
            {
                return $this->result;
            }
        };
    }
}
