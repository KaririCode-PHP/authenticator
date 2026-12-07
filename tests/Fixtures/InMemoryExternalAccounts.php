<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixtures;

use KaririCode\Authenticator\Contract\ExternalAccounts;
use KaririCode\Authenticator\ValueObject\ExternalIdentity;
use KaririCode\Authenticator\ValueObject\UserAccount;

/** Links keyed by provider and external id; register() opens the account it was given, or refuses. */
final class InMemoryExternalAccounts implements ExternalAccounts
{
    /** @var list<ExternalIdentity> */
    public array $registered = [];

    /**
     * @param array<string, UserAccount> $links keyed by "provider|externalId"
     */
    public function __construct(
        public array $links = [],
        private readonly ?UserAccount $opens = null,
    ) {}

    #[\Override]
    public function find(ExternalIdentity $identity): ?UserAccount
    {
        return $this->links[$identity->provider . '|' . $identity->externalId] ?? null;
    }

    #[\Override]
    public function register(ExternalIdentity $identity): ?UserAccount
    {
        $this->registered[] = $identity;
        if ($this->opens !== null) {
            $this->links[$identity->provider . '|' . $identity->externalId] = $this->opens;
        }

        return $this->opens;
    }
}
