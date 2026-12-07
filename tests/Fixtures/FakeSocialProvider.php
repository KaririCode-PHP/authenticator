<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixtures;

use KaririCode\Authenticator\Contract\SocialProvider;
use KaririCode\Authenticator\ValueObject\ExternalIdentity;

/** An identity provider that answers every code the same way, with the requests recorded. */
final class FakeSocialProvider implements SocialProvider
{
    /** @var list<array{string, string, list<string>}> */
    public array $requests = [];

    /** @var list<array{string, string}> */
    public array $exchanges = [];

    public function __construct(
        private readonly string $name,
        private readonly ExternalIdentity|\Throwable $answer,
    ) {}

    #[\Override]
    public function name(): string
    {
        return $this->name;
    }

    #[\Override]
    public function authorizationUrl(string $state, string $codeChallenge, array $scopes): string
    {
        $this->requests[] = [$state, $codeChallenge, $scopes];

        return 'https://idp.example/authorize?' . http_build_query(['state' => $state, 'code_challenge' => $codeChallenge]);
    }

    #[\Override]
    public function exchange(#[\SensitiveParameter] string $code, #[\SensitiveParameter] string $codeVerifier): ExternalIdentity
    {
        $this->exchanges[] = [$code, $codeVerifier];
        if ($this->answer instanceof \Throwable) {
            throw $this->answer;
        }

        return $this->answer;
    }
}
