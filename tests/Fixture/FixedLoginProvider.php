<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixture;

use KaririCode\Authenticator\Contract\LoginProvider;
use KaririCode\Authenticator\Core\Result\LoginResult;
use KaririCode\Authenticator\ValueObject\Credentials;

/** A login provider with one answer for everything, recording the credentials it saw; $onLogin runs during the check. */
final class FixedLoginProvider implements LoginProvider
{
    /** @var list<Credentials> */
    public array $received = [];

    public function __construct(
        private readonly string $key,
        private readonly LoginResult|\Throwable $answer,
        private readonly ?\Closure $onLogin = null,
    ) {}

    #[\Override]
    public function key(): string
    {
        return $this->key;
    }

    #[\Override]
    public function login(Credentials $credentials): LoginResult
    {
        $this->received[] = $credentials;
        if ($this->onLogin !== null) {
            ($this->onLogin)();
        }

        if ($this->answer instanceof \Throwable) {
            throw $this->answer;
        }

        return $this->answer;
    }
}
