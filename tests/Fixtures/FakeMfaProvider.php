<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixtures;

use KaririCode\Authenticator\Contract\MfaProvider;
use KaririCode\Authenticator\Enum\MfaMethod;

/** A second factor that accepts one fixed code, with every call recorded. */
final class FakeMfaProvider implements MfaProvider
{
    /** @var list<string> */
    public array $challenged = [];

    /** @var list<array{string, string}> */
    public array $verified = [];

    /**
     * @param list<string> $enrolled
     */
    public function __construct(
        private readonly MfaMethod $method,
        private readonly array $enrolled = [],
        private readonly string $code = '123456',
        private readonly ?\Closure $onVerify = null,
    ) {}

    #[\Override]
    public function method(): MfaMethod
    {
        return $this->method;
    }

    #[\Override]
    public function isEnrolled(string $subject): bool
    {
        return in_array($subject, $this->enrolled, true);
    }

    #[\Override]
    public function challenge(string $subject): void
    {
        $this->challenged[] = $subject;
    }

    #[\Override]
    public function verify(string $subject, #[\SensitiveParameter] string $code): bool
    {
        $this->verified[] = [$subject, $code];
        if ($this->onVerify !== null) {
            ($this->onVerify)();
        }

        return $code === $this->code;
    }
}
