<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Security;

use KaririCode\Authenticator\Contract\BreachedPasswordChecker;
use KaririCode\Authenticator\Core\Security\PasswordPolicyEnforcer;
use KaririCode\Authenticator\Exception\BreachCheckUnavailableException;
use KaririCode\Authenticator\Exception\BreachedPasswordException;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Exception\InvalidPolicyException;
use KaririCode\Authenticator\Exception\PasswordPolicyViolationException;
use KaririCode\Authenticator\ValueObject\PasswordPolicy;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class PasswordPolicyTest extends TestCase
{
    // ── PasswordPolicy ───────────────────────────────────────────────────

    #[Test]
    public function factoriesFollowNist(): void
    {
        $single = PasswordPolicy::singleFactor();
        $second = PasswordPolicy::withSecondFactor();

        self::assertSame([15, 64, true], [$single->minimumLength, $single->maximumLength, $single->checkBreached]);
        self::assertSame([8, 64, true], [$second->minimumLength, $second->maximumLength, $second->checkBreached]);
    }

    /**
     * @return iterable<string, array{int, int, ?string}>
     */
    public static function lengths(): iterable
    {
        yield 'minimum below 8' => [7, 64, 'the minimum length must be at least 8'];
        yield 'minimum of 8' => [8, 64, null];
        yield 'maximum below 64' => [8, 63, 'the maximum length must be at least 64'];
        yield 'equal bounds' => [64, 64, null];
        yield 'minimum above maximum' => [65, 64, 'the minimum length must not exceed the maximum length'];
    }

    #[DataProvider('lengths')]
    #[Test]
    public function policyBoundsAreValidated(int $minimum, int $maximum, ?string $problem): void
    {
        if ($problem !== null) {
            $this->expectException(InvalidPolicyException::class);
            $this->expectExceptionCode(InvalidPolicyException::CODE);
            $this->expectExceptionMessage('PasswordPolicy: ' . $problem);
        }

        $policy = new PasswordPolicy($minimum, $maximum);

        self::assertSame([$minimum, $maximum], [$policy->minimumLength, $policy->maximumLength]);
    }

    // ── PasswordPolicyEnforcer ───────────────────────────────────────────

    #[Test]
    public function breachCheckWithoutACheckerIsRefused(): void
    {
        $this->expectException(ConfigurationException::class);
        $this->expectExceptionMessage('PasswordPolicyEnforcer: the policy checks breached passwords, so a BreachedPasswordChecker is required');

        new PasswordPolicyEnforcer(null);
    }

    /**
     * @return iterable<string, array{string, list<string>}>
     */
    public static function passwords(): iterable
    {
        yield 'fourteen characters' => [str_repeat('a', 14), ['at least 15 characters']];
        yield 'fifteen characters' => [str_repeat('a', 15), []];
        yield 'fifteen code points in thirty bytes' => [str_repeat('ç', 15), []];
        yield 'ten code points in twenty bytes' => [str_repeat('ç', 10), ['at least 15 characters']];
        yield 'forty code points in eighty bytes' => [str_repeat('ç', 40), []];
        yield 'sixty-four characters' => [str_repeat('a', 64), []];
        yield 'sixty-five characters' => [str_repeat('a', 65), ['at most 64 characters']];
    }

    /**
     * @param list<string> $violations
     */
    #[DataProvider('passwords')]
    #[Test]
    public function lengthsCountCodePoints(string $password, array $violations): void
    {
        $enforcer = new PasswordPolicyEnforcer(null, new PasswordPolicy(checkBreached: false));

        self::assertSame($violations, self::violations($enforcer, $password));
    }

    #[Test]
    public function theWholePasswordIsComparedWithTheContextWords(): void
    {
        $enforcer = new PasswordPolicyEnforcer(null, new PasswordPolicy(minimumLength: 8, checkBreached: false));
        $context = ['not the account name, the service name or another word tied to the account'];

        self::assertSame($context, self::violations($enforcer, 'Ana@Example.com', 'ana@example.com', 'acme'));
        self::assertSame($context, self::violations($enforcer, 'ACME-CORP', 'ana', 'acme-corp'));
        self::assertSame([], self::violations($enforcer, 'ana@example.com!', 'ana@example.com'), 'a substring is not compared');
        self::assertSame([], self::violations($enforcer, 'long enough', ''), 'an empty word is ignored');
        self::assertSame($context, self::violations($enforcer, 'ÇÃO-ACME', 'ção-acme'), 'case folds beyond ASCII');
        self::assertSame($context, self::violations($enforcer, 'ção-acme', 'ÇÃO-ACME'));
    }

    #[Test]
    public function violationsAreListedTogetherAndTheBlocklistIsNotAskedThen(): void
    {
        $enforcer = new PasswordPolicyEnforcer(self::checker(static fn(): never => self::fail('the blocklist was asked')));

        self::assertSame(['at least 15 characters', 'not the account name, the service name or another word tied to the account'], self::violations($enforcer, 'ana', 'ana'));
    }

    #[Test]
    #[Group('fail-closed')]
    public function breachedPasswordIsRefused(): void
    {
        $asked = [];
        $enforcer = new PasswordPolicyEnforcer(self::checker(static function (string $password) use (&$asked): bool {
            $asked[] = $password;

            return true;
        }));

        try {
            $enforcer->enforce('correct horse battery staple');
            self::fail('expected a violation');
        } catch (BreachedPasswordException $breached) {
            self::assertSame(['the password appears in a known data breach'], $breached->violations);
        }
        self::assertSame(['correct horse battery staple'], $asked);
    }

    #[Test]
    public function cleanPasswordPasses(): void
    {
        $enforcer = new PasswordPolicyEnforcer(self::checker(static fn(): bool => false));
        $enforcer->enforce('correct horse battery staple');

        $this->addToAssertionCount(1);
    }

    #[Test]
    #[Group('fail-closed')]
    public function blocklistOutageRefusesThePassword(): void
    {
        $enforcer = new PasswordPolicyEnforcer(self::checker(static fn(): never => throw BreachCheckUnavailableException::checkerFailed()));

        $this->expectExceptionCode(BreachCheckUnavailableException::CODE);

        $enforcer->enforce('correct horse battery staple');
    }

    #[Test]
    public function blocklistIsSkippedWhenThePolicySaysSo(): void
    {
        $enforcer = new PasswordPolicyEnforcer(
            self::checker(static fn(): never => self::fail('the blocklist was asked')),
            new PasswordPolicy(checkBreached: false),
        );
        $enforcer->enforce('correct horse battery staple');

        $this->addToAssertionCount(1);
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    /**
     * @return list<string>
     */
    private static function violations(PasswordPolicyEnforcer $enforcer, string $password, string ...$context): array
    {
        try {
            $enforcer->enforce($password, ...$context);

            return [];
        } catch (PasswordPolicyViolationException $violation) {
            self::assertSame(PasswordPolicyViolationException::CODE, $violation->getCode());

            return $violation->violations;
        }
    }

    private static function checker(\Closure $answer): BreachedPasswordChecker
    {
        return new readonly class ($answer) implements BreachedPasswordChecker {
            public function __construct(private \Closure $answer) {}

            #[\Override]
            public function isBreached(#[\SensitiveParameter] string $password): bool
            {
                $breached = ($this->answer)($password);
                \assert(\is_bool($breached));

                return $breached;
            }
        };
    }
}
