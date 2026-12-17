<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Enum;

use KaririCode\Authenticator\Enum\AuthenticationLevel;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Enum\HashAlgorithm;
use KaririCode\Authenticator\Enum\LoginStatus;
use KaririCode\Authenticator\Enum\MfaMethod;
use KaririCode\Authenticator\Enum\TokenType;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class LoginEnumTest extends TestCase
{
    // ── LoginStatus ──────────────────────────────────────────────────────

    /**
     * @return iterable<string, array{LoginStatus, bool, bool, bool}>
     */
    public static function statuses(): iterable
    {
        yield 'succeeded' => [LoginStatus::Succeeded, true, false, false];
        yield 'mfa required' => [LoginStatus::MfaRequired, false, false, true];
        yield 'failed' => [LoginStatus::Failed, false, true, false];
        yield 'account locked' => [LoginStatus::AccountLocked, false, true, false];
        yield 'rate limited' => [LoginStatus::RateLimited, false, false, false];
        yield 'provider unavailable' => [LoginStatus::ProviderUnavailable, false, false, false];
    }

    #[DataProvider('statuses')]
    #[Test]
    public function statusPredicates(LoginStatus $status, bool $success, bool $terminal, bool $action): void
    {
        self::assertSame($success, $status->isSuccess());
        self::assertSame($terminal, $status->isTerminalFailure());
        self::assertSame($action, $status->requiresAction());
    }

    // ── AuthenticationLevel ──────────────────────────────────────────────

    #[Test]
    public function levelsSatisfyThemselvesAndWeakerLevelsOnly(): void
    {
        foreach (AuthenticationLevel::cases() as $level) {
            foreach (AuthenticationLevel::cases() as $required) {
                self::assertSame($level->value >= $required->value, $level->satisfies($required), "{$level->name} vs {$required->name}");
            }
        }
        self::assertSame([0, 1, 2, 3, 4], array_map(static fn(AuthenticationLevel $level): int => $level->value, AuthenticationLevel::cases()));
    }

    // ── HashAlgorithm ────────────────────────────────────────────────────

    #[Test]
    public function algorithmIsReadFromTheHash(): void
    {
        self::assertSame(HashAlgorithm::Bcrypt, HashAlgorithm::of(password_hash('secret', PASSWORD_BCRYPT, ['cost' => 4])));
        self::assertSame(HashAlgorithm::Argon2id, HashAlgorithm::of(password_hash('secret', PASSWORD_ARGON2ID, ['memory_cost' => 1024, 'time_cost' => 1])));
        self::assertNull(HashAlgorithm::of(password_hash('secret', PASSWORD_ARGON2I, ['memory_cost' => 1024, 'time_cost' => 1])));
        self::assertNull(HashAlgorithm::of('plain text'));
    }

    // ── MfaMethod ────────────────────────────────────────────────────────

    #[Test]
    public function outOfBandMethodsNeedNoEnrollment(): void
    {
        $outOfBand = array_values(array_filter(MfaMethod::cases(), static fn(MfaMethod $method): bool => $method->isOutOfBand()));

        self::assertSame([MfaMethod::Sms, MfaMethod::Email], $outOfBand);
        foreach (MfaMethod::cases() as $method) {
            self::assertSame(!$method->isOutOfBand(), $method->requiresEnrollment(), $method->name);
        }
    }

    // ── TokenType ────────────────────────────────────────────────────────

    #[Test]
    public function purposeTokensAreSingleUseAndOnlyOpaqueTokensGoWithoutAJti(): void
    {
        $singleUse = array_values(array_filter(TokenType::cases(), static fn(TokenType $type): bool => $type->isSingleUse()));

        self::assertSame([TokenType::PasswordReset, TokenType::EmailVerification, TokenType::LoginLink], $singleUse);
        foreach (TokenType::cases() as $type) {
            self::assertSame($type !== TokenType::Opaque, $type->requiresJti(), $type->name);
        }
    }

    // ── AuthenticationScheme ─────────────────────────────────────────────

    #[Test]
    public function passwordSchemeHasNoAuthorizationPrefix(): void
    {
        self::assertNull(AuthenticationScheme::Password->authorizationPrefix());
        self::assertNull(AuthenticationScheme::Password->credentialsFrom('Password secret'));
        self::assertSame('Password', AuthenticationScheme::Password->value);
    }

    #[Test]
    public function federatedSchemeHasNoAuthorizationPrefix(): void
    {
        self::assertNull(AuthenticationScheme::Federated->authorizationPrefix());
        self::assertNull(AuthenticationScheme::Federated->credentialsFrom('Federated token'));
        self::assertSame('Federated', AuthenticationScheme::Federated->value);
    }
}
