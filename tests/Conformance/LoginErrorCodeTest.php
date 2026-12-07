<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Conformance;

use KaririCode\Authenticator\Exception\AccountLockedException;
use KaririCode\Authenticator\Exception\AuthenticatorException;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Exception\LoginFailedException;
use KaririCode\Authenticator\Exception\MfaFailedException;
use KaririCode\Authenticator\Exception\MfaRequiredException;
use KaririCode\Authenticator\Exception\PasswordPolicyViolationException;
use KaririCode\Authenticator\Exception\RateLimitExceededException;
use KaririCode\Authenticator\Exception\SessionExpiredException;
use KaririCode\Authenticator\Exception\TokenExpiredException;
use KaririCode\Authenticator\Exception\TokenRevokedException;
use KaririCode\Contract\Exception\Configuration;
use KaririCode\Contract\Exception\ContainerFailure;
use KaririCode\Contract\Exception\NotFound;
use KaririCode\Contract\Exception\Protocol;
use KaririCode\Contract\Exception\Runtime;
use KaririCode\Contract\Exception\Validation;
use PHPUnit\Framework\TestCase;

/**
 * The login layer's codes (ADR-012): AU 8800–8899, ten codes per exception,
 * the codes ADR-010 moved from 7010–7109 shifted by 1790; 8880–8889 belong
 * to ConfigurationException.
 */
final class LoginErrorCodeTest extends TestCase
{
    /** Each login exception and the first code of its block. */
    private const array BLOCKS = [
        LoginFailedException::class => 8800,
        AccountLockedException::class => 8810,
        TokenExpiredException::class => 8820,
        TokenRevokedException::class => 8830,
        SessionExpiredException::class => 8840,
        MfaRequiredException::class => 8850,
        MfaFailedException::class => 8860,
        RateLimitExceededException::class => 8870,
        PasswordPolicyViolationException::class => 8890,
    ];

    public function testEachExceptionKeepsItsCodesInsideItsBlock(): void
    {
        foreach (self::BLOCKS as $class => $first) {
            $codes = (new \ReflectionClass($class))->getConstants();

            self::assertNotSame([], $codes, $class);
            self::assertSame(array_values($codes), array_values(array_unique($codes)), $class);
            foreach ($codes as $name => $code) {
                self::assertIsInt($code, "{$class}::{$name}");
                self::assertGreaterThanOrEqual($first, $code, "{$class}::{$name}");
                self::assertLessThanOrEqual($first + 9, $code, "{$class}::{$name}");
            }
        }
    }

    public function testFactoriesUseTheirDeclaredCodes(): void
    {
        $previous = new \LogicException('store down');
        $cases = [
            [LoginFailedException::INVALID_CREDENTIALS, LoginFailedException::invalidCredentials()],
            [LoginFailedException::PROVIDER_REJECTED, LoginFailedException::providerRejected('password')],
            [LoginFailedException::ACCOUNT_NOT_FOUND, LoginFailedException::accountNotFound()],
            [LoginFailedException::CONTEXT_EXPIRED, LoginFailedException::contextExpired()],
            [LoginFailedException::REFRESH_SUBJECT_MISMATCH, LoginFailedException::refreshSubjectMismatch()],
            [LoginFailedException::PROVIDER_FAILED, LoginFailedException::providerFailed('password', $previous)],
            [AccountLockedException::TEMPORARILY, AccountLockedException::temporarily(new \DateTimeImmutable('@1800000000'))],
            [AccountLockedException::PERMANENTLY, AccountLockedException::permanently()],
            [TokenExpiredException::ACCESS_TOKEN, TokenExpiredException::accessToken()],
            [TokenExpiredException::OPAQUE_TOKEN, TokenExpiredException::opaqueToken()],
            [TokenExpiredException::REFRESH_TOKEN, TokenExpiredException::refreshToken()],
            [TokenRevokedException::BY_USER, TokenRevokedException::byUser()],
            [TokenRevokedException::BY_ADMINISTRATOR, TokenRevokedException::byAdministrator()],
            [TokenRevokedException::ON_REVOCATION_LIST, TokenRevokedException::onRevocationList()],
            [TokenRevokedException::BY_REVOKE_ALL, TokenRevokedException::byRevokeAll()],
            [TokenRevokedException::REFRESH_REUSE, TokenRevokedException::refreshReuse()],
            [SessionExpiredException::IDLE, SessionExpiredException::idle()],
            [SessionExpiredException::ABSOLUTE, SessionExpiredException::absolute()],
            [MfaRequiredException::CHALLENGE, MfaRequiredException::challenge('challenge')],
            [MfaFailedException::INVALID_CODE, MfaFailedException::invalidCode()],
            [MfaFailedException::CODE_EXPIRED, MfaFailedException::codeExpired()],
            [MfaFailedException::TOO_MANY_ATTEMPTS, MfaFailedException::tooManyAttempts()],
            [MfaFailedException::BACKUP_CODES_EXHAUSTED, MfaFailedException::backupCodesExhausted()],
            [MfaFailedException::NOT_ENROLLED, MfaFailedException::notEnrolled()],
            [RateLimitExceededException::LOGIN, RateLimitExceededException::login(30)],
            [RateLimitExceededException::MFA, RateLimitExceededException::mfa(30)],
            [PasswordPolicyViolationException::VIOLATIONS, PasswordPolicyViolationException::violations(['too short'])],
            [PasswordPolicyViolationException::BREACHED, PasswordPolicyViolationException::breached()],
            [PasswordPolicyViolationException::BREACH_CHECK_UNAVAILABLE, PasswordPolicyViolationException::breachCheckUnavailable($previous)],
        ];

        $declared = 0;
        foreach (array_keys(self::BLOCKS) as $class) {
            $declared += count((new \ReflectionClass($class))->getConstants());
        }

        self::assertCount($declared, $cases, 'every code has a factory case');
        foreach ($cases as [$code, $exception]) {
            self::assertSame($code, $exception->getCode());
            self::assertInstanceOf(AuthenticatorException::class, $exception);
        }
    }

    public function testCodesAreUniqueAcrossBothLayers(): void
    {
        $codes = array_values((new \ReflectionClass(ConfigurationException::class))->getConstants());
        foreach (array_keys(self::BLOCKS) as $class) {
            $codes = [...$codes, ...array_values((new \ReflectionClass($class))->getConstants())];
        }

        self::assertSame($codes, array_values(array_unique($codes)));
    }

    public function testOnlyThePolicyViolationJoinsAContractFamily(): void
    {
        $families = [Validation::class, NotFound::class, Configuration::class, Protocol::class, ContainerFailure::class, Runtime::class];

        foreach (array_keys(self::BLOCKS) as $class) {
            $joined = array_values(array_filter($families, static fn(string $family): bool => is_a($class, $family, true)));

            // No kariricode/contract family maps to 401, 423 or 429 (ADR-009):
            // the login failures belong to the root only.
            self::assertSame($class === PasswordPolicyViolationException::class ? [Validation::class] : [], $joined, $class);
        }
    }
}
