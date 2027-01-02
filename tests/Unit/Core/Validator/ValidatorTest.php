<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Validator;

use KaririCode\Authenticator\Core\Credential\ApiKeyCredential;
use KaririCode\Authenticator\Core\Credential\BasicCredential;
use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Core\Credential\ClientCertCredential;
use KaririCode\Authenticator\Core\Validator\ApiKeyValidator;
use KaririCode\Authenticator\Core\Validator\BasicValidator;
use KaririCode\Authenticator\Core\Validator\ChainValidator;
use KaririCode\Authenticator\Core\Validator\ClientCertValidator;
use KaririCode\Authenticator\Core\Validator\InMemoryReplayGuard;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Exception\ConfigurationException;
use KaririCode\Authenticator\Exception\InvalidApiKeyEntryException;
use KaririCode\Authenticator\Exception\InvalidUserEntryException;
use KaririCode\Authenticator\Tests\Fixture\FrozenClock;
use KaririCode\Authenticator\Tests\Fixture\SteppingClock;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class ValidatorTest extends TestCase
{
    // ── BasicValidator ───────────────────────────────────────────────────

    #[Test]
    public function basicValidatesCorrectCredentials(): void
    {
        $hash = password_hash('secret123', PASSWORD_BCRYPT);
        $validator = BasicValidator::fromHashMap([
            'admin' => ['hash' => $hash, 'roles' => ['admin'], 'scopes' => ['all']],
        ]);

        $result = $validator->validate(new BasicCredential('admin', 'secret123'));

        self::assertTrue($result->valid);
        self::assertSame('admin', $result->claims['sub']);
        self::assertSame(['admin'], $result->claims['roles']);
        self::assertSame(['all'], $result->claims['scopes']);
    }

    #[Test]
    #[Group('fail-closed')]
    public function basicRejectsWrongPassword(): void
    {
        $hash = password_hash('correct', PASSWORD_BCRYPT);
        $validator = BasicValidator::fromHashMap([
            'admin' => ['hash' => $hash],
        ]);

        $result = $validator->validate(new BasicCredential('admin', 'wrong'));

        self::assertFalse($result->valid);
        self::assertSame(FailureReason::InvalidCredentials, $result->reason);
    }

    #[Test]
    #[Group('fail-closed')]
    public function basicRejectsUnknownUser(): void
    {
        $validator = BasicValidator::fromHashMap([
            'admin' => ['hash' => password_hash('x', PASSWORD_BCRYPT)],
        ]);

        $result = $validator->validate(new BasicCredential('unknown', 'x'));

        self::assertFalse($result->valid);
        self::assertSame(FailureReason::InvalidCredentials, $result->reason);
    }

    #[Test]
    #[Group('fail-closed')]
    public function basicRejectsEmptyUsername(): void
    {
        $validator = BasicValidator::fromHashMap([]);

        $result = $validator->validate(new BasicCredential('', 'pass'));

        self::assertFalse($result->valid);
        self::assertSame(FailureReason::MalformedCredential, $result->reason);
    }

    #[Test]
    #[Group('fail-closed')]
    public function basicRejectsEmptyPassword(): void
    {
        $validator = BasicValidator::fromHashMap([]);

        $result = $validator->validate(new BasicCredential('user', ''));

        self::assertFalse($result->valid);
        self::assertSame(FailureReason::MalformedCredential, $result->reason);
    }

    #[Test]
    public function basicSupportsOnlyBasicCredential(): void
    {
        $validator = BasicValidator::fromHashMap([]);

        self::assertTrue($validator->supports(new BasicCredential('u', 'p')));
        self::assertFalse($validator->supports(new BearerToken('t')));
    }

    #[Test]
    public function basicCustomVerifier(): void
    {
        $validator = new BasicValidator(static function (string $user, string $pass): ?array {
            if ($user === 'svc' && $pass === 'token') {
                return ['sub' => 'service-account', 'roles' => ['service']];
            }

            return null;
        });

        self::assertTrue($validator->validate(new BasicCredential('svc', 'token'))->valid);
        self::assertFalse($validator->validate(new BasicCredential('svc', 'wrong'))->valid);
    }

    // ── ApiKeyValidator ──────────────────────────────────────────────────

    #[Test]
    public function apiKeyValidatesCorrectKey(): void
    {
        $validator = ApiKeyValidator::fromPlaintext([
            'client-a' => 'sk_live_secret123',
        ]);

        $result = $validator->validate(new ApiKeyCredential('sk_live_secret123'));

        self::assertTrue($result->valid);
        self::assertSame('client-a', $result->claims['sub']);
    }

    #[Test]
    #[Group('fail-closed')]
    public function apiKeyRejectsWrongKey(): void
    {
        $validator = ApiKeyValidator::fromPlaintext([
            'client-a' => 'sk_live_secret123',
        ]);

        $result = $validator->validate(new ApiKeyCredential('sk_live_wrong'));

        self::assertFalse($result->valid);
        self::assertSame(FailureReason::InvalidApiKey, $result->reason);
    }

    #[Test]
    public function apiKeyFromPlaintextWithRolesAndScopes(): void
    {
        $validator = ApiKeyValidator::fromPlaintext([
            'svc-billing' => [
                'key' => 'the-key-of-the-billing-service',
                'roles' => ['billing-service'],
                'scopes' => ['invoice.read', 'invoice.write'],
            ],
        ]);

        $result = $validator->validate(new ApiKeyCredential('the-key-of-the-billing-service'));

        self::assertTrue($result->valid);
        self::assertSame('svc-billing', $result->claims['sub']);
        self::assertSame(['billing-service'], $result->claims['roles']);
        self::assertSame(['invoice.read', 'invoice.write'], $result->claims['scopes']);
    }

    #[Test]
    public function apiKeyFromHashedKeys(): void
    {
        $hash = hash('sha256', 'my-secret-key');
        $validator = new ApiKeyValidator([
            'key-1' => ['hash' => $hash],
        ]);

        $result = $validator->validate(new ApiKeyCredential('my-secret-key'));

        self::assertTrue($result->valid);
    }

    #[Test]
    public function apiKeySupportsOnlyApiKeyCredential(): void
    {
        $validator = ApiKeyValidator::fromPlaintext(['x' => 'y']);

        self::assertTrue($validator->supports(new ApiKeyCredential('k')));
        self::assertFalse($validator->supports(new BearerToken('t')));
    }

    #[Test]
    public function apiKeyRotationBothKeysWork(): void
    {
        $validator = ApiKeyValidator::fromPlaintext([
            'old-key' => 'old-secret',
            'new-key' => 'new-secret',
        ]);

        self::assertTrue($validator->validate(new ApiKeyCredential('old-secret'))->valid);
        self::assertTrue($validator->validate(new ApiKeyCredential('new-secret'))->valid);
    }

    // ── ClientCertValidator ──────────────────────────────────────────────

    #[Test]
    public function certValidatesWithoutRestrictions(): void
    {
        $validator = new ClientCertValidator();

        $result = $validator->validate(new ClientCertCredential('CN=svc-a,O=Corp'));

        self::assertTrue($result->valid);
        self::assertSame('CN=svc-a,O=Corp', $result->claims['sub']);
        self::assertSame('svc-a', $result->claims['cn']);
    }

    #[Test]
    #[Group('fail-closed')]
    public function certRejectsEmptyDn(): void
    {
        $validator = new ClientCertValidator();

        $result = $validator->validate(new ClientCertCredential(''));

        self::assertFalse($result->valid);
        self::assertSame(FailureReason::CertificateRejected, $result->reason);
    }

    #[Test]
    #[Group('fail-closed')]
    public function certDnAllowlist(): void
    {
        $validator = new ClientCertValidator(
            allowedDns: ['CN=svc-a,O=Corp', 'CN=svc-b,O=Corp'],
        );

        self::assertTrue($validator->validate(new ClientCertCredential('CN=svc-a,O=Corp'))->valid);
        self::assertFalse($validator->validate(new ClientCertCredential('CN=evil,O=Hacker'))->valid);
    }

    #[Test]
    #[Group('fail-closed')]
    public function certFingerprintPinning(): void
    {
        $validator = new ClientCertValidator(
            allowedFingerprints: ['aa:bb:cc:dd'],
        );

        $good = new ClientCertCredential('CN=svc', fingerprint: 'aabbccdd');
        $bad = new ClientCertCredential('CN=svc', fingerprint: '11223344');

        self::assertTrue($validator->validate($good)->valid);
        self::assertFalse($validator->validate($bad)->valid);
    }

    /** ADR-016: the role belongs to the CN attribute, not to text that looks like one. */
    #[Test]
    #[Group('fail-closed')]
    public function certCommonNameInsideAnotherAttributeGrantsNoRole(): void
    {
        $validator = new ClientCertValidator(cnRoleMapping: ['admin' => ['roles' => ['admin'], 'scopes' => ['all']]]);

        foreach (['O=Acme\\,CN=admin', 'CN=guest,O="Acme,CN=admin"', '/CN=guest/CN=admin'] as $subjectDn) {
            $claims = $validator->validate(new ClientCertCredential($subjectDn))->claims;

            self::assertSame([[], []], [$claims['roles'] ?? [], $claims['scopes'] ?? []], $subjectDn);
        }
    }

    /** ADR-016, amendment: OpenSSL writes the organization "Acme/CN=admin" and no CN in the same way. */
    #[Test]
    #[Group('fail-closed')]
    public function certNameInTheNotationOfOpenSslGrantsNoRole(): void
    {
        $validator = new ClientCertValidator(allowedDns: ['/O=Acme/CN=admin'], cnRoleMapping: ['admin' => ['roles' => ['admin'], 'scopes' => ['all']]]);

        $result = $validator->validate(new ClientCertCredential('/O=Acme/CN=admin'));

        self::assertTrue($result->valid, 'the allowlist compares the whole name');
        self::assertSame(['', [], []], [$result->claims['cn'] ?? null, $result->claims['roles'] ?? null, $result->claims['scopes'] ?? null]);
    }

    #[Test]
    #[Group('fail-closed')]
    public function certWithoutACommonNameGrantsNoRoleEvenForAnEmptyKey(): void
    {
        $validator = new ClientCertValidator(cnRoleMapping: ['' => ['roles' => ['admin'], 'scopes' => ['all']]]);

        $claims = $validator->validate(new ClientCertCredential('O=Acme'))->claims;

        self::assertSame([[], []], [$claims['roles'] ?? null, $claims['scopes'] ?? null]);
    }

    #[Test]
    public function certCnRoleMapping(): void
    {
        $validator = new ClientCertValidator(
            cnRoleMapping: [
                'api-gateway' => ['roles' => ['gateway'], 'scopes' => ['proxy']],
            ],
        );

        $result = $validator->validate(new ClientCertCredential('CN=api-gateway,O=Corp'));

        self::assertTrue($result->valid);
        self::assertSame(['gateway'], $result->claims['roles']);
        self::assertSame(['proxy'], $result->claims['scopes']);
    }

    #[Test]
    public function certSupportsOnlyCertCredential(): void
    {
        $validator = new ClientCertValidator();

        self::assertTrue($validator->supports(new ClientCertCredential('CN=x')));
        self::assertFalse($validator->supports(new BearerToken('t')));
    }

    // ── ChainValidator ───────────────────────────────────────────────────

    #[Test]
    public function chainDelegatesToFirstSupportingValidator(): void
    {
        $apiValidator = ApiKeyValidator::fromPlaintext(['k' => 'secret']);
        $certValidator = new ClientCertValidator();
        $basicValidator = BasicValidator::fromHashMap([
            'admin' => ['hash' => password_hash('pass', PASSWORD_BCRYPT)],
        ]);

        $chain = new ChainValidator($apiValidator, $certValidator, $basicValidator);

        // API key
        self::assertTrue($chain->supports(new ApiKeyCredential('x')));
        self::assertTrue($chain->validate(new ApiKeyCredential('secret'))->valid);

        // Certificate
        self::assertTrue($chain->supports(new ClientCertCredential('CN=x')));
        self::assertTrue($chain->validate(new ClientCertCredential('CN=x'))->valid);

        // Basic
        self::assertTrue($chain->supports(new BasicCredential('admin', 'pass')));
        self::assertTrue($chain->validate(new BasicCredential('admin', 'pass'))->valid);
    }

    #[Test]
    public function chainReturnsFalseWhenNoValidatorSupports(): void
    {
        $apiValidator = ApiKeyValidator::fromPlaintext(['k' => 'secret']);
        $chain = new ChainValidator($apiValidator);

        self::assertFalse($chain->supports(new BearerToken('jwt.token.here')));
    }

    #[Test]
    #[Group('fail-closed')]
    public function chainValidateUnsupportedReturnsMalformed(): void
    {
        $chain = new ChainValidator(ApiKeyValidator::fromPlaintext(['k' => 's']));

        $result = $chain->validate(new BearerToken('a.b.c'));

        self::assertFalse($result->valid);
        self::assertSame(FailureReason::MalformedCredential, $result->reason);
        self::assertSame('No validator supports ' . BearerToken::class, $result->detail);
    }

    // ── InMemoryReplayGuard ──────────────────────────────────────────────

    #[Test]
    public function replayGuardConsumesFirstTime(): void
    {
        $guard = new InMemoryReplayGuard(new FrozenClock(1000));

        self::assertTrue($guard->consume('jti-1', 3600));
    }

    #[Test]
    #[Group('fail-closed')]
    public function replayGuardRejectsSecondConsume(): void
    {
        $guard = new InMemoryReplayGuard(new FrozenClock(1000));

        self::assertTrue($guard->consume('jti-1', 3600));
        self::assertFalse($guard->consume('jti-1', 3600));
    }

    #[Test]
    public function replayGuardDifferentJtisAreIndependent(): void
    {
        $guard = new InMemoryReplayGuard(new FrozenClock(1000));

        self::assertTrue($guard->consume('jti-1', 3600));
        self::assertTrue($guard->consume('jti-2', 3600));
    }

    #[Test]
    public function replayGuardSizeTracksActive(): void
    {
        $guard = new InMemoryReplayGuard(new FrozenClock(1000));

        $guard->consume('jti-1', 3600);
        $guard->consume('jti-2', 3600);

        self::assertSame(2, $guard->size());
    }

    // ── 4.1.0 hardening ──────────────────────────────────────────────────

    #[Test]
    #[Group('fail-closed')]
    public function certPinningFailsClosedWithoutFingerprint(): void
    {
        $validator = new ClientCertValidator(allowedFingerprints: ['aa:bb:cc:dd']);

        $result = $validator->validate(new ClientCertCredential('CN=svc'));

        self::assertSame(FailureReason::CertificateRejected, $result->reason);
    }

    #[Test]
    public function certFingerprintIgnoresCaseAndSeparators(): void
    {
        $validator = new ClientCertValidator(allowedFingerprints: ['AA:BB:CC:DD']);

        self::assertTrue($validator->validate(new ClientCertCredential('CN=svc', fingerprint: 'aa bb cc dd'))->valid);
    }

    #[Test]
    public function apiKeyConstructorRejectsMalformedHash(): void
    {
        $this->expectException(InvalidApiKeyEntryException::class);
        $this->expectExceptionCode(InvalidApiKeyEntryException::CODE);

        new ApiKeyValidator(['k' => ['hash' => 'not-a-sha256']]);
    }

    #[Test]
    public function apiKeyFromPlaintextRejectsEmptyKey(): void
    {
        $this->expectExceptionCode(InvalidApiKeyEntryException::CODE);

        ApiKeyValidator::fromPlaintext(['k' => '']);
    }

    #[Test]
    public function apiKeyAcceptsUppercaseDigestAndStringifiesNumericIds(): void
    {
        $validator = new ApiKeyValidator([123 => ['hash' => strtoupper(hash('sha256', 'secret'))]]);

        $result = $validator->validate(new ApiKeyCredential('secret'));

        self::assertTrue($result->valid);
        self::assertSame('123', $result->claims['sub']);
    }

    #[Test]
    public function basicFromHashMapRejectsEntryWithoutHash(): void
    {
        $this->expectExceptionCode(InvalidUserEntryException::CODE);

        BasicValidator::fromHashMap(['alice' => ['hash' => 'plaintext-password']]);
    }

    #[Test]
    public function basicVerifierMustReturnClaimsArray(): void
    {
        $validator = new BasicValidator(static fn(string $u, string $p): bool => true);

        self::assertSame(FailureReason::InvalidCredentials, $validator->validate(new BasicCredential('a', 'b'))->reason);
    }

    #[Test]
    public function replayGuardNeverStoresAZeroTtl(): void
    {
        $guard = new InMemoryReplayGuard(new FrozenClock(1000));

        self::assertTrue($guard->consume('edge', 0));
        self::assertFalse($guard->consume('edge', 0));
    }

    #[Test]
    #[Group('fail-closed')]
    public function replayGuardRemembersTheLongestTtlThroughACleanup(): void
    {
        $guard = new InMemoryReplayGuard(new FrozenClock(1000));
        $guard->consume('forever', PHP_INT_MAX);

        for ($i = 1; $i <= 99; ++$i) {
            $guard->consume("jti-{$i}", 60);
        }

        self::assertFalse($guard->consume('forever', PHP_INT_MAX));
    }

    #[Test]
    public function replayGuardEvictsExpiredEntriesEveryHundredCalls(): void
    {
        $clock = new SteppingClock(1000);
        $guard = new InMemoryReplayGuard($clock);
        $guard->consume('old', 1);              // call 1, expires at 1001
        $clock->advance(4000);

        for ($i = 1; $i <= 99; ++$i) {
            $guard->consume("jti-{$i}", 60);    // call 100 triggers the cleanup
        }

        self::assertSame(99, $guard->size());
        self::assertTrue($guard->consume('old', 60), 'an expired jti may be consumed again');
    }

    #[Test]
    public function replayGuardRemembersUntilTheTtlEnds(): void
    {
        $clock = new SteppingClock(1000);
        $guard = new InMemoryReplayGuard($clock);

        self::assertTrue($guard->consume('jti', 10));
        $clock->advance(9);
        self::assertFalse($guard->consume('jti', 10));
        $clock->advance(1);
        self::assertTrue($guard->consume('jti', 10));
    }

    #[Test]
    public function apiKeyDigestMustBeExactly64HexCharacters(): void
    {
        $digest = hash('sha256', 'secret');

        foreach (['x' . $digest, $digest . 'x', substr($digest, 1)] as $invalid) {
            try {
                new ApiKeyValidator(['k' => ['hash' => $invalid]]);
                self::fail("accepted {$invalid}");
            } catch (ConfigurationException $e) {
                self::assertSame(InvalidApiKeyEntryException::CODE, $e->getCode());
            }
        }
    }

    #[Test]
    public function pinningRejectionExplainsTheMissingFingerprint(): void
    {
        $result = (new ClientCertValidator(allowedFingerprints: ['aa:bb']))->validate(new ClientCertCredential('CN=svc'));

        self::assertSame('Fingerprint required by the pinning policy', $result->detail);
    }
}
