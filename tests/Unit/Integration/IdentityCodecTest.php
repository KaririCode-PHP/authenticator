<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Integration;

use KaririCode\Authenticator\Core\Identity\Identity;
use KaririCode\Authenticator\Enum\AuthenticationScheme;
use KaririCode\Authenticator\Integration\IdentityCodec;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class IdentityCodecTest extends TestCase
{
    #[Test]
    public function identityReadsBackUnchanged(): void
    {
        $identity = new Identity(
            'u-42',
            AuthenticationScheme::Password,
            ['admin', 'editor'],
            ['read', 'write'],
            ['tid' => 't-1', 'auth_time' => 1_800_000_000, 'profile' => ['site' => 'https://example.com/a', 'name' => 'Ana Ç']],
        );

        $json = IdentityCodec::encode($identity);
        $decoded = IdentityCodec::decode($json);

        self::assertStringContainsString('"site":"https://example.com/a"', $json);
        self::assertStringContainsString('"name":"Ana Ç"', $json);
        self::assertNotNull($decoded);
        self::assertSame('u-42', $decoded->subject);
        self::assertSame(AuthenticationScheme::Password, $decoded->scheme);
        self::assertSame(['admin', 'editor'], $decoded->roles);
        self::assertSame(['read', 'write'], $decoded->scopes);
        self::assertSame($identity->claims, $decoded->claims);
    }

    #[Test]
    public function emptyClaimsEncodeAsAnObject(): void
    {
        $json = IdentityCodec::encode(new Identity('u-1', AuthenticationScheme::Bearer));

        self::assertSame('{"sub":"u-1","scheme":"Bearer","roles":[],"scopes":[],"claims":{}}', $json);
        self::assertSame([], IdentityCodec::decode($json)?->claims);
    }

    #[Test]
    public function valueJsonCannotHoldFailsLoudly(): void
    {
        $this->expectException(\JsonException::class);

        IdentityCodec::encode(new Identity('u-1', AuthenticationScheme::Bearer, claims: ['name' => "\xB1\x31"]));
    }

    #[DataProvider('unreadable')]
    #[Test]
    public function anythingButAWholeIdentityReadsAsNull(mixed $stored): void
    {
        self::assertNull(IdentityCodec::decode($stored));
    }

    /**
     * @return iterable<string, array{mixed}>
     */
    public static function unreadable(): iterable
    {
        $valid = ['sub' => 'u-1', 'scheme' => 'Bearer', 'roles' => ['admin'], 'scopes' => ['read'], 'claims' => ['tid' => 't-1']];
        $with = static fn(array $changes): string => json_encode(array_replace($valid, $changes), JSON_THROW_ON_ERROR);
        $without = static fn(string $field): string => json_encode(array_diff_key($valid, [$field => true]), JSON_THROW_ON_ERROR);

        yield 'a store miss' => [false];
        yield 'null' => [null];
        yield 'not text' => [42];
        yield 'not json' => ['{"sub":'];
        yield 'a json string' => ['"u-1"'];
        yield 'no subject' => [$without('sub')];
        yield 'an empty subject' => [$with(['sub' => ''])];
        yield 'a numeric subject' => [$with(['sub' => 42])];
        yield 'no scheme' => [$without('scheme')];
        yield 'an unknown scheme' => [$with(['scheme' => 'Telepathy'])];
        yield 'a numeric scheme' => [$with(['scheme' => 1])];
        yield 'no roles' => [$without('roles')];
        yield 'roles as an object' => [$with(['roles' => ['first' => 'admin']])];
        yield 'a numeric role' => [$with(['roles' => ['admin', 7]])];
        yield 'scopes as text' => [$with(['scopes' => 'read'])];
        yield 'a nested scope' => [$with(['scopes' => [['read']]])];
        yield 'no claims' => [$without('claims')];
        yield 'claims as text' => [$with(['claims' => 'tid'])];
        yield 'claims as a list' => [$with(['claims' => ['t-1']])];
        yield 'a numeric claim name' => ['{"sub":"u-1","scheme":"Bearer","roles":[],"scopes":[],"claims":{"tid":"t-1","7":"x"}}'];
    }
}
