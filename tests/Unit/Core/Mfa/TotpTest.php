<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Mfa;

use KaririCode\Authenticator\Core\Mfa\Base32;
use KaririCode\Authenticator\Core\Mfa\Totp;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class TotpTest extends TestCase
{
    private const string RFC_SECRET = '12345678901234567890';

    // ── RFC 4226 and RFC 6238 vectors ────────────────────────────────────

    /**
     * @return iterable<string, array{int, string}>
     */
    public static function hotpVectors(): iterable
    {
        $codes = ['755224', '287082', '359152', '969429', '338314', '254676', '287922', '162583', '399871', '520489'];
        foreach ($codes as $counter => $code) {
            yield "counter {$counter}" => [$counter, $code];
        }
    }

    #[DataProvider('hotpVectors')]
    #[Test]
    public function hotpMatchesRfc4226AppendixD(int $counter, string $code): void
    {
        self::assertSame($code, Totp::hotp(self::RFC_SECRET, $counter));
    }

    /**
     * @return iterable<string, array{int, string}>
     */
    public static function totpVectors(): iterable
    {
        yield 'T=59' => [59, '94287082'];
        yield 'T=1111111109' => [1111111109, '07081804'];
        yield 'T=1111111111' => [1111111111, '14050471'];
        yield 'T=1234567890' => [1234567890, '89005924'];
        yield 'T=2000000000' => [2000000000, '69279037'];
        yield 'T=20000000000' => [20000000000, '65353130'];
    }

    #[DataProvider('totpVectors')]
    #[Test]
    public function totpMatchesRfc6238AppendixBForSha1(int $unixTime, string $code): void
    {
        self::assertSame($code, Totp::at(self::RFC_SECRET, $unixTime, 8));
        self::assertSame(substr($code, 2), Totp::at(self::RFC_SECRET, $unixTime), 'six digits keep the low-order digits');
    }

    // ── Window ───────────────────────────────────────────────────────────

    #[Test]
    public function matchAcceptsTheAdjacentStepsOnly(): void
    {
        $now = 1_800_000_015; // inside step 60000000
        $step = intdiv($now, 30);

        self::assertSame($step, Totp::match(self::RFC_SECRET, Totp::hotp(self::RFC_SECRET, $step), $now, 1));
        self::assertSame($step - 1, Totp::match(self::RFC_SECRET, Totp::hotp(self::RFC_SECRET, $step - 1), $now, 1));
        self::assertSame($step + 1, Totp::match(self::RFC_SECRET, Totp::hotp(self::RFC_SECRET, $step + 1), $now, 1));
        self::assertNull(Totp::match(self::RFC_SECRET, Totp::hotp(self::RFC_SECRET, $step - 2), $now, 1));
        self::assertNull(Totp::match(self::RFC_SECRET, Totp::hotp(self::RFC_SECRET, $step + 2), $now, 1));
        self::assertNull(Totp::match(self::RFC_SECRET, Totp::hotp(self::RFC_SECRET, $step - 1), $now, 0));
        self::assertNull(Totp::match(self::RFC_SECRET, '000000', $now, 1));
    }

    #[Test]
    public function widerWindowsReachFurther(): void
    {
        $now = 1_800_000_015;

        self::assertSame(intdiv($now, 30) - 3, Totp::match(self::RFC_SECRET, Totp::hotp(self::RFC_SECRET, intdiv($now, 30) - 3), $now, 3));
    }

    // ── Provisioning URI ─────────────────────────────────────────────────

    #[Test]
    public function provisioningUriFollowsTheKeyUriFormat(): void
    {
        self::assertSame(
            'otpauth://totp/Acme%20Corp:ana%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Acme%20Corp&algorithm=SHA1&digits=6&period=30',
            Totp::provisioningUri('JBSWY3DPEHPK3PXP', 'ana@example.com', 'Acme Corp'),
        );
    }

    // ── Base32 ───────────────────────────────────────────────────────────

    /**
     * @return iterable<string, array{string, string}>
     */
    public static function base32Vectors(): iterable
    {
        yield 'empty' => ['', ''];
        yield 'f' => ['f', 'MY'];
        yield 'fo' => ['fo', 'MZXQ'];
        yield 'foo' => ['foo', 'MZXW6'];
        yield 'foob' => ['foob', 'MZXW6YQ'];
        yield 'fooba' => ['fooba', 'MZXW6YTB'];
        yield 'foobar' => ['foobar', 'MZXW6YTBOI'];
    }

    #[DataProvider('base32Vectors')]
    #[Test]
    public function base32MatchesRfc4648(string $plain, string $encoded): void
    {
        self::assertSame($encoded, Base32::encode($plain));
        self::assertSame($plain, Base32::decode($encoded));
        self::assertSame($plain, Base32::decode(strtolower($encoded) . '======'), 'lower case and padding are accepted');
    }

    #[Test]
    public function base32RefusesCharactersOutsideTheAlphabet(): void
    {
        self::assertNull(Base32::decode('MZ1W'));
        self::assertNull(Base32::decode('MZ W6'));
        self::assertSame("\xff\xff\xff\xff\xff", Base32::decode('77777777'));
    }
}
