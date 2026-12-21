<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Security;

use KaririCode\Authenticator\Core\Security\ClientNetwork;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class ClientNetworkTest extends TestCase
{
    #[DataProvider('addresses')]
    #[Test]
    public function anAddressCountsByTheNetworkOfOneHost(string $ipAddress, string $network): void
    {
        self::assertSame($network, ClientNetwork::of($ipAddress));
    }

    /** @return iterable<string, array{string, string}> */
    public static function addresses(): iterable
    {
        yield 'IPv4' => ['203.0.113.7', '203.0.113.7'];
        yield 'IPv6' => ['2001:db8:1:2:aaaa:bbbb:cccc:dddd', '2001:db8:1:2::/64'];
        yield 'IPv6 in capitals and in full' => ['2001:0DB8:0001:0002:0000:0000:0000:0001', '2001:db8:1:2::/64'];
        yield 'IPv4-mapped' => ['::ffff:203.0.113.7', '203.0.113.7'];
        yield 'loopback' => ['::1', '::/64'];
        yield 'no address' => ['unix:/run/app.sock', 'unix:/run/app.sock'];
        yield 'empty' => ['', ''];
    }
}
