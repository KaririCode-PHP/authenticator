<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Security;

/**
 * The unit a client address is throttled by: an IPv4 address, or the /64 of
 * an IPv6 one.
 *
 * ARFA 1.3 P1 (Immutable State Transformation): a pure function.
 *
 * Spec v4.3.3: final class with one static function and no state. A /64 is
 * what a network hands to one host (RFC 4291 §2.5.1), which can take any of
 * its 2^64 addresses: a limiter keyed by the whole address never fills. An
 * IPv4-mapped address (::ffff:203.0.113.7) counts as its IPv4 address.
 *
 * Preconditions: none; text that is no address is returned as given.
 *
 * Thread-safety: stateless.
 *
 * Side effects: none.
 *
 * Example:
 *
 *     ClientNetwork::of('2001:db8:1:2:aaaa::1'); // "2001:db8:1:2::/64"
 *     ClientNetwork::of('203.0.113.7');          // "203.0.113.7"
 *
 * References: ADR-016; RFC 4291 §2.5.1, §2.5.5.2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc4291#section-2.5.1
 *
 * @internal
 */
final class ClientNetwork
{
    private const string IPV4_MAPPED_PREFIX = "\0\0\0\0\0\0\0\0\0\0\xff\xff";

    public static function of(string $ipAddress): string
    {
        $packed = filter_var($ipAddress, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) === false ? false : inet_pton($ipAddress);
        if ($packed === false) {
            return $ipAddress;
        }

        return str_starts_with($packed, self::IPV4_MAPPED_PREFIX)
            ? (string) inet_ntop(substr($packed, 12))
            : (string) inet_ntop(substr($packed, 0, 8) . str_repeat("\0", 8)) . '/64';
    }
}
