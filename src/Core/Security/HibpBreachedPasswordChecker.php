<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Security;

use KaririCode\Authenticator\Contract\BreachedPasswordChecker;
use KaririCode\Authenticator\Exception\BreachCheckUnavailableException;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestFactoryInterface;
use Psr\SimpleCache\CacheInterface;

/**
 * Looks a password up in Have I Been Pwned's Pwned Passwords corpus without
 * sending it: only the first five hex digits of its SHA-1 leave the process.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): the HTTP call goes through PSR-18 and
 * PSR-17, an optional PSR-16 cache keeps each range for a day.
 *
 * Spec v4.3.3: final adapter. Padding is requested, so the response size
 * does not reveal the range; padded entries (count 0) are not breaches. A
 * failed call, a status other than 200 or a body that is no range (a captive
 * portal, a proxy's page) refuses the password (8892) and is not cached: the
 * policy fails closed.
 *
 * Preconditions: a PSR-18 client and a PSR-17 request factory (suggested:
 * psr/http-client, psr/http-factory); SHA-1 is the API's lookup key, never a
 * stored hash.
 *
 * Thread-safety: immutable; the client and the cache must allow concurrent
 * use.
 *
 * Side effects: one HTTPS request per range missing from the cache.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Security\HibpBreachedPasswordChecker;
 * use Nyholm\Psr7\Factory\Psr17Factory;
 * use Nyholm\Psr7\Response;
 * use Psr\Http\Client\ClientInterface;
 * use Psr\Http\Message\RequestInterface;
 * use Psr\Http\Message\ResponseInterface;
 *
 * $client = new class () implements ClientInterface {   // any PSR-18 client in production
 *     public function sendRequest(RequestInterface $request): ResponseInterface
 *     {
 *         $suffix = substr(strtoupper(sha1('P@ssw0rd')), 5);
 *
 *         return new Response(200, [], "{$suffix}:52000\r\n");
 *     }
 * };
 * $checker = new HibpBreachedPasswordChecker($client, new Psr17Factory());
 *
 * assert($checker->isBreached('P@ssw0rd'));
 * ```
 *
 * References: ADR-012, ADR-016; NIST SP 800-63B-4 §3.1.1.2; Have I Been Pwned API v3
 * (Pwned Passwords, padding).
 *
 * @see https://haveibeenpwned.com/API/v3#PwnedPasswords
 *
 * @api
 */
final readonly class HibpBreachedPasswordChecker implements BreachedPasswordChecker
{
    private const string RANGE_URL = 'https://api.pwnedpasswords.com/range/';
    private const int CACHE_SECONDS = 86400;

    public function __construct(
        private ClientInterface $client,
        private RequestFactoryInterface $requests,
        private ?CacheInterface $cache = null,
    ) {}

    #[\Override]
    public function isBreached(#[\SensitiveParameter] string $password): bool
    {
        $hash = strtoupper(sha1($password));
        $suffix = substr($hash, 5);

        foreach (explode("\n", $this->range(substr($hash, 0, 5))) as $line) {
            $entry = explode(':', trim($line));
            if (hash_equals($suffix, strtoupper($entry[0])) && (int) ($entry[1] ?? '0') > 0) {
                return true;
            }
        }

        return false;
    }

    private function range(string $prefix): string
    {
        $key = 'hibp.range.' . $prefix;
        $cached = self::text($this->cache?->get($key));
        if ($cached !== null && self::isRange($cached)) {
            return $cached;
        }

        $body = $this->fetch($prefix);
        $this->cache?->set(key: $key, value: $body, ttl: self::CACHE_SECONDS);

        return $body;
    }

    private function fetch(string $prefix): string
    {
        $request = $this->requests->createRequest('GET', self::RANGE_URL . $prefix)
            ->withHeader('Add-Padding', 'true')
            ->withHeader('User-Agent', 'kariricode-authenticator');

        try {
            $response = $this->client->sendRequest($request);
        } catch (ClientExceptionInterface $failure) {
            throw BreachCheckUnavailableException::checkerFailed($failure);
        }

        if ($response->getStatusCode() !== 200) {
            throw BreachCheckUnavailableException::checkerFailed();
        }

        $body = (string) $response->getBody();

        return self::isRange($body) ? $body : throw BreachCheckUnavailableException::checkerFailed();
    }

    /** Whether the text is a range: a padded one has hundreds of entries, so an empty body is no answer. */
    private static function isRange(string $body): bool
    {
        return preg_match('/\A\s*[0-9A-F]{35}:\d+\s*(?:\n|\z)/i', $body) === 1;
    }

    private static function text(mixed $value): ?string
    {
        return is_string($value) ? $value : null;
    }
}
