<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Core\Security;

use KaririCode\Authenticator\Core\Security\HibpBreachedPasswordChecker;
use KaririCode\Authenticator\Exception\BreachCheckUnavailableException;
use KaririCode\Authenticator\Tests\Fixture\ArrayCache;
use Nyholm\Psr7\Factory\Psr17Factory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Group;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Psr\Http\Client\ClientExceptionInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

final class HibpBreachedPasswordCheckerTest extends TestCase
{
    /** SHA-1 of "password": 5BAA6 1E4C9B93F3F0682250B6CF8331B7EE68FD8. */
    private const string SUFFIX = '1E4C9B93F3F0682250B6CF8331B7EE68FD8';

    /** @var list<RequestInterface> */
    private array $requests = [];

    #[Test]
    public function onlyTheFirstFiveHexDigitsLeaveTheProcess(): void
    {
        $this->checker(self::body('0018A45C4D1DEF81644B54AB7F969B88D65:1'))->isBreached('password');

        self::assertCount(1, $this->requests);
        $request = $this->requests[0];
        self::assertSame('GET', $request->getMethod());
        self::assertSame('https://api.pwnedpasswords.com/range/5BAA6', (string) $request->getUri());
        self::assertSame('true', $request->getHeaderLine('Add-Padding'));
        self::assertSame('kariricode-authenticator', $request->getHeaderLine('User-Agent'));
    }

    #[Test]
    public function passwordInTheRangeIsBreached(): void
    {
        self::assertTrue($this->checker(self::body('0018A45C4D1DEF81644B54AB7F969B88D65:1', self::SUFFIX . ':3861493'))->isBreached('password'));
        self::assertTrue($this->checker(self::body(strtolower(self::SUFFIX) . ':2'))->isBreached('password'), 'suffixes compare without case');
        self::assertTrue($this->checker('  ' . self::SUFFIX . ':2  ')->isBreached('password'), 'lines are trimmed');
    }

    #[Test]
    public function paddingAndOtherSuffixesAreNotBreaches(): void
    {
        self::assertFalse($this->checker(self::body(self::SUFFIX . ':0'))->isBreached('password'), 'a padded entry has count 0');
        self::assertFalse($this->checker(self::body('0018A45C4D1DEF81644B54AB7F969B88D65:1'))->isBreached('password'));
        self::assertFalse($this->checker(self::body('0018A45C4D1DEF81644B54AB7F969B88D65:1', self::SUFFIX))->isBreached('password'), 'a line without a count is not a breach');
        self::assertFalse($this->checker(self::body('0018A45C4D1DEF81644B54AB7F969B88D65:1', self::SUFFIX . ':many'))->isBreached('password'), 'a count that is not a number is not a breach');
    }

    #[Test]
    public function rangeIsCachedForADay(): void
    {
        $cache = new ArrayCache();
        $checker = $this->checker(self::body(self::SUFFIX . ':5'), $cache);

        self::assertTrue($checker->isBreached('password'));
        self::assertTrue($checker->isBreached('password'));
        self::assertCount(1, $this->requests);
        self::assertSame(self::body(self::SUFFIX . ':5'), $cache->values['hibp.range.5BAA6']);
        self::assertSame(86400, $cache->ttls['hibp.range.5BAA6']);
    }

    #[Test]
    public function cachedRangeIsUsedWithoutARequest(): void
    {
        $cache = new ArrayCache();
        $cache->values['hibp.range.5BAA6'] = self::SUFFIX . ':9';

        self::assertTrue($this->checker('', $cache)->isBreached('password'));
        self::assertSame([], $this->requests);
    }

    #[Test]
    #[Group('fail-closed')]
    public function failedCallRefusesThePassword(): void
    {
        $failure = new class ('connection refused') extends \RuntimeException implements ClientExceptionInterface {};
        $checker = new HibpBreachedPasswordChecker(self::client(static fn(): never => throw $failure), new Psr17Factory());

        try {
            $checker->isBreached('password');
            self::fail('expected the check to fail closed');
        } catch (BreachCheckUnavailableException $unavailable) {
            self::assertSame(BreachCheckUnavailableException::CODE, $unavailable->getCode());
            self::assertSame($failure, $unavailable->getPrevious());
        }
    }

    /** ADR-016: a 200 that is no range is not an answer; reading it as "not breached" would fail open. */
    #[DataProvider('bodiesThatAreNoRange')]
    #[Test]
    #[Group('fail-closed')]
    public function aBodyThatIsNoRangeRefusesThePasswordAndIsNotCached(string $body): void
    {
        $cache = new ArrayCache();

        try {
            $this->checker($body, $cache)->isBreached('password');
            self::fail('expected the check to fail closed');
        } catch (BreachCheckUnavailableException) {
            self::assertSame([], $cache->values);
        }
    }

    /** @return iterable<string, array{string}> */
    public static function bodiesThatAreNoRange(): iterable
    {
        yield 'empty' => [''];
        yield 'captive portal' => ['<html><body>Sign in to the network</body></html>'];
        yield 'an entry without a count' => [self::SUFFIX];
        yield 'an entry cut short' => ['0018A45C4D:1'];
        yield 'text before the entry' => ['x' . self::SUFFIX . ':1'];
        yield 'text after the count' => [self::SUFFIX . ':1</html>'];
    }

    #[Test]
    public function aCachedTextThatIsNoRangeIsFetchedAgain(): void
    {
        $cache = new ArrayCache();
        $cache->values['hibp.range.5BAA6'] = '';

        self::assertTrue($this->checker(self::body(self::SUFFIX . ':5'), $cache)->isBreached('password'));
        self::assertSame(self::body(self::SUFFIX . ':5'), $cache->values['hibp.range.5BAA6']);
    }

    #[Test]
    #[Group('fail-closed')]
    public function errorStatusRefusesThePassword(): void
    {
        $checker = new HibpBreachedPasswordChecker(
            self::client(static fn(): ResponseInterface => (new Psr17Factory())->createResponse(503)),
            new Psr17Factory(),
        );

        $this->expectExceptionCode(BreachCheckUnavailableException::CODE);

        $checker->isBreached('password');
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    private function checker(string $body, ?ArrayCache $cache = null): HibpBreachedPasswordChecker
    {
        $factory = new Psr17Factory();
        $client = self::client(function (RequestInterface $request) use ($factory, $body): ResponseInterface {
            $this->requests[] = $request;

            return $factory->createResponse(200)->withBody($factory->createStream($body));
        });

        return new HibpBreachedPasswordChecker($client, $factory, $cache);
    }

    private static function body(string ...$lines): string
    {
        return implode("\r\n", $lines) . "\r\n";
    }

    private static function client(\Closure $respond): ClientInterface
    {
        return new readonly class ($respond) implements ClientInterface {
            public function __construct(private \Closure $respond) {}

            #[\Override]
            public function sendRequest(RequestInterface $request): ResponseInterface
            {
                $response = ($this->respond)($request);
                \assert($response instanceof ResponseInterface);

                return $response;
            }
        };
    }
}
