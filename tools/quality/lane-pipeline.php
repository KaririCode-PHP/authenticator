<?php

declare(strict_types=1);

/*
 * The workload of the lane authenticator-pipeline, for kcode perf:cachegrind
 * (Specification 4.8.1 §13.4, E-078): an application authenticates every
 * request it serves, so AuthenticationPipeline::authenticate() is on the
 * request path. Devkit passes the number of passes in $argv[1] and counts the
 * instructions of one steady pass. A pass authenticates 100 PSR-7 requests,
 * each with an HS256 bearer token issued once for its own subject under a
 * clock that does not move: the extractor reads the Authorization header, the
 * validator checks the token, and the identity provider resolves the subject
 * and its roles. It reads the identity of every result (E-094), and a run
 * whose count differs from the expected one fails (ADR-014).
 */

use KaririCode\Authenticator\AuthenticationPipeline;
use KaririCode\Authenticator\Core\Extractor\HttpCredentialExtractor;
use KaririCode\Authenticator\Core\Identity\ClaimsIdentityProvider;
use KaririCode\Authenticator\Core\Token\HmacJwtSigner;
use KaririCode\Authenticator\Core\Token\JwtIssuer;
use KaririCode\Authenticator\Enum\TokenType;
use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Clock\ClockInterface;

require dirname(__DIR__, 2) . '/vendor/autoload.php';

// The cycle collector runs when its root buffer fills, at sizes unrelated to the
// pipeline, and would move a count from one run to the next (§13.4).
gc_disable();

const LANE_REQUESTS = 100;

final readonly class LaneClock implements ClockInterface
{
    private DateTimeImmutable $instant;

    public function __construct()
    {
        $this->instant = new DateTimeImmutable('@1797465600');
    }

    public function now(): DateTimeImmutable
    {
        return $this->instant;
    }
}

$passes = (int) ($argv[1] ?? 1);

$clock = new LaneClock();
$issuer = new JwtIssuer(new HmacJwtSigner(str_repeat('k', 32)), 'https://auth.example.com', 'https://api.example.com', $clock);
$pipeline = new AuthenticationPipeline(
    extractor: new HttpCredentialExtractor(),
    validator: $issuer->validator(TokenType::Jwt),
    identityProvider: new ClaimsIdentityProvider(),
);
$factory = new Psr17Factory();
$subjects = [];
$requests = [];
for ($index = 0; $index < LANE_REQUESTS; ++$index) {
    $subjects[] = sprintf('user-%04d', $index);
    $token = $issuer->issue(TokenType::Jwt, $subjects[$index], ['roles' => ['reader']], 900)->value;
    $requests[] = $factory->createServerRequest('GET', 'https://api.example.com/orders')->withHeader('Authorization', 'Bearer ' . $token);
}

$authenticated = 0;
for ($pass = 0; $pass < $passes; ++$pass) {
    foreach ($requests as $index => $request) {
        $result = $pipeline->authenticate($request);
        if ($result->authenticated && $result->identity->claim('sub') === $subjects[$index] && $result->identity->hasRole('reader')) {
            ++$authenticated;
        }
    }
}

if ($authenticated !== $passes * LANE_REQUESTS) {
    fwrite(STDERR, sprintf("The lane authenticated %d of %d requests.\n", $authenticated, $passes * LANE_REQUESTS));
    exit(1);
}
