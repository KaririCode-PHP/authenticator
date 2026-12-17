<?php

declare(strict_types=1);

/*
 * The workload of the lane authenticator-jwt, for kcode perf:cachegrind
 * (Specification 4.8.1 §13.4, E-078): an API validates the bearer token of
 * every request it serves, so JwtValidator::validate() is on the request
 * path. Devkit passes the number of passes in $argv[1] and counts the
 * instructions of one steady pass. A pass validates 100 HS256 access tokens,
 * issued once for 100 subjects under a clock that does not move; it reads the
 * subject of every result (E-094), and a run whose count differs from the
 * expected one fails (ADR-014).
 */

use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Core\Token\HmacJwtSigner;
use KaririCode\Authenticator\Core\Token\JwtIssuer;
use KaririCode\Authenticator\Enum\TokenType;
use Psr\Clock\ClockInterface;

require dirname(__DIR__, 2) . '/vendor/autoload.php';

// The cycle collector runs when its root buffer fills, at sizes unrelated to the
// validator, and would move a count from one run to the next (§13.4).
gc_disable();

const LANE_TOKENS = 100;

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
$validator = $issuer->validator(TokenType::Jwt);
$subjects = [];
$tokens = [];
for ($index = 0; $index < LANE_TOKENS; ++$index) {
    $subjects[] = sprintf('user-%04d', $index);
    $tokens[] = new BearerToken($issuer->issue(TokenType::Jwt, $subjects[$index], ['roles' => ['reader']], 900)->value);
}

$valid = 0;
for ($pass = 0; $pass < $passes; ++$pass) {
    foreach ($tokens as $index => $token) {
        $result = $validator->validate($token);
        if ($result->valid && ($result->claims['sub'] ?? null) === $subjects[$index]) {
            ++$valid;
        }
    }
}

if ($valid !== $passes * LANE_TOKENS) {
    fwrite(STDERR, sprintf("The lane validated %d of %d tokens.\n", $valid, $passes * LANE_TOKENS));
    exit(1);
}
