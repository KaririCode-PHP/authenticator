<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Extractor;

use KaririCode\Authenticator\Contract\Credential;
use KaririCode\Authenticator\Contract\CredentialExtractor;

/**
 * One extractor for several protocols: the first extractor that finds a
 * credential wins.
 *
 * ARFA 1.3 P2 (Reactive Flow Composition): chain of responsibility over
 * extractors. ARFA 1.3 P4: extractors return null for sources they do
 * not understand, so any combination is safe.
 *
 * Spec v4.3.3: Stateless service (`final readonly`). Order matters — put
 * the strongest credential source first.
 *
 * Preconditions: order matters: the first extractor that returns a
 * credential wins.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Credential\BearerToken;
 * use KaririCode\Authenticator\Core\Extractor\ChainExtractor;
 * use KaririCode\Authenticator\Core\Extractor\HandshakeCredentialExtractor;
 * use KaririCode\Authenticator\Core\Extractor\HttpCredentialExtractor;
 * use Nyholm\Psr7\ServerRequest;
 *
 * $extractor = new ChainExtractor(
 *     new HttpCredentialExtractor(),
 *     new HandshakeCredentialExtractor(),
 * );
 *
 * $handshake = ['Authorization' => 'Bearer kat_9b1d4e'];   // not a PSR-7 request
 * $credential = $extractor->extract($handshake);
 *
 * assert($credential instanceof BearerToken && $credential->token === 'kat_9b1d4e');
 * ```
 *
 * References: ADR-002.
 *
 * @see https://en.wikipedia.org/wiki/Chain-of-responsibility_pattern
 *
 * @api
 */
final readonly class ChainExtractor implements CredentialExtractor
{
    /** @var list<CredentialExtractor> */
    private array $extractors;

    public function __construct(CredentialExtractor ...$extractors)
    {
        $this->extractors = array_values($extractors);
    }

    #[\Override]
    public function extract(mixed $source): ?Credential
    {
        foreach ($this->extractors as $extractor) {
            $credential = $extractor->extract($source);
            if ($credential !== null) {
                return $credential;
            }
        }

        return null;
    }
}
