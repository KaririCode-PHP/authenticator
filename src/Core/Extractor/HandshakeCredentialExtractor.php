<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Core\Extractor;

use KaririCode\Authenticator\Contract\Credential;
use KaririCode\Authenticator\Contract\CredentialExtractor;
use KaririCode\Authenticator\Core\Credential\ApiKeyCredential;
use KaririCode\Authenticator\Core\Credential\BearerToken;
use KaririCode\Authenticator\Enum\AuthenticationScheme;

/**
 * Finds the credential in WebSocket upgrade (handshake) headers.
 *
 * ARFA 1.3 P4 (Protocol Agnosticism): the WebSocket adapter of the
 * extraction stage. The source is the header array produced by
 * kariricode/websocket's HandshakeNegotiator (names lowercased; they are
 * lowercased again here, so other producers work too).
 *
 * Spec v4.3.3: Stateless service (`final readonly`). Browsers cannot set
 * headers on the WebSocket API, so besides `authorization` (non-browser
 * clients) the token may travel as a subprotocol entry
 * `access_token.<token>` in Sec-WebSocket-Protocol. The server must then
 * select a real subprotocol in its response, never echo the token
 * (RFC 6455 §4.2.2). Order: authorization → subprotocol → x-api-key.
 *
 * Preconditions: the source is the header array of the upgrade request;
 * header names are lowercased here.
 *
 * Thread-safety: immutable.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Core\Credential\BearerToken;
 * use KaririCode\Authenticator\Core\Extractor\HandshakeCredentialExtractor;
 *
 * $credential = (new HandshakeCredentialExtractor())->extract([
 *     'Sec-WebSocket-Protocol' => 'chat.v1, access_token.kat_9b1d4e',
 * ]);
 *
 * assert($credential instanceof BearerToken && $credential->token === 'kat_9b1d4e');
 * ```
 *
 * References: ADR-002; RFC 6455 §4.1, §4.2.2.
 *
 * @see https://www.rfc-editor.org/rfc/rfc6455#section-4.1
 *
 * @api
 */
final readonly class HandshakeCredentialExtractor implements CredentialExtractor
{
    public function __construct(
        private string $tokenProtocolPrefix = 'access_token.',
    ) {}

    #[\Override]
    public function extract(mixed $source): ?Credential
    {
        if (!is_array($source)) {
            return null;
        }

        $headers = array_change_key_case($source, CASE_LOWER);

        $bearer = AuthenticationScheme::Bearer->credentialsFrom(self::header($headers, 'authorization') ?? '');
        if ($bearer !== null) {
            return new BearerToken($bearer);
        }

        $subprotocolToken = $this->subprotocolToken(self::header($headers, 'sec-websocket-protocol') ?? '');
        if ($subprotocolToken !== null) {
            return new BearerToken($subprotocolToken);
        }

        $apiKey = self::header($headers, 'x-api-key');

        return $apiKey !== null ? new ApiKeyCredential($apiKey, 'header') : null;
    }

    private function subprotocolToken(string $protocols): ?string
    {
        foreach (explode(',', $protocols) as $listed) {
            $protocol = trim($listed);
            if (strlen($protocol) > strlen($this->tokenProtocolPrefix) && str_starts_with($protocol, $this->tokenProtocolPrefix)) {
                return substr($protocol, strlen($this->tokenProtocolPrefix));
            }
        }

        return null;
    }

    /**
     * @param array<mixed> $headers
     */
    private static function header(array $headers, string $name): ?string
    {
        return isset($headers[$name]) && is_string($headers[$name]) && $headers[$name] !== '' ? $headers[$name] : null;
    }
}
