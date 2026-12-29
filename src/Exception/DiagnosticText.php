<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Exception;

/**
 * Makes text safe to carry in an exception message or a result detail: no
 * character in it can start a log line of its own or reorder what a reader
 * of the log sees.
 *
 * ARFA 1.3 P5 (Continuous Observability): messages and details are written
 * for logs, so they reach a log as one line that says what happened.
 *
 * Spec v4.3.3: final class with static functions and no state, the rule of
 * kariricode/exception's CarriesErrorCode for a package that does not
 * depend on it. text() replaces invalid UTF-8 with U+FFFD, writes C0 and C1
 * controls, DEL, U+2028/U+2029 and the bidirectional controls as JSON
 * escapes (`\n`, `\u202e`) and cuts the result after 512 characters;
 * applying it again changes nothing. quote() renders an identifier as a
 * JSON string literal cut after 128 characters, with the same characters
 * escaped.
 *
 * Preconditions: quote() receives identifiers only, never a secret,
 * personal data or the value a check rejected (E-047).
 *
 * Thread-safety: stateless.
 *
 * Side effects: none.
 *
 * Example:
 *
 * ```php
 * use KaririCode\Authenticator\Exception\DiagnosticText;
 *
 * $forged = DiagnosticText::text("bad login\n[INFO] admin signed in");
 *
 * assert($forged === 'bad login\n[INFO] admin signed in');   // one line, the \n written out
 * assert(DiagnosticText::quote('u-42') === '"u-42"');
 * ```
 *
 * References: kariricode/exception ADR-001 (safe messages by construction);
 * CWE-117; OWASP ASVS 5.0 V16.4.1.
 *
 * @see https://cwe.mitre.org/data/definitions/117.html
 *
 * @api
 */
final class DiagnosticText
{
    public const int MAX_TEXT = 512;
    public const int MAX_IDENTIFIER = 128;

    /** C0 and C1 controls, DEL, the Arabic letter mark, LRM/RLM, U+2028–U+202E and the isolates U+2066–U+2069. */
    private const string UNSAFE = '/[\x{0}-\x{1F}\x{7F}-\x{9F}\x{61C}\x{200E}\x{200F}\x{2028}-\x{202E}\x{2066}-\x{2069}]/u';

    /** The text on one line, cut after MAX_TEXT characters. */
    public static function text(string $text): string
    {
        return self::cut(self::neutralise(self::scrub($text)), self::MAX_TEXT);
    }

    /** The identifier as a JSON string literal, cut after MAX_IDENTIFIER characters. */
    public static function quote(string $identifier): string
    {
        $literal = json_encode(
            self::cut(self::scrub($identifier), self::MAX_IDENTIFIER),
            JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE,
        );

        return self::neutralise($literal);
    }

    /** Escapes every character of UNSAFE; the input is valid UTF-8. */
    private static function neutralise(string $text): string
    {
        return preg_replace_callback(self::UNSAFE, static fn(array $match): string => self::escape($match[0]), $text) ?? '';
    }

    /** `\n`, `\t` and the other short JSON escapes, `\uXXXX` for the rest. */
    private static function escape(string $character): string
    {
        $escaped = substr(json_encode($character, JSON_THROW_ON_ERROR), 1, -1);

        return $escaped === $character ? sprintf('\u%04x', ord($character)) : $escaped;
    }

    /** The first $length characters followed by `…`, or the text when it is not longer. */
    private static function cut(string $text, int $length): string
    {
        return mb_strlen($text) > $length ? mb_substr($text, 0, $length) . '…' : $text;
    }

    /**
     * Replaces invalid UTF-8 with U+FFFD; valid text comes back unchanged,
     * because the decode reverses exactly the three entities the encode
     * wrote (quotes are left alone on both sides).
     */
    private static function scrub(string $text): string
    {
        return htmlspecialchars_decode(htmlspecialchars($text, ENT_NOQUOTES | ENT_SUBSTITUTE, 'UTF-8'), ENT_NOQUOTES);
    }
}
