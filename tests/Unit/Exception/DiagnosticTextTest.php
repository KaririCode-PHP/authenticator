<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Unit\Exception;

use KaririCode\Authenticator\Core\Result\AuthenticationResult;
use KaririCode\Authenticator\Core\Result\ValidationResult;
use KaririCode\Authenticator\Enum\FailureReason;
use KaririCode\Authenticator\Exception\AuthenticationException;
use KaririCode\Authenticator\Exception\DiagnosticText;
use KaririCode\Authenticator\Exception\ProviderNotRegisteredException;
use KaririCode\Authenticator\Exception\ReplayDetectedException;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

final class DiagnosticTextTest extends TestCase
{
    /** @return iterable<string, array{string, string}> text, as it reaches a log */
    public static function unsafeCharacters(): iterable
    {
        yield 'line feed' => ["a\nb", 'a\nb'];
        yield 'carriage return' => ["a\rb", 'a\rb'];
        yield 'tab' => ["a\tb", 'a\tb'];
        yield 'NUL' => ["a\x00b", 'a\u0000b'];
        yield 'escape' => ["a\x1Bb", 'a\u001bb'];
        yield 'unit separator' => ["a\x1Fb", 'a\u001fb'];
        yield 'DEL' => ["a\x7Fb", 'a\u007fb'];
        yield 'C1 first' => ["a\u{80}b", 'a\u0080b'];
        yield 'next line' => ["a\u{85}b", 'a\u0085b'];
        yield 'C1 last' => ["a\u{9F}b", 'a\u009fb'];
        yield 'arabic letter mark' => ["a\u{61C}b", 'a\u061cb'];
        yield 'left-to-right mark' => ["a\u{200E}b", 'a\u200eb'];
        yield 'right-to-left mark' => ["a\u{200F}b", 'a\u200fb'];
        yield 'line separator' => ["a\u{2028}b", 'a\u2028b'];
        yield 'paragraph separator' => ["a\u{2029}b", 'a\u2029b'];
        yield 'left-to-right embedding' => ["a\u{202A}b", 'a\u202ab'];
        yield 'right-to-left override' => ["a\u{202E}b", 'a\u202eb'];
        yield 'left-to-right isolate' => ["a\u{2066}b", 'a\u2066b'];
        yield 'pop directional isolate' => ["a\u{2069}b", 'a\u2069b'];
        yield 'invalid UTF-8' => ["a\xC3\x28b", "a\u{FFFD}(b"];
        yield 'a forged log line' => ["x\n[2026-12-07] login.succeeded admin", 'x\n[2026-12-07] login.succeeded admin'];
    }

    #[DataProvider('unsafeCharacters')]
    #[Test]
    public function textKeepsEveryCharacterThatCouldForgeALogLineOnItsLine(string $text, string $expected): void
    {
        self::assertSame($expected, DiagnosticText::text($text));
    }

    /** @return iterable<string, array{string}> */
    public static function safeText(): iterable
    {
        yield 'plain' => ['Unknown, expired or revoked opaque token'];
        yield 'class names keep their backslashes' => ['KaririCode\\Authenticator\\Core\\SocialLogin'];
        yield 'quotes, slashes and section signs' => ['"a" / \'b\' (RFC 8725 §3.11)'];
        yield 'accented letters' => ['Configuração inválida: ação'];
        yield 'emoji and CJK' => ['日本語 ✓ 😀'];
        yield 'ellipsis and dashes' => ['a…b – c — d'];
    }

    #[DataProvider('safeText')]
    #[Test]
    public function safeTextIsLeftAlone(string $text): void
    {
        self::assertSame($text, DiagnosticText::text($text));
    }

    #[Test]
    public function textIsCutAfterItsLimitOnceItIsEscaped(): void
    {
        $limit = str_repeat('é', DiagnosticText::MAX_TEXT);
        $escaped = DiagnosticText::text(str_repeat("\n", 100));

        self::assertSame(512, DiagnosticText::MAX_TEXT);
        self::assertSame($limit, DiagnosticText::text($limit));
        self::assertSame($limit . '…', DiagnosticText::text($limit . 'é'));
        self::assertSame(str_repeat('\n', 100), $escaped);
        self::assertSame(str_repeat('\n', 256) . '…', DiagnosticText::text(str_repeat("\n", 300)));
    }

    #[Test]
    public function textCanBeAppliedTwice(): void
    {
        $once = DiagnosticText::text(str_repeat("a\u{202E}\n", 200));

        self::assertSame($once, DiagnosticText::text($once));
        self::assertSame(DiagnosticText::MAX_TEXT + 1, mb_strlen($once));
    }

    #[Test]
    public function quoteWritesAJsonLiteralOnOneLine(): void
    {
        self::assertSame('"u-42"', DiagnosticText::quote('u-42'));
        self::assertSame('"ana@example.com/é"', DiagnosticText::quote('ana@example.com/é'));
        self::assertSame('"a\"b\\\\c"', DiagnosticText::quote('a"b\\c'));
        self::assertSame('"x\n[INFO] forged"', DiagnosticText::quote("x\n[INFO] forged"));
        self::assertSame('"a\u2028b\u202ec\u0085d\u007fe"', DiagnosticText::quote("a\u{2028}b\u{202E}c\u{85}d\x7Fe"));
        self::assertSame("\"a\u{FFFD}(b\"", DiagnosticText::quote("a\xC3\x28b"));
    }

    #[Test]
    public function quoteIsCutAfterItsLimit(): void
    {
        $limit = str_repeat('é', DiagnosticText::MAX_IDENTIFIER);

        self::assertSame(128, DiagnosticText::MAX_IDENTIFIER);
        self::assertSame('"' . $limit . '"', DiagnosticText::quote($limit));
        self::assertSame('"' . $limit . '…"', DiagnosticText::quote($limit . 'é'));
    }

    #[Test]
    public function exceptionMessagesAndResultDetailsCannotForgeALogLine(): void
    {
        $forged = "x\n[2026-12-07] login.succeeded admin";
        $safe = 'x\n[2026-12-07] login.succeeded admin';

        self::assertSame('The requested login provider is not registered', ProviderNotRegisteredException::named($forged)->getMessage());
        self::assertSame(['Token has expired', $safe], [AuthenticationException::forFailure(FailureReason::Expired, $forged)->getMessage(), AuthenticationException::forFailure(FailureReason::Expired, $forged)->diagnostic]);
        self::assertSame(FailureReason::ReplayDetected->clientMessage(), ReplayDetectedException::forToken($forged)->getMessage());
        self::assertSame($safe, ValidationResult::failure(FailureReason::InvalidCredentials, $forged)->detail);
        self::assertSame($safe, AuthenticationResult::failure(FailureReason::InvalidCredentials, $forged)->detail);
    }
}
