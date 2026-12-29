<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Conformance;

use PhpParser\Node;
use PhpParser\NodeFinder;
use PhpParser\ParserFactory;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * Automated checks of ARFA 1.3 / KaririCode Specification rules on src/
 * (Spec V4.3 §13 complexity budgets, §17 documentation, §18 antipatterns,
 * §29 conformance rules). Parsed with nikic/php-parser, so the rules are
 * checked on the syntax tree, not by grepping text.
 */
final class ArfaConformanceTest extends TestCase
{
    /** Value-object/parameter-object constructors whose parameters ARE the fields (named arguments at call sites). */
    private const array PARAMETER_BUDGET_EXCEPTIONS = [
        'KaririCode\Authenticator\Core\Identity\Identity::__construct' => 5,
        'KaririCode\Authenticator\Core\Validator\JwtValidationPolicy::__construct' => 6,
        'KaririCode\Authenticator\Core\Token\JwtIssuer::__construct' => 5,             // retiredKeys last and optional (ADR-016)
        'KaririCode\Authenticator\Core\Result\LoginResult::__construct' => 5,           // private; built by its named constructors
    ];

    /** Every catch in src/ was reviewed; a new one must be reviewed and listed here. */
    private const array REVIEWED_CATCHES = [
        'KaririCode\Authenticator\AuthenticationPipeline::authenticate' => 2,          // → InternalError result (fail closed)
        'KaririCode\Authenticator\Core\Validator\JwtValidator::decodeSegment' => 1,         // → null → MalformedCredential
        'KaririCode\Authenticator\Core\Observability\ObservedAuthenticator::authenticate' => 1, // telemetry isolation, result unchanged
        'KaririCode\Authenticator\Core\Security\HibpBreachedPasswordChecker::fetch' => 1,  // transport failure → 8892, the password is refused (fail closed)
        'KaririCode\Authenticator\Core\LoginOrchestrator::verify' => 1,             // provider failure → ProviderUnavailable, cause attached (fail closed)
        'KaririCode\Authenticator\Core\SocialLogin::exchange' => 1,                 // adapter failure → 8805, the login is refused (fail closed)
        'KaririCode\Authenticator\Event\EventSink::emit' => 1,                      // listener isolation, outcome unchanged
    ];

    /** @var array<string, array<Node\Stmt>>|null */
    private static ?array $trees = null;

    /** @return iterable<string, array{string}> */
    public static function sourceFiles(): iterable
    {
        foreach (self::files() as $path) {
            yield substr($path, strlen(self::root()) + 1) => [$path];
        }
    }

    // ── File and type structure ──────────────────────────────────────────

    #[DataProvider('sourceFiles')]
    #[Test]
    public function fileDeclaresStrictTypesAndOneTypeMatchingItsPath(string $path): void
    {
        $tree = self::tree($path);
        $declare = (new NodeFinder())->findFirstInstanceOf($tree, Node\Stmt\Declare_::class);
        self::assertNotNull($declare, 'declare(strict_types=1) missing');
        self::assertSame('strict_types', $declare->declares[0]->key->toString());

        $types = (new NodeFinder())->findInstanceOf($tree, Node\Stmt\ClassLike::class);
        $named = array_values(array_filter($types, static fn(Node\Stmt\ClassLike $type): bool => $type->name !== null));
        self::assertCount(1, $named, 'exactly one named type per file');

        $expected = 'KaririCode\\Authenticator\\' . str_replace(['/', '.php'], ['\\', ''], substr($path, strlen(self::root() . '/src/')));
        self::assertSame($expected, $named[0]->namespacedName?->toString(), 'PSR-4 path/namespace mismatch');
    }

    #[DataProvider('sourceFiles')]
    #[Test]
    public function classesAreFinalAndNamedWithoutSuffixes(string $path): void
    {
        $this->addToAssertionCount(1); // the file was inspected even if it holds nothing to flag

        foreach ((new NodeFinder())->findInstanceOf(self::tree($path), Node\Stmt\ClassLike::class) as $type) {
            $name = (string) $type->name;
            self::assertDoesNotMatchRegularExpression('/(Interface|Manager|Helper|Util|Utils)$/', $name, "forbidden name {$name}");
            if ($type instanceof Node\Stmt\Class_ && $type->name !== null) {
                self::assertTrue($type->isFinal() || $type->isAbstract(), "{$name} must be final (or an abstract exception base)");
                if ($type->isAbstract()) {
                    // The exception base and the categories that group final failures, so a catch of a category takes them all (ADR-015).
                    $reflection = new \ReflectionClass((string) $type->namespacedName);
                    self::assertTrue($reflection->isSubclassOf(\Throwable::class), "{$name}: only an exception base may be abstract");
                    self::assertTrue($reflection->getConstructor()?->isProtected() ?? false, "{$name}: an abstract exception base is built by its subclasses only");
                }
            }
        }
    }

    #[DataProvider('sourceFiles')]
    #[Test]
    public function noProhibitedMembers(string $path): void
    {
        $this->addToAssertionCount(1); // the file was inspected even if it holds nothing to flag

        $finder = new NodeFinder();
        $tree = self::tree($path);

        foreach ($finder->findInstanceOf($tree, Node\Stmt\ClassMethod::class) as $method) {
            self::assertNotContains(
                strtolower($method->name->toString()),
                ['toarray', 'fromarray', 'jsonserialize', '__get', '__set', '__call', '__callstatic', '__isset', '__unset'],
                'prohibited method ' . $method->name,
            );
        }
        foreach ($finder->findInstanceOf($tree, Node\Stmt\Property::class) as $property) {
            self::assertFalse($property->isStatic(), 'mutable static state is prohibited (Spec §18)');
        }
        foreach ($finder->findInstanceOf($tree, Node\Stmt\ClassConst::class) as $constant) {
            self::assertNotNull($constant->type, 'class constants must be typed');
        }
        foreach ($finder->findInstanceOf($tree, Node\Expr\New_::class) as $new) {
            if ($new->class instanceof Node\Name) {
                self::assertNotContains(
                    ltrim($new->class->toString(), '\\'),
                    ['Exception', 'RuntimeException', 'InvalidArgumentException', 'LogicException', 'DomainException'],
                    'generic exceptions are prohibited; use the package hierarchy',
                );
            }
        }
    }

    #[DataProvider('sourceFiles')]
    #[Test]
    public function inheritanceDepthWithinPackageIsAtMostTwo(string $path): void
    {
        $this->addToAssertionCount(1); // the file was inspected even if it holds nothing to flag

        foreach ((new NodeFinder())->findInstanceOf(self::tree($path), Node\Stmt\Class_::class) as $class) {
            $depth = 0;
            $reflection = new \ReflectionClass((string) $class->namespacedName);
            while (($reflection = $reflection->getParentClass()) !== false && str_starts_with($reflection->getName(), 'KaririCode\\')) {
                ++$depth;
            }
            self::assertLessThanOrEqual(2, $depth);
        }
    }

    // ── Complexity budgets (Spec V4.3 §13) ───────────────────────────────

    #[DataProvider('sourceFiles')]
    #[Test]
    public function methodsStayWithinComplexityBudgets(string $path): void
    {
        $this->addToAssertionCount(1); // the file was inspected even if it holds nothing to flag

        foreach ((new NodeFinder())->findInstanceOf(self::tree($path), Node\Stmt\ClassLike::class) as $type) {
            foreach ($type->getMethods() as $method) {
                $id = $type->namespacedName . '::' . $method->name;
                $stmts = $method->stmts ?? [];

                self::assertLessThanOrEqual(self::PARAMETER_BUDGET_EXCEPTIONS[$id] ?? 4, count($method->params), "{$id}: parameters");
                self::assertLessThanOrEqual(10, self::cyclomatic($stmts), "{$id}: cyclomatic complexity");
                self::assertLessThanOrEqual(3, self::nesting($stmts), "{$id}: nesting depth");
            }
        }
    }

    #[Test]
    public function everyCatchInSourceWasReviewed(): void
    {
        $found = [];
        foreach (self::files() as $path) {
            foreach ((new NodeFinder())->findInstanceOf(self::tree($path), Node\Stmt\ClassLike::class) as $type) {
                foreach ($type->getMethods() as $method) {
                    $catches = count((new NodeFinder())->findInstanceOf($method->stmts ?? [], Node\Stmt\Catch_::class));
                    if ($catches > 0) {
                        $found[$type->namespacedName . '::' . $method->name] = $catches;
                    }
                }
            }
        }
        ksort($found);
        $reviewed = self::REVIEWED_CATCHES;
        ksort($reviewed);

        self::assertSame($reviewed, $found);
    }

    // ── Documentation (Spec V4.3 §17) and markers ────────────────────────

    #[DataProvider('sourceFiles')]
    #[Test]
    public function typeDocblockMeetsTheDocumentationCriteria(string $path): void
    {
        $type = (new NodeFinder())->findFirstInstanceOf(self::tree($path), Node\Stmt\ClassLike::class);
        self::assertNotNull($type);
        $doc = $type->getDocComment()?->getText() ?? '';
        $flat = (string) preg_replace('/\s*\n\s*\*\s?/', ' ', $doc); // one line, so wrapped phrases still match

        self::assertStringContainsString('ARFA 1.3', $flat, 'ARFA principle');
        self::assertMatchesRegularExpression('/Spec v4\.3\.3/', $flat, 'specification citation (v4.3.3)');
        foreach (['Preconditions:' => 'C2', 'Thread-safety:' => 'C2', 'Side effects:' => 'C3', 'Example:' => 'C4', 'References:' => 'C5'] as $label => $criterion) {
            self::assertStringContainsString($label, $doc, "Spec v4.3.3 §17 {$criterion}");
        }
        self::assertMatchesRegularExpression('/@see\s+https?:\/\//', $doc, 'C5 link');
        self::assertDoesNotMatchRegularExpression('/@(package|author|license|since)\b/', $doc, 'metadata tags live in composer.json, LICENSE and CHANGELOG');
        self::assertDoesNotMatchRegularExpression('/^\/\*\*\s*\*\s*Represents an? /', $doc, 'C1: describe the domain role');
    }

    #[Test]
    public function sectionMarkersAreSeventyTwoCharacters(): void
    {
        $paths = [...self::files(), ...self::phpFiles(self::root() . '/tests')];
        foreach ($paths as $path) {
            foreach (file($path) ?: [] as $number => $line) {
                $marker = trim($line);
                if (str_starts_with($marker, '// ──')) {
                    self::assertSame(72, mb_strlen($marker), sprintf('%s:%d', $path, $number + 1));
                }
            }
        }
    }

    #[Test]
    public function composerDeclaresConformanceLevels(): void
    {
        $composer = json_decode((string) file_get_contents(self::root() . '/composer.json'), true, 16, JSON_THROW_ON_ERROR);

        self::assertIsArray($composer);
        $declared = $composer['extra']['kariricode'] ?? null;
        self::assertSame(
            ['arfa' => ['version' => '1.3', 'level' => 1], 'asvs' => ['version' => '5.0', 'level' => 2], 'spec' => '4.11.0', 'error-code-range' => 'AU 8400–8499, 8800–8899'],
            $declared,
            'Spec v4.3.3 §4 / G4 (§29.3)',
        );
        self::assertArrayNotHasKey('arfa', $composer['extra'], 'the pre-4.3 extra.arfa key is gone (§33)');
    }

    // ── Helpers ──────────────────────────────────────────────────────────

    /**
     * Decision points + 1. A match counts once: a flat multi-arm match is
     * high-cyclomatic but low-cognitive and is accepted by Spec V4.3 §13.
     *
     * @param array<Node> $stmts
     */
    private static function cyclomatic(array $stmts): int
    {
        $decisions = (new NodeFinder())->find($stmts, static fn(Node $node): bool => $node instanceof Node\Stmt\If_
            || $node instanceof Node\Stmt\ElseIf_
            || $node instanceof Node\Stmt\For_
            || $node instanceof Node\Stmt\Foreach_
            || $node instanceof Node\Stmt\While_
            || $node instanceof Node\Stmt\Do_
            || ($node instanceof Node\Stmt\Case_ && $node->cond !== null)
            || $node instanceof Node\Stmt\Catch_
            || $node instanceof Node\Expr\Ternary
            || $node instanceof Node\Expr\Match_
            || $node instanceof Node\Expr\BinaryOp\Coalesce
            || $node instanceof Node\Expr\BinaryOp\BooleanAnd
            || $node instanceof Node\Expr\BinaryOp\BooleanOr
            || $node instanceof Node\Expr\BinaryOp\LogicalAnd
            || $node instanceof Node\Expr\BinaryOp\LogicalOr);

        return 1 + count($decisions);
    }

    /**
     * @param array<Node> $nodes
     */
    private static function nesting(array $nodes, int $depth = 0): int
    {
        $max = $depth;
        foreach ($nodes as $node) {
            $nested = $node instanceof Node\Stmt\If_ || $node instanceof Node\Stmt\For_ || $node instanceof Node\Stmt\Foreach_
                || $node instanceof Node\Stmt\While_ || $node instanceof Node\Stmt\Do_ || $node instanceof Node\Stmt\Switch_
                || $node instanceof Node\Stmt\TryCatch;
            foreach ($node->getSubNodeNames() as $name) {
                $child = $node->$name;
                $children = is_array($child) ? array_filter($child, static fn(mixed $c): bool => $c instanceof Node) : ($child instanceof Node ? [$child] : []);
                $max = max($max, self::nesting(array_values($children), $depth + ($nested ? 1 : 0)));
            }
        }

        return $max;
    }

    /** @return array<Node\Stmt> */
    private static function tree(string $path): array
    {
        if (!isset(self::$trees[$path])) {
            $parser = (new ParserFactory())->createForNewestSupportedVersion();
            $traverser = new \PhpParser\NodeTraverser(new \PhpParser\NodeVisitor\NameResolver());
            self::$trees[$path] = $traverser->traverse($parser->parse((string) file_get_contents($path)) ?? []);
        }

        return self::$trees[$path];
    }

    /** @return list<string> */
    private static function files(): array
    {
        return self::phpFiles(self::root() . '/src');
    }

    /** @return list<string> */
    private static function phpFiles(string $directory): array
    {
        $files = [];
        foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($directory, \FilesystemIterator::SKIP_DOTS)) as $file) {
            if ($file instanceof \SplFileInfo && $file->getExtension() === 'php') {
                $files[] = $file->getPathname();
            }
        }
        sort($files);

        return $files;
    }

    private static function root(): string
    {
        return dirname(__DIR__, 2);
    }
}
