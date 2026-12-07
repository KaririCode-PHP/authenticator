<?php

declare(strict_types=1);

namespace KaririCode\Authenticator\Tests\Fixtures;

use Psr\Log\AbstractLogger;

/** A PSR-3 logger that keeps every record. */
final class RecordingLogger extends AbstractLogger
{
    /** @var list<array{mixed, string, array<array-key, mixed>}> */
    public array $records = [];

    #[\Override]
    public function log($level, string|\Stringable $message, array $context = []): void
    {
        $this->records[] = [$level, (string) $message, $context];
    }
}
