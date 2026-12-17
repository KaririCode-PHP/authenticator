<?php

declare(strict_types=1);

// KaririCode Devkit (kcode) installs the toolchain into .kcode/ and runs it
// with the configs committed at the root (ADR-011). Versions are exact, so
// every run uses the toolchain the gates were last verified with (§32).
// The PSR-7/15/17 packages in require-dev are not tools: the HTTP
// middleware tests need them, and they resolve in the runtime's tree.
return [
    // An application authenticates every request it serves: the lanes count the
    // instructions of a JWT validation and of the whole pipeline, and
    // `composer perf-cachegrind` fails when one grows more than 1% (§13.4,
    // E-078; ADR-014).
    'performance' => [
        'benchmarks' => [
            'authenticator-jwt' => ['script' => 'tools/quality/lane-jwt.php'],
            'authenticator-pipeline' => ['script' => 'tools/quality/lane-pipeline.php'],
        ],
        'modes' => ['opcache', 'jit'],
        'tolerance' => 0.01,
        'instruction_baseline' => 'tools/quality/devkit-instructions.json',
    ],
    'quality_profile' => 'kariricode',
    'root_configs' => true,
    'tools' => [
        'phpunit' => '11.5.56',
        'phpstan' => '2.3.7',
        'phpstan/phpstan-strict-rules' => '2.1.2',
        'psalm' => '6.19.1',
        'php-cs-fixer' => '3.95.27',
        'infection/infection' => '0.35.5',
        'tomasvotruba/cognitive-complexity' => '1.2.0',
    ],
];
