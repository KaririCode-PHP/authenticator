<?php

declare(strict_types=1);

/*
 * Secret scan for `composer security` (Spec v4.3.3 §24, OWASP Top 10:2025
 * A04): fails when committed text contains credential material in a known
 * format. Tests generate their keys at runtime, so no allowlist is needed
 * for them; a deliberate sample can be marked with "secret-scan:allow".
 */

$root = dirname(__DIR__);
$patterns = [
    'PEM private key' => '/-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/',
    'AWS access key id' => '/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/',
    'GitHub token' => '/\bgh[pousr]_[A-Za-z0-9]{36,}\b/',
    'Slack token' => '/\bxox[abprs]-[A-Za-z0-9-]{10,}\b/',
    'Google API key' => '/\bAIza[0-9A-Za-z_-]{35}\b/',
    'signed JWT literal' => '/\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}\b/',
];
$skip = '#/(?:vendor|\.git|\.infection|build|coverage|\.phpunit\.cache)/#';
$findings = 0;
$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS));

foreach ($files as $file) {
    $path = $file->getPathname();
    if (!$file->isFile() || preg_match($skip, $path) === 1 || $file->getSize() > 1_000_000) {
        continue;
    }
    $lines = file($path, FILE_IGNORE_NEW_LINES) ?: [];
    foreach ($lines as $number => $line) {
        if (str_contains($line, 'secret-scan:allow')) {
            continue;
        }
        foreach ($patterns as $name => $pattern) {
            if (preg_match($pattern, $line) === 1) {
                fprintf(STDERR, "%s:%d: %s\n", substr($path, strlen($root) + 1), $number + 1, $name);
                ++$findings;
            }
        }
    }
}

echo $findings === 0 ? "secret scan: clean\n" : "secret scan: {$findings} finding(s)\n";
exit($findings === 0 ? 0 : 1);
