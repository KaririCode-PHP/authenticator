<?php

declare(strict_types=1);

/*
 * CycloneDX 1.5 SBOM for `composer sbom` (Spec v4.3.3 §32). Reads
 * composer.lock when present, otherwise vendor/composer/installed.json;
 * runtime packages get scope "required", development tools "excluded".
 * Writes build/sbom.cdx.json and prints a one-line summary.
 */

$root = dirname(__DIR__);
$composer = json_decode((string) file_get_contents("{$root}/composer.json"), true, 512, JSON_THROW_ON_ERROR);
$runtime = [];
$development = [];

if (is_file("{$root}/composer.lock")) {
    $lock = json_decode((string) file_get_contents("{$root}/composer.lock"), true, 512, JSON_THROW_ON_ERROR);
    $runtime = $lock['packages'] ?? [];
    $development = $lock['packages-dev'] ?? [];
} else {
    $installed = json_decode((string) file_get_contents("{$root}/vendor/composer/installed.json"), true, 512, JSON_THROW_ON_ERROR);
    $devNames = $installed['dev-package-names'] ?? [];
    foreach ($installed['packages'] ?? [] as $package) {
        in_array($package['name'], $devNames, true) ? $development[] = $package : $runtime[] = $package;
    }
}

$component = static function (array $package, string $scope): array {
    $version = ltrim((string) ($package['version'] ?? '0.0.0'), 'v');
    $entry = [
        'type' => 'library',
        'bom-ref' => "pkg:composer/{$package['name']}@{$version}",
        'name' => $package['name'],
        'version' => $version,
        'scope' => $scope,
        'purl' => "pkg:composer/{$package['name']}@{$version}",
    ];
    $licenses = array_map(static fn (string $id): array => ['license' => ['id' => $id]], $package['license'] ?? []);
    if ($licenses !== []) {
        $entry['licenses'] = $licenses;
    }

    return $entry;
};

$uuid = bin2hex(random_bytes(16));
$uuid[12] = '4';
$uuid[16] = dechex(8 | (hexdec($uuid[16]) & 3));
$bom = [
    'bomFormat' => 'CycloneDX',
    'specVersion' => '1.5',
    'serialNumber' => 'urn:uuid:' . substr($uuid, 0, 8) . '-' . substr($uuid, 8, 4) . '-' . substr($uuid, 12, 4) . '-' . substr($uuid, 16, 4) . '-' . substr($uuid, 20),
    'version' => 1,
    'metadata' => [
        'timestamp' => gmdate('Y-m-d\TH:i:s\Z'),
        'component' => ['type' => 'library', 'name' => $composer['name'], 'purl' => "pkg:composer/{$composer['name']}"],
    ],
    'components' => [
        ...array_map(static fn (array $p): array => $component($p, 'required'), $runtime),
        ...array_map(static fn (array $p): array => $component($p, 'excluded'), $development),
    ],
];

@mkdir("{$root}/build");
file_put_contents("{$root}/build/sbom.cdx.json", json_encode($bom, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . "\n");
printf("sbom: %d runtime, %d development components → build/sbom.cdx.json\n", count($runtime), count($development));
