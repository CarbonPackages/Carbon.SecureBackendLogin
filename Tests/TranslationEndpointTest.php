<?php

declare(strict_types=1);

require __DIR__ . '/../Classes/Core/Http/Paths.php';

use Carbon\SecureBackendLogin\Core\Http\Paths;

$baseUri = rtrim($argv[1] ?? 'https://litefyr.ddev.site', '/') . '/';
$uri = $baseUri . Paths::path(Paths::TRANSLATIONS);

function requestTranslations(
    string $uri,
    string $language,
    string $method = 'GET',
): array {
    $body = file_get_contents(
        $uri,
        false,
        stream_context_create([
            'http' => [
                'method' => $method,
                'header' => "Accept: application/json\r\nAccept-Language: $language\r\n",
                'ignore_errors' => true,
                'follow_location' => 0,
            ],
        ]),
    );
    if ($body === false || !str_contains($http_response_header[0], '200')) {
        throw new RuntimeException(
            'The public translation endpoint did not return 200.',
        );
    }

    return [$body, strtolower(implode("\n", $http_response_header))];
}

$catalogs = [];
foreach (
    ['de' => 'Mit Passkey anmelden', 'en' => 'Sign in with a passkey']
    as $language => $expected
) {
    [$body, $headers] = requestTranslations($uri, $language);
    $payload = json_decode($body, true, flags: JSON_THROW_ON_ERROR);
    $catalog = $payload['Carbon.SecureBackendLogin:Modules'] ?? [];
    if (
        array_keys($payload) !== ['Carbon.SecureBackendLogin:Modules'] ||
        ($catalog['passkey.signIn'] ?? null) !== $expected ||
        !isset(
            $catalog['pair.copy'],
            $catalog['pair.copied'],
            $catalog['pair.copyFailed'],
        ) ||
        !str_contains($headers, 'content-type: application/json') ||
        !str_contains($headers, 'content-language: ' . $language) ||
        !str_contains($headers, 'cache-control: no-store')
    ) {
        throw new RuntimeException(
            'Wrong translation catalog or response headers for ' . $language,
        );
    }
    $catalogs[$language] = $body;
}

[$body] = requestTranslations($uri . '?idPatterns=Neos.Flow:Main|.*', 'de');
if ($body !== $catalogs['de']) {
    throw new RuntimeException(
        'A client must not select arbitrary translation catalogs.',
    );
}
[$body] = requestTranslations($uri, 'de-AT,en;q=0.5');
if ($body !== $catalogs['de']) {
    throw new RuntimeException(
        'Regional language fallback did not resolve German translations.',
    );
}
[$body] = requestTranslations($uri, 'de', 'HEAD');
if (
    $body !== '' ||
    Paths::match('HEAD', Paths::path(Paths::TRANSLATIONS))['format'] !==
        'json' ||
    Paths::match('POST', Paths::path(Paths::TRANSLATIONS)) !== null
) {
    throw new RuntimeException(
        'The translation endpoint must only accept GET and HEAD.',
    );
}

echo "Translation endpoint OK\n";
