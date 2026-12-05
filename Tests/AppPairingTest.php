<?php

declare(strict_types=1);

require __DIR__ . '/../Classes/Core/Totp/Base32.php';
require __DIR__ . '/../Classes/Core/Totp/Totp.php';

use Carbon\SecureBackendLogin\Core\Totp\Totp;

$base = rtrim($argv[1] ?? 'https://litefyr.ddev.site', '/');
$mode = $argv[2] ?? 'account';
$username = getenv('SBL_TEST_USERNAME');
$password = getenv('SBL_TEST_PASSWORD');
if (!$username || !$password || !\in_array($mode, ['account', 'setup'], true)) {
    throw new RuntimeException(
        'Use account or setup mode with SBL_TEST_USERNAME and SBL_TEST_PASSWORD for an isolated test account.',
    );
}

$client = curl_init();
curl_setopt_array($client, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_FOLLOWLOCATION => true,
    CURLOPT_COOKIEFILE => '',
    CURLOPT_TIMEOUT => 30,
    CURLOPT_HTTPHEADER => ['Accept: text/html'],
]);

function fetchPage(
    CurlHandle $client,
    string $url,
    ?array $fields = null,
): DOMXPath {
    curl_setopt($client, CURLOPT_URL, $url);
    if ($fields === null) {
        curl_setopt($client, CURLOPT_HTTPGET, true);
    } else {
        curl_setopt($client, CURLOPT_POSTFIELDS, http_build_query($fields));
    }
    $html = curl_exec($client);
    if (
        $html === false ||
        curl_getinfo($client, CURLINFO_RESPONSE_CODE) !== 200
    ) {
        throw new RuntimeException(
            'Unexpected response while testing app pairing: HTTP ' .
                curl_getinfo($client, CURLINFO_RESPONSE_CODE) .
                ' ' .
                curl_error($client),
        );
    }
    $previous = libxml_use_internal_errors(true);
    $document = new DOMDocument();
    $loaded = $document->loadHTML($html);
    libxml_clear_errors();
    libxml_use_internal_errors($previous);
    if (!$loaded) {
        throw new RuntimeException('The response is not an HTML document.');
    }
    return new DOMXPath($document);
}

function fields(DOMXPath $page, DOMElement $form): array
{
    $result = [];
    foreach ($page->query('.//input[@name]', $form) as $input) {
        $result[$input->getAttribute('name')] = $input->getAttribute('value');
    }
    return $result;
}

function url(string $base, string $uri): string
{
    return str_starts_with($uri, '/') ? $base . $uri : $uri;
}

$page = fetchPage($client, $base . '/neos/login');
$form = $page->query('//form[@name="login"]')->item(0);
if (!($form instanceof DOMElement)) {
    throw new RuntimeException('The Neos login form is missing.');
}
$login = fields($page, $form);
$login[
    $page
        ->query('.//input[@id="username"]', $form)
        ->item(0)
        ->getAttribute('name')
] = $username;
$login[
    $page
        ->query('.//input[@id="password"]', $form)
        ->item(0)
        ->getAttribute('name')
] = $password;
fetchPage($client, url($base, $form->getAttribute('action')), $login);

$uri =
    $base .
    ($mode === 'account'
        ? '/neos/user/secureLogin'
        : '/neos/secure-login/setup?method=app');
$page = fetchPage($client, $uri);
$secretNode = $page->query('//*[@data-sbl-copy-secret]')->item(0);
$form = $page->query('//form[.//input[@id="sbl-pair-code"]]')->item(0);
if (!$secretNode || !($form instanceof DOMElement)) {
    throw new RuntimeException(
        'No pairing form found; use a fresh test account and reset it first for setup mode.',
    );
}
$secret = preg_replace('/\s+/', '', $secretNode->textContent);
$field = $page
    ->query('.//input[@id="sbl-pair-code"]', $form)
    ->item(0)
    ->getAttribute('name');
$action = url($base, $form->getAttribute('action'));
$values = fields($page, $form);
$values[$field] = 'not-a-code';
$retry = fetchPage($client, $action, $values);
$retrySecret = $retry->query('//*[@data-sbl-copy-secret]')->item(0);
if (
    !$retrySecret ||
    preg_replace('/\s+/', '', $retrySecret->textContent) !== $secret ||
    (!str_contains($retry->document->textContent, 'That code is not right.') &&
        !str_contains(
            $retry->document->textContent,
            'Dieser Code stimmt nicht.',
        ))
) {
    throw new RuntimeException(
        'An invalid code must show an error and preserve the pending pairing.',
    );
}
$form = $retry->query('//form[.//input[@id="sbl-pair-code"]]')->item(0);
$values = fields($retry, $form);
$pairingTime = time();
$pairingCode = Totp::at($secret, $pairingTime);
$values[$field] = $pairingCode;
fetchPage($client, url($base, $form->getAttribute('action')), $values);

$account = fetchPage($client, $base . '/neos/user/secureLogin');
if (
    $account->query('//*[@id="sbl-pair-code"]')->length !== 0 ||
    $account->query('//*[@id="removeApp_form"]')->length !== 1 ||
    str_contains(
        $account->document->textContent,
        'Die früher eingerichtete App kann nicht mehr geprüft werden.',
    ) ||
    str_contains(
        $account->document->textContent,
        'The app paired earlier can no longer be checked',
    )
) {
    throw new RuntimeException(
        'A valid code must activate the authenticator app.',
    );
}
$logout = $account->query('//form[contains(@action, "/neos/logout")]')->item(0);
$loginPage = fetchPage(
    $client,
    $base . '/neos/logout',
    fields($account, $logout),
);

$form = $loginPage->query('//form[@name="login"]')->item(0);
if (!($form instanceof DOMElement)) {
    throw new RuntimeException('The Neos login form is missing after logout.');
}
$login = fields($loginPage, $form);
$login[
    $loginPage
        ->query('.//input[@id="username"]', $form)
        ->item(0)
        ->getAttribute('name')
] = $username;
$login[
    $loginPage
        ->query('.//input[@id="password"]', $form)
        ->item(0)
        ->getAttribute('name')
] = $password;
$challenge = fetchPage(
    $client,
    url($base, $form->getAttribute('action')),
    $login,
);
$codeForm = $challenge->query('//form[.//input[@name="code"]]')->item(0);
$signOut = $challenge
    ->query('//form[contains(@action, "/neos/secure-login/sign-out")]')
    ->item(0);
if (!($codeForm instanceof DOMElement) || !($signOut instanceof DOMElement)) {
    throw new RuntimeException(
        'The OTP challenge must render its code and sign-out forms.',
    );
}
$values = fields($challenge, $codeForm);
$values['code'] = 'not-a-code';
$retry = fetchPage(
    $client,
    url($base, $codeForm->getAttribute('action')),
    $values,
);
if (
    !str_contains($retry->document->textContent, 'That code is not right.') &&
    !str_contains($retry->document->textContent, 'Dieser Code stimmt nicht.')
) {
    throw new RuntimeException('An invalid challenge code must be rejected.');
}
$codeForm = $retry->query('//form[.//input[@name="code"]]')->item(0);
if (!($codeForm instanceof DOMElement)) {
    throw new RuntimeException(
        'The OTP challenge form is missing after retry.',
    );
}
$values = fields($retry, $codeForm);
$values['code'] = $pairingCode;
$retry = fetchPage(
    $client,
    url($base, $codeForm->getAttribute('action')),
    $values,
);
if (
    !str_contains($retry->document->textContent, 'That code is not right.') &&
    !str_contains($retry->document->textContent, 'Dieser Code stimmt nicht.')
) {
    throw new RuntimeException(
        'The code used for pairing must not be reusable.',
    );
}
$signOut = $retry
    ->query('//form[contains(@action, "/neos/secure-login/sign-out")]')
    ->item(0);
if (!($signOut instanceof DOMElement)) {
    throw new RuntimeException('The challenge sign-out form is missing.');
}
$loginPage = fetchPage(
    $client,
    url($base, $signOut->getAttribute('action')),
    fields($retry, $signOut),
);

$form = $loginPage->query('//form[@name="login"]')->item(0);
if (!($form instanceof DOMElement)) {
    throw new RuntimeException(
        'The Neos login form is missing after sign-out.',
    );
}
$login = fields($loginPage, $form);
$login[
    $loginPage
        ->query('.//input[@id="username"]', $form)
        ->item(0)
        ->getAttribute('name')
] = $username;
$login[
    $loginPage
        ->query('.//input[@id="password"]', $form)
        ->item(0)
        ->getAttribute('name')
] = $password;
$challenge = fetchPage(
    $client,
    url($base, $form->getAttribute('action')),
    $login,
);
$codeForm = $challenge->query('//form[.//input[@name="code"]]')->item(0);
if (!($codeForm instanceof DOMElement)) {
    throw new RuntimeException(
        'The OTP challenge form is missing after sign-in.',
    );
}

// Pairing spends its code; wait for the next time step before signing in.
while (intdiv(time(), Totp::PERIOD) <= intdiv($pairingTime, Totp::PERIOD)) {
    sleep(1);
}
$values = fields($challenge, $codeForm);
$values['code'] = Totp::at($secret, time());
fetchPage($client, url($base, $codeForm->getAttribute('action')), $values);
$account = fetchPage($client, $base . '/neos/user/secureLogin');
if ($account->query('//*[@id="removeApp_form"]')->length !== 1) {
    throw new RuntimeException(
        'A valid challenge code must unlock the account.',
    );
}
$logout = $account->query('//form[contains(@action, "/neos/logout")]')->item(0);
if (!($logout instanceof DOMElement)) {
    throw new RuntimeException('The account sign-out form is missing.');
}
fetchPage($client, $base . '/neos/logout', fields($account, $logout));

echo "App pairing ($mode): invalid codes, registration and OTP sign-in OK\n";
