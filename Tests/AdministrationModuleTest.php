<?php

declare(strict_types=1);

$baseUri = rtrim($argv[1] ?? 'https://litefyr.ddev.site', '/');
$policy = $argv[2] ?? 'optional';
$username = getenv('SBL_TEST_USERNAME');
$password = getenv('SBL_TEST_PASSWORD');
if (!$username || !$password) {
    throw new RuntimeException(
        'Set SBL_TEST_USERNAME and SBL_TEST_PASSWORD for an isolated administrator without a second factor.',
    );
}

$client = curl_init();
curl_setopt_array($client, [
    CURLOPT_RETURNTRANSFER => true,
    CURLOPT_FOLLOWLOCATION => true,
    CURLOPT_COOKIEFILE => '',
    CURLOPT_TIMEOUT => 30,
    CURLOPT_HTTPHEADER => ['Accept-Language: en'],
]);

function requestPage(
    CurlHandle $client,
    string $uri,
    ?array $fields = null,
    int $status = 200,
): DOMXPath {
    curl_setopt($client, CURLOPT_URL, $uri);
    if ($fields === null) {
        curl_setopt($client, CURLOPT_HTTPGET, true);
    } else {
        curl_setopt($client, CURLOPT_POSTFIELDS, http_build_query($fields));
    }
    $html = curl_exec($client);
    if (
        $html === false ||
        curl_getinfo($client, CURLINFO_RESPONSE_CODE) !== $status
    ) {
        throw new RuntimeException(
            'Unexpected HTTP response: ' . curl_error($client),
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

function formFields(DOMXPath $page, DOMElement $form): array
{
    $fields = [];
    foreach ($page->query('.//input[@name]', $form) as $input) {
        if (
            $input->getAttribute('type') !== 'radio' ||
            $input->hasAttribute('checked')
        ) {
            $fields[$input->getAttribute('name')] = $input->getAttribute(
                'value',
            );
        }
    }
    return $fields;
}

$login = requestPage($client, $baseUri . '/neos/login');
$form = $login->query('//form[@name="login"]')->item(0);
if (!($form instanceof DOMElement)) {
    throw new RuntimeException('The Neos login form is missing.');
}
$fields = formFields($login, $form);
$fields[
    $login
        ->query('.//input[@id="username"]', $form)
        ->item(0)
        ->getAttribute('name')
] = $username;
$fields[
    $login
        ->query('.//input[@id="password"]', $form)
        ->item(0)
        ->getAttribute('name')
] = $password;
$action = $form->getAttribute('action');
requestPage(
    $client,
    str_starts_with($action, '/') ? $baseUri . $action : $action,
    $fields,
);

$page = requestPage($client, $baseUri . '/neos/administration/secureLogin');
$checked = $page->query('//input[@type="radio" and @checked]');
if (
    $checked->length !== 1 ||
    $checked->item(0)->getAttribute('value') !== $policy
) {
    throw new RuntimeException(
        'The persisted policy must be selected on initial render.',
    );
}
$form = $page->query('//form[.//input[@type="radio"]]')->item(0);
$action = $form->getAttribute('action');
$uri = str_starts_with($action, '/') ? $baseUri . $action : $action;
$fields = formFields($page, $form);
$saved = requestPage($client, $uri, $fields);
if (
    !str_contains(
        $saved->document->textContent,
        'The policy has been saved.',
    ) &&
    !str_contains(
        $saved->document->textContent,
        'Die Richtlinie wurde gespeichert.',
    )
) {
    throw new RuntimeException(
        'The success message must survive the redirect.',
    );
}
$fields['moduleArguments[policy]'] = 'invalid';
$invalid = requestPage($client, $uri, $fields);
if (
    (!str_contains(
        $invalid->document->textContent,
        'Please select a valid policy.',
    ) &&
        !str_contains(
            $invalid->document->textContent,
            'Bitte wähle eine gültige Richtlinie aus.',
        )) ||
    $invalid
        ->query('//input[@type="radio" and @checked]')
        ->item(0)
        ?->getAttribute('value') !== $policy
) {
    throw new RuntimeException(
        'An invalid policy must show an error and preserve the stored policy.',
    );
}
foreach (['updatePolicy', 'reset', 'turnOff'] as $action) {
    $uri =
        $baseUri .
        '/neos/administration/secureLogin?' .
        http_build_query(['moduleArguments' => ['@action' => $action]]);
    requestPage($client, $uri, status: 405);
}
$logout = $page->query('//form[contains(@action, "/neos/logout")]')->item(0);
requestPage($client, $baseUri . '/neos/logout', formFields($page, $logout));

echo "Administration policy binding, flash messages, validation and HTTP methods OK\n";
