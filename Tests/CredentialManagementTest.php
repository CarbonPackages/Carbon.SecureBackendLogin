<?php

declare(strict_types=1);

require __DIR__ . '/../Classes/Core/Passkey/Credential.php';
require __DIR__ . '/../Classes/Core/Passkey/CredentialSet.php';

use Carbon\SecureBackendLogin\Core\Passkey\Credential;
use Carbon\SecureBackendLogin\Core\Passkey\CredentialSet;

$first = new Credential(
    'first',
    'First',
    'key-one',
    7,
    '2026-01-01',
    '2026-02-01',
);
$second = new Credential('second', 'Second', 'key-two', 3);
$credentials = (new CredentialSet())->add($first)->add($second);
$credentials = $credentials->replace($first->renamed('  Laptop  '));

if (
    $credentials->count() !== 2 ||
    $credentials->find('first')?->toArray() !== [
        'id' => 'first',
        'name' => 'Laptop',
        'publicKey' => 'key-one',
        'signCount' => 7,
        'createdAt' => '2026-01-01',
        'lastUsedAt' => '2026-02-01',
    ] ||
    $credentials->find('second')?->toArray() !== $second->toArray() ||
    $credentials->remove('first')->find('second')?->toArray() !==
        $second->toArray()
) {
    throw new \RuntimeException(
        'Passkey management did not preserve the other credentials.',
    );
}

echo "Credential management OK\n";
