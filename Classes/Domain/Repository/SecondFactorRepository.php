<?php

declare(strict_types=1);

namespace Carbon\SecureBackendLogin\Domain\Repository;

use Carbon\SecureBackendLogin\Domain\Model\SecondFactor;
use Neos\Flow\Annotations as Flow;
use Neos\Flow\Persistence\Repository;
use Neos\Flow\Security\Account;

/**
 * Adapted from calmfox/neos-two-factor-package (MIT).
 *
 * @Flow\Scope("singleton")
 *
 * @method SecondFactor|null findOneByAccount(Account $account)
 */
class SecondFactorRepository extends Repository
{
    /** The account's record, or a new empty one that is only stored once something is paired. */
    public function forAccount(Account $account): SecondFactor
    {
        return $this->findOneByAccount($account) ?? new SecondFactor($account);
    }

    public function save(SecondFactor $record): void
    {
        if ($this->persistenceManager->isNewObject($record)) {
            $this->add($record);
        } else {
            $this->update($record);
        }
        $this->persistenceManager->persistAll();
    }

    /**
     * The record holding the passkey with this credential id, for the passwordless sign-in: the
     * browser presents a credential and the account has to be found from it.
     *
     * The passkeys live in a JSON text column, so candidates are narrowed with LIKE on the
     * Base64URL id (an alphabet safe to embed) and then confirmed in constant time by the
     * credential set itself.
     */
    public function findOneByPasskeyCredentialId(
        string $credentialId,
    ): ?SecondFactor {
        if (
            '' === $credentialId ||
            1 !== preg_match('/^[A-Za-z0-9_-]+$/', $credentialId)
        ) {
            return null;
        }

        $query = $this->createQuery();
        $candidates = $query
            ->matching($query->like('passkeys', '%"' . $credentialId . '"%'))
            ->execute();

        foreach ($candidates as $candidate) {
            if (
                $candidate instanceof SecondFactor &&
                $candidate->getPasskeys()->has($credentialId)
            ) {
                return $candidate;
            }
        }

        return null;
    }

    /**
     * Every record, keyed by the account's persistence identifier, for the overview in the
     * backend: one query instead of one per user.
     *
     * @return array<string, SecondFactor>
     */
    public function allByAccount(): array
    {
        $records = [];
        foreach ($this->findAll() as $record) {
            $identifier = $this->persistenceManager->getIdentifierByObject(
                $record->getAccount(),
            );
            if (\is_string($identifier)) {
                $records[$identifier] = $record;
            }
        }

        return $records;
    }
}
