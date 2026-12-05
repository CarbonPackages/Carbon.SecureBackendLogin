<?php

declare(strict_types=1);

namespace Carbon\SecureBackendLogin\Controller\Module;

use Carbon\SecureBackendLogin\Core\Policy\Policy;
use Carbon\SecureBackendLogin\Domain\Model\SecondFactor;
use Carbon\SecureBackendLogin\Domain\Repository\SecondFactorRepository;
use Carbon\SecureBackendLogin\Service\AccountStatus;
use Carbon\SecureBackendLogin\Service\CurrentAccount;
use Carbon\SecureBackendLogin\Service\Management;
use Carbon\SecureBackendLogin\Service\Settings;
use Neos\Flow\Annotations as Flow;
use Neos\Flow\Persistence\PersistenceManagerInterface;
use Carbon\SecureBackendLogin\Controller\ExtendedModuleController;
use Neos\Flow\Security\Account;
use Neos\Neos\Domain\Model\User;
use Neos\Neos\Domain\Service\UserService;

/**
 * Administration → Two-Factor Authentication: the policy, and who is covered.
 *
 * Every backend account is listed with what it has paired, so "is everybody covered?" is one
 * look rather than a question to each colleague. Reset and turn off act on one account at a
 * time and say what they will do before they do it.
 */
class UsersController extends ExtendedModuleController
{
    #[Flow\Inject]
    protected Settings $secureLoginSettings;

    #[Flow\Inject]
    protected SecondFactorRepository $repository;

    #[Flow\Inject]
    protected Management $management;

    #[Flow\Inject]
    protected AccountStatus $accountStatus;

    #[Flow\Inject]
    protected CurrentAccount $currentAccount;

    #[Flow\Inject]
    protected UserService $userService;

    #[Flow\Inject]
    protected PersistenceManagerInterface $persistence;

    public function indexAction(): void
    {
        $records = $this->repository->allByAccount();
        $providers = $this->secureLoginSettings->authenticationProviders();
        $me = $this->currentAccount->get();
        $myIdentifier =
            null !== $me
                ? $this->persistence->getIdentifierByObject($me)
                : null;

        $rows = [];
        foreach ($this->userService->getUsers() as $user) {
            if (!($user instanceof User)) {
                continue;
            }
            foreach ($user->getAccounts() as $account) {
                if (
                    !($account instanceof Account) ||
                    !\in_array(
                        $account->getAuthenticationProviderName(),
                        $providers,
                        true,
                    )
                ) {
                    continue;
                }
                $identifier = (string) $this->persistence->getIdentifierByObject(
                    $account,
                );
                $rows[] = $this->row(
                    $user,
                    $account,
                    $records[$identifier] ?? null,
                    $identifier === $myIdentifier,
                );
            }
        }

        $policy = $this->secureLoginSettings->policy();
        $active = $policy->isActive();
        $uncovered = \count(
            array_filter(
                $rows,
                static fn(array $row): bool => !$row['covered'],
            ),
        );

        if (!$active) {
            $this->addErrorMessage('users.list.disabled');
        } elseif ($uncovered > 0) {
            $this->addWarningMessage('users.list.uncovered', [$uncovered]);
        } else {
            $this->addInfoMessage('users.list.allCovered');
        }

        $this->view->assignMultiple([
            'total' => \count($rows),
            'policy' => $policy->name(),
            'policies' => Policy::ALL,
            'rows' => $rows,
        ]);
    }

    public function updatePolicyAction(string $policy = ''): void
    {
        $this->requireUnsafeHttpMethod();
        if (!\in_array($policy, Policy::ALL, true)) {
            $this->addErrorMessage('error.invalidPolicy');
            $this->redirect('index');
        }

        $this->secureLoginSettings->changePolicy(new Policy($policy));
        $this->addInfoMessage('success.policyChanged');
        $this->redirect('index');
    }

    public function resetAction(string $account = ''): void
    {
        $this->requireUnsafeHttpMethod();
        $target = $this->account($account);
        $this->management->reset($target, $this->currentAccount->get());

        $this->addInfoMessage('success.reset', [
            $target->getAccountIdentifier(),
        ]);
        $this->redirect('index');
    }

    public function turnOffAction(string $account = ''): void
    {
        $this->requireUnsafeHttpMethod();
        $target = $this->account($account);
        $this->management->turnOff($target);

        $this->addInfoMessage('success.turnedOff', [
            $target->getAccountIdentifier(),
        ]);
        $this->redirect('index');
    }

    /** @return array<string, mixed> */
    private function row(
        User $user,
        Account $account,
        ?SecondFactor $record,
        bool $isMe,
    ): array {
        return $this->accountStatus->of($account, $record) + [
            'name' => (string) $user->getLabel(),
            'isMe' => $isMe,
        ];
    }

    private function account(string $identifier): Account
    {
        $account =
            '' !== $identifier
                ? $this->persistence->getObjectByIdentifier(
                    $identifier,
                    Account::class,
                )
                : null;
        if (
            !($account instanceof Account) ||
            !\in_array(
                $account->getAuthenticationProviderName(),
                $this->secureLoginSettings->authenticationProviders(),
                true,
            )
        ) {
            $this->addErrorMessage('error.noSuchAccount');
            $this->redirect('index');
        }

        return $account;
    }
}
