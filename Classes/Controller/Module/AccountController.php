<?php

declare(strict_types=1);

namespace Carbon\SecureBackendLogin\Controller\Module;

use Carbon\SecureBackendLogin\Core\Http\Paths;
use Carbon\SecureBackendLogin\Core\Passkey\Credential;
use Carbon\SecureBackendLogin\Core\Policy\Policy;
use Carbon\SecureBackendLogin\Controller\ExtendedModuleController;
use Carbon\SecureBackendLogin\Domain\Repository\SecondFactorRepository;
use Carbon\SecureBackendLogin\Passkey\Ceremony;
use Carbon\SecureBackendLogin\Service\Authenticator;
use Carbon\SecureBackendLogin\Service\Assets;
use Carbon\SecureBackendLogin\Service\CurrentAccount;
use Carbon\SecureBackendLogin\Service\Guard;
use Carbon\SecureBackendLogin\Service\QrCode;
use Carbon\SecureBackendLogin\Service\Settings;
use Carbon\SecureBackendLogin\Service\SecondFactorSession;
use Neos\Flow\Annotations as Flow;
use Neos\Flow\Http\BaseUriProvider;
use Neos\Flow\Security\Account;
use Neos\Flow\Security\Context as SecurityContext;

/**
 * The user's own second factor, under User → Two-Factor Authentication: which methods are
 * paired, adding a passkey or an app, removing one.
 */
class AccountController extends ExtendedModuleController
{
    #[Flow\Inject]
    protected CurrentAccount $currentAccount;

    #[Flow\Inject]
    protected Guard $guard;

    #[Flow\Inject]
    protected SecondFactorRepository $repository;

    #[Flow\Inject]
    protected Authenticator $authenticator;

    #[Flow\Inject]
    protected SecondFactorSession $secondFactorSession;

    #[Flow\Inject]
    protected Settings $secureLoginSettings;

    #[Flow\Inject]
    protected Ceremony $ceremony;

    #[Flow\Inject]
    protected QrCode $qrCode;

    #[Flow\Inject]
    protected BaseUriProvider $baseUriProvider;

    #[Flow\Inject]
    protected SecurityContext $securityContext;

    #[Flow\Inject]
    protected Assets $assets;

    public function indexAction(bool $pairing = false): void
    {
        $account = $this->currentAccount->get();
        if (null === $account || $this->currentAccount->isImpersonating()) {
            $this->addErrorMessage('account.impersonating');
            $this->view->assign('unavailable', true);
            return;
        }

        $record = $this->guard->record($account);
        $policy = $this->secureLoginSettings->policy();
        $hasApp = $this->guard->canUseApp($record);
        $httpRequest = $this->request->getHttpRequest();

        $pairingRequested = $pairing;
        $pairing = [];
        $isActive = $policy->isActive();
        if ($isActive && (!$hasApp || $pairingRequested)) {
            $secret = $this->secondFactorSession->pendingSecret(
                $account,
                fn(): string => $this->authenticator->newSecret(),
            );
            $pairing = [
                'qrCode' => $this->qrCode->dataUri(
                    $this->authenticator->setupUri(
                        $secret,
                        $account->getAccountIdentifier(),
                        $this->host(),
                    ),
                ),
                'readableSecret' => $this->authenticator->readableSecret(
                    $secret,
                ),
                'accountLabel' => $account->getAccountIdentifier(),
            ];
        }

        if (!$isActive) {
            $this->addWarningMessage('account.policyDisabled');
        }

        if (!$hasApp && $record->hasAuthenticatorApp()) {
            $this->addWarningMessage('account.app.unreadable');
        }

        $this->view->assignMultiple([
            'unavailable' => false,
            'policy' => $policy->name(),
            'active' => $isActive,
            'hasApp' => $hasApp,

            'passkeys' => array_map(
                static fn(Credential $passkey): array => [
                    'id' => $passkey->id,
                    'name' => $passkey->name,
                    'createdAt' => self::date($passkey->createdAt),
                    'lastUsedAt' => self::date($passkey->lastUsedAt),
                ],
                $record->getPasskeys()->all(),
            ),
            'passkeysEnabled' => $this->secureLoginSettings->passkeysEnabled(),
            'passkeysAvailable' => $this->ceremony->isAvailable($httpRequest),
            'pairing' => $pairing,
            'passkeyOptionsUri' =>
                $this->baseUri() . Paths::path(Paths::ACCOUNT_PASSKEY_OPTIONS),
            'passkeyUri' =>
                $this->baseUri() . Paths::path(Paths::ACCOUNT_PASSKEY),
        ]);
    }

    public function pairAppAction(string $code = ''): void
    {
        $this->requireUnsafeHttpMethod();
        $account = $this->accountOrLeave();
        if (!$this->secureLoginSettings->policy()->isActive()) {
            $this->redirect('index');
        }

        $secret = $this->secondFactorSession->takePendingSecret($account);
        if (null === $secret) {
            $this->addErrorMessage('error.setupExpired');
            $this->redirect('index', null, null, ['pairing' => true]);
        }

        $step = $this->authenticator->matchNewSecret($secret, $code);
        if (null === $step) {
            $this->addErrorMessage('error.wrongCode');
            $this->redirect('index', null, null, ['pairing' => true]);
        }

        $record = $this->guard->record($account);
        $this->authenticator->pair($record, $secret, $step);
        $record->setSetupRequired(false);
        $this->repository->save($record);
        $this->secondFactorSession->forgetPendingSecret();
        if (!$this->secondFactorSession->isAnswered($account)) {
            $this->secondFactorSession->answer($account);
        }

        $this->addSuccessMessage('success.appPaired');
        $this->redirect('index');
    }

    public function removeAppAction(): void
    {
        $this->requireUnsafeHttpMethod();
        $account = $this->accountOrLeave();
        $record = $this->guard->record($account);

        $remaining = $this->guard->canUsePasskeys($record);
        if (!$this->mayRemove($remaining)) {
            $this->addErrorMessage('error.lastMethod');
            $this->redirect('index');
        }

        $record->removeAuthenticatorApp();
        $this->repository->save($record);

        $this->addSuccessMessage('success.appRemoved');
        $this->redirect('index');
    }

    public function removePasskeyAction(string $passkey = ''): void
    {
        $this->requireUnsafeHttpMethod();
        $account = $this->accountOrLeave();
        $record = $this->guard->record($account);
        $passkeys = $record->getPasskeys();
        if (!$passkeys->has($passkey)) {
            $this->redirect('index');
        }

        $remaining =
            $this->guard->canUseApp($record) ||
            ($this->secureLoginSettings->passkeysEnabled() &&
                $passkeys->count() > 1);
        if (!$this->mayRemove($remaining)) {
            $this->addErrorMessage('error.lastMethod');
            $this->redirect('index');
        }

        $record->setPasskeys($passkeys->remove($passkey));
        $this->repository->save($record);

        $this->addSuccessMessage('success.passkeyRemoved');
        $this->redirect('index');
    }

    public function renamePasskeyAction(
        string $passkey = '',
        string $name = '',
    ): void {
        $this->requireUnsafeHttpMethod();
        $account = $this->accountOrLeave();
        $record = $this->guard->record($account);
        $passkeys = $record->getPasskeys();
        $credential = $passkeys->find($passkey);
        if (
            null === $credential ||
            '' === trim($name) ||
            mb_strlen($name) > 64
        ) {
            $this->addErrorMessage('error.passkeyName');
            $this->redirect('index');
        }

        $record->setPasskeys($passkeys->replace($credential->renamed($name)));
        $this->repository->save($record);
        $this->addSuccessMessage('success.passkeyRenamed');
        $this->redirect('index');
    }

    /**
     * Under a required policy the last method cannot be removed from here: the next request
     * would send the user straight to the setup page, which is a confusing way to learn that.
     * Adding the new method first and then removing the old one works, and says what it does.
     */
    private function mayRemove(bool $somethingRemains): bool
    {
        return $somethingRemains ||
            Policy::REQUIRED !== $this->secureLoginSettings->policy()->name();
    }

    private function accountOrLeave(): Account
    {
        $account = $this->currentAccount->get();
        if (null === $account || $this->currentAccount->isImpersonating()) {
            $this->addErrorMessage('account.impersonating');
            $this->redirect('index');
        }

        return $account;
    }

    /**
     * The same base Neos' own links are built on: the configured `Neos.Flow.http.baseUri`, or
     * the request as Flow's trusted-proxies handling rewrote it, so a site behind a proxy or
     * with a configured base URI is not sent to another host, port or scheme.
     */
    private function baseUri(): string
    {
        return rtrim(
            (string) $this->baseUriProvider->getConfiguredBaseUriOrFallbackToCurrentRequest(
                $this->request->getHttpRequest(),
            ),
            '/',
        ) . '/';
    }

    private function host(): string
    {
        return strtolower(
            $this->request->getHttpRequest()->getUri()->getHost(),
        );
    }

    private static function date(?string $atom): ?\DateTimeImmutable
    {
        if (null === $atom || '' === $atom) {
            return null;
        }

        try {
            // stored in UTC, shown in the server's time zone like the rest of the backend
            return (new \DateTimeImmutable($atom))->setTimezone(
                new \DateTimeZone(date_default_timezone_get()),
            );
        } catch (\Exception) {
            return null;
        }
    }
}
