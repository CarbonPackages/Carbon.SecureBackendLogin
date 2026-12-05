<?php

declare(strict_types=1);

namespace Carbon\SecureBackendLogin\Security;

use Carbon\SecureBackendLogin\Service\Settings;
use Neos\Flow\Annotations as Flow;
use Neos\Flow\Security\Account;
use Neos\Flow\Security\AccountRepository;
use Neos\Flow\Security\Authentication\AuthenticationProviderManager;
use Neos\Flow\Security\Authentication\TokenInterface;
use Neos\Flow\Security\Context as SecurityContext;
use Neos\Flow\Session\SessionManagerInterface;
use Neos\Flow\SignalSlot\Dispatcher;

/**
 * Signs an account in after its passkey has been verified, without a password.
 *
 * The verified assertion already proves possession of the key and, through the required user
 * verification, the person holding it — the same two things a password and a second factor
 * prove. So the account is authenticated on the regular 'Neos.Neos:Backend' token: the whole
 * backend already trusts that token, whatever request patterns other packages add to it, and
 * signing out and session handling keep working exactly as with a password.
 *
 * The bookkeeping Flow's AuthenticationProviderManager would do is done here: the session is
 * started, tagged with the account (so an administrator's reset can end it), given a new id
 * against fixation, and the 'authenticatedToken' signal is sent so everything listening to
 * logins (including our own session state) hears this one too.
 *
 * @Flow\Scope("singleton")
 */
class PasskeyLoginService
{
    /**
     * @Flow\Inject
     * @var SecurityContext
     */
    protected $securityContext;

    /**
     * @Flow\Inject
     * @var SessionManagerInterface
     */
    protected $sessionManager;

    /**
     * @Flow\Inject
     * @var AccountRepository
     */
    protected $accountRepository;

    /**
     * @Flow\Inject
     * @var Settings
     */
    protected $settings;

    /**
     * @Flow\Inject
     * @var Dispatcher
     */
    protected $signalDispatcher;

    /** Whether this account may sign in with a passkey at all. */
    public function mayAuthenticate(Account $account): bool
    {
        return $account->isActive() &&
            \in_array(
                $account->getAuthenticationProviderName(),
                $this->settings->authenticationProviders(),
                true,
            );
    }

    /**
     * @return bool whether the account's token was found and authenticated
     */
    public function authenticate(Account $account): bool
    {
        if (!$this->mayAuthenticate($account)) {
            return false;
        }

        $token = $this->tokenFor($account->getAuthenticationProviderName());
        if (null === $token) {
            return false;
        }

        $token->setAccount($account);
        $token->setAuthenticationStatus(
            TokenInterface::AUTHENTICATION_SUCCESSFUL,
        );

        $session = $this->sessionManager->getCurrentSession();
        if (!$session->isStarted()) {
            $session->start();
        }
        $this->securityContext->withoutAuthorizationChecks(function () use (
            $account,
            $session,
        ): void {
            $session->addTag(
                $this->securityContext->getSessionTagForAccount($account),
            );
        });
        // the session carries more privilege than a moment ago: any id learned before must die
        $session->renewId();

        $account->authenticationAttempted(
            TokenInterface::AUTHENTICATION_SUCCESSFUL,
        );
        $this->accountRepository->update($account);

        // whatever listens to password logins hears a passkey login too
        $this->signalDispatcher->dispatch(
            AuthenticationProviderManager::class,
            'authenticatedToken',
            [$token],
        );

        return true;
    }

    private function tokenFor(string $providerName): ?TokenInterface
    {
        foreach ($this->securityContext->getAuthenticationTokens() as $token) {
            if ($token->getAuthenticationProviderName() === $providerName) {
                return $token;
            }
        }

        return null;
    }
}
