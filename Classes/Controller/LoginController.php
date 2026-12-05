<?php

declare(strict_types=1);

namespace Carbon\SecureBackendLogin\Controller;

use Carbon\SecureBackendLogin\Passkey\PasskeyException;
use Carbon\SecureBackendLogin\Security\PasskeyLoginService;
use Neos\Flow\Annotations as Flow;

/**
 * Signing in with a passkey instead of a password, from Neos' own login page.
 *
 * Both endpoints answer the login page's script in JSON and are open to anybody: that is the
 * point, nobody is signed in yet. What they hand out is only ever a challenge, and what they
 * accept has to carry a signature over that challenge which only a paired device can produce.
 */
class LoginController extends AbstractSecureLoginController
{
    #[Flow\Inject]
    protected PasskeyLoginService $passkeyLogin;

    /**
     * Options for navigator.credentials.get() with discoverable credentials: the browser picks
     * the account from the keys it holds for this site.
     */
    #[Flow\SkipCsrfProtection]
    public function optionsAction(): string
    {
        try {
            return $this->json([
                'options' => $this->ceremony->passwordlessOptions(
                    $this->request->getHttpRequest(),
                ),
            ]);
        } catch (PasskeyException $exception) {
            return $this->json(
                ['error' => $this->translate($exception->messageId())],
                400,
            );
        }
    }

    /**
     * The signed assertion. A valid one signs the account in on the regular backend token, and
     * counts as both factors: the key proves possession, the required user verification proves
     * the person holding it.
     */
    #[Flow\SkipCsrfProtection]
    public function verifyAction(): string
    {
        $body = $this->body();

        try {
            $record = $this->ceremony->verifyPasswordless(
                $this->request->getHttpRequest(),
                \is_array($body['credential'] ?? null)
                    ? $body['credential']
                    : [],
            );
        } catch (PasskeyException $exception) {
            return $this->json(
                ['error' => $this->translate($exception->messageId())],
                400,
            );
        }

        $account = $record->getAccount();
        if (!$this->passkeyLogin->authenticate($account)) {
            return $this->json(
                ['error' => $this->translate('error.passkeyRejected')],
                403,
            );
        }

        // the counter and the date of last use; the sign-in itself does not depend on this write
        $this->repository->save($record);
        // a verified passkey answers the second factor as well; do not ask again in this sign-in
        $this->secondFactorSession->answer($account);

        return $this->json(['redirect' => $this->onwardUri()]);
    }
}
