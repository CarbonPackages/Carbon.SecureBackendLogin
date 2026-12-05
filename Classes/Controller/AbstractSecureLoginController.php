<?php

declare(strict_types=1);

namespace Carbon\SecureBackendLogin\Controller;

use Carbon\SecureBackendLogin\Core\Http\Paths;
use Carbon\SecureBackendLogin\Core\Policy\Policy;
use Carbon\SecureBackendLogin\Domain\Repository\SecondFactorRepository;
use Carbon\SecureBackendLogin\Passkey\Ceremony;
use Carbon\SecureBackendLogin\Service\Assets;
use Carbon\SecureBackendLogin\Service\CurrentAccount;
use Carbon\SecureBackendLogin\Service\Guard;
use Carbon\SecureBackendLogin\Service\SecondFactorSession;
use Carbon\SecureBackendLogin\Service\Settings;
use Neos\Error\Messages\Message;
use Neos\Flow\Annotations as Flow;
use Neos\Flow\Http\BaseUriProvider;
use Neos\Flow\I18n\Translator;
use Neos\Flow\Mvc\Controller\ActionController;
use Neos\Flow\Security\Account;
use Neos\Flow\Security\Authentication\AuthenticationManagerInterface;
use Neos\Flow\Security\Context as SecurityContext;
use Neos\Neos\Controller\BackendUserTranslationTrait;
use Neos\Neos\Domain\Service\UserService;

/**
 * What the pages between the password and the backend have in common: who is signing in,
 * where they go next, and how the page speaks to them.
 *
 * Adapted from calmfox/neos-two-factor-package (MIT).
 */
abstract class AbstractSecureLoginController extends ActionController
{
    // the pages speak the language the user chose for the backend, as Neos' own do
    use BackendUserTranslationTrait;

    /** The pages answer browsers; the passkey endpoints answer the pages' script. */
    protected $supportedMediaTypes = ['text/html', 'application/json'];

    #[Flow\Inject]
    protected CurrentAccount $currentAccount;

    #[Flow\Inject]
    protected Guard $guard;

    #[Flow\Inject]
    protected SecondFactorSession $secondFactorSession;

    #[Flow\Inject]
    protected SecondFactorRepository $repository;

    #[Flow\Inject]
    protected Settings $secureLoginSettings;

    #[Flow\Inject]
    protected Ceremony $ceremony;

    #[Flow\Inject]
    protected BaseUriProvider $baseUriProvider;

    #[Flow\Inject]
    protected UserService $userService;

    #[Flow\Inject]
    protected AuthenticationManagerInterface $authenticationManager;

    #[Flow\Inject]
    protected Translator $translator;

    #[Flow\Inject]
    protected Assets $assets;

    #[Flow\Inject]
    protected SecurityContext $securityContext;

    /** @var array<string,mixed> */
    #[Flow\InjectConfiguration('userInterface.backendLoginForm', 'Neos.Neos')]
    protected array $loginForm = [];

    /** A CSRF token for the page's script, which posts JSON. */
    protected function csrfToken(): string
    {
        return $this->securityContext->getCsrfProtectionToken();
    }

    /** The account signing in; a request without one goes back to Neos' sign-in page. */
    protected function account(): Account
    {
        $account = $this->currentAccount->get();
        if (null === $account) {
            $this->redirect('index', 'Login', 'Neos.Neos');
        }

        return $account;
    }

    /**
     * Anybody not at the step this page is for goes to where they are actually needed: the
     * setup, the challenge, or on into the backend.
     */
    protected function continueUnless(Account $account, string $expected): void
    {
        $next = $this->guard->next($account);
        if ($next === $expected) {
            return;
        }
        if (Policy::SET_UP === $next) {
            $this->goTo(Paths::SETUP);
        }
        if (Policy::ANSWER === $next) {
            $this->goTo(Paths::CHALLENGE);
        }
        $this->redirectToUri($this->onwardUri());
    }

    /** One of our own pages. */
    protected function goTo(string $page): never
    {
        $this->redirectToUri($this->pageUri($page));
    }

    protected function pageUri(string $page): string
    {
        return $this->baseUri() . Paths::path($page);
    }

    /**
     * Where to go once nothing more is required: the page the guard interrupted, if it was on
     * this site, otherwise the backend's start page.
     */
    protected function onwardUri(): string
    {
        $destination = $this->secondFactorSession->takeDestination();
        if (
            null !== $destination &&
            str_starts_with($destination, $this->baseUri()) &&
            !str_contains($destination, '/' . Paths::PREFIX . '/')
        ) {
            return $destination;
        }

        return $this->uriBuilder
            ->reset()
            ->setCreateAbsoluteUri(true)
            ->uriFor('index', [], 'Backend\Backend', 'Neos.Neos');
    }

    /**
     * The same base Neos' own links are built on: the configured `Neos.Flow.http.baseUri`, or
     * the request as Flow's trusted-proxies handling rewrote it, so a site behind a proxy or
     * with a configured base URI is not sent to another host, port or scheme.
     */
    protected function baseUri(): string
    {
        return rtrim(
            (string) $this->baseUriProvider->getConfiguredBaseUriOrFallbackToCurrentRequest(
                $this->request->getHttpRequest(),
            ),
            '/',
        ) . '/';
    }

    protected function host(): string
    {
        return strtolower(
            $this->request->getHttpRequest()->getUri()->getHost(),
        );
    }

    /** What the person is called in Neos, for the passkey dialog and the page greeting. */
    protected function displayName(Account $account): string
    {
        $user = $this->userService->getUser(
            $account->getAccountIdentifier(),
            $account->getAuthenticationProviderName(),
        );
        $label = null !== $user ? trim((string) $user->getLabel()) : '';

        return '' !== $label ? $label : $account->getAccountIdentifier();
    }

    /** @return array<string, mixed> */
    protected function pageLook(): array
    {
        return [
            'flashMessages' => $this->controllerContext
                ->getFlashMessageContainer()
                ->getMessagesAndFlush(),
        ];
    }

    /** @param array<string, mixed> $data */
    protected function json(array $data, int $status = 200): string
    {
        $this->response->setStatusCode($status);
        $this->response->setContentType('application/json');
        $this->response->setHttpHeader('Cache-Control', 'no-store');

        return (string) json_encode($data, \JSON_UNESCAPED_SLASHES);
    }

    /**
     * The JSON body the passkey script posted. Read directly rather than mapped to action
     * arguments: the browser's response is a nested structure of base64 strings, and nothing
     * about it should pass through a type converter.
     *
     * @return array<string, mixed>
     */
    protected function body(): array
    {
        $body = $this->request->getHttpRequest()->getParsedBody();
        if (!\is_array($body)) {
            $body = json_decode(
                (string) $this->request->getHttpRequest()->getBody(),
                true,
            );
        }

        return \is_array($body) ? $body : [];
    }

    protected function addInfoMessage(string $id, array $arguments = []): void
    {
        $this->addFlashMessage(
            $this->translate($id, $arguments),
            '',
            Message::SEVERITY_NOTICE,
        );
    }

    protected function addSuccessMessage(
        string $id,
        array $arguments = [],
    ): void {
        $this->addFlashMessage(
            $this->translate($id, $arguments),
            '',
            Message::SEVERITY_OK,
        );
    }

    protected function addErrorMessage(string $id, array $arguments = []): void
    {
        $this->addFlashMessage(
            $this->translate($id, $arguments),
            '',
            Message::SEVERITY_ERROR,
        );
    }

    protected function addWarningMessage(
        string $id,
        array $arguments = [],
    ): void {
        $this->addFlashMessage(
            $this->translate($id, $arguments),
            '',
            Message::SEVERITY_WARNING,
        );
    }

    protected function translate(string $id, array $arguments = []): string
    {
        return (string) $this->translator->translateById(
            $id,
            $arguments,
            null,
            null,
            'Modules',
            'Carbon.SecureBackendLogin',
        );
    }
}
