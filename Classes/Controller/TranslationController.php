<?php

declare(strict_types=1);

namespace Carbon\SecureBackendLogin\Controller;

use Neos\Flow\Annotations as Flow;
use Neos\Flow\I18n\Detector;
use Neos\Flow\I18n\Translator;
use Neos\Flow\Mvc\Controller\ActionController;

class TranslationController extends ActionController
{
    protected $supportedMediaTypes = ['application/json'];

    private const LABELS = [
        'challenge.or',
        'passkey.signIn',
        'challenge.passkey.button',
        'setup.passkey.button',
        'account.passkey.add',
        'passkey.waiting',
        'passkey.unsupportedPrimary',
        'passkey.unsupported',
        'passkey.unsupportedSetup',
        'error.generic',
        'pair.copy',
        'pair.copied',
        'pair.copyFailed',
    ];

    #[Flow\Inject]
    protected Translator $translator;

    #[Flow\Inject]
    protected Detector $detector;

    public function indexAction(): string
    {
        $locale = $this->detector->detectLocaleFromHttpHeader(
            $this->request->getHttpRequest()->getHeaderLine('Accept-Language'),
        );
        $labels = [];
        foreach (self::LABELS as $id) {
            $translation = $this->translator->translateById(
                $id,
                [],
                null,
                $locale,
                'Modules',
                'Carbon.SecureBackendLogin',
            );
            if (!\is_string($translation)) {
                throw new \RuntimeException(
                    sprintf(
                        'Missing secure login translation "%s" for "%s".',
                        $id,
                        $locale,
                    ),
                );
            }
            $labels[$id] = $translation;
        }

        $this->response->setContentType('application/json');
        $this->response->setHttpHeader('Cache-Control', 'no-store');
        $this->response->setHttpHeader(
            'Content-Language',
            str_replace('_', '-', (string) $locale),
        );
        $this->response->setHttpHeader('Vary', 'Accept-Language');

        return json_encode(
            $labels,
            \JSON_THROW_ON_ERROR | \JSON_UNESCAPED_SLASHES,
        );
    }
}
