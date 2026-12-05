<?php

declare(strict_types=1);

namespace Carbon\SecureBackendLogin\Controller;

use Neos\Error\Messages\Message;
use Neos\Flow\Annotations as Flow;
use Neos\Flow\I18n\Translator;
use Neos\Neos\Controller\Module\AbstractModuleController;

abstract class ExtendedModuleController extends AbstractModuleController
{
    #[Flow\Inject]
    protected Translator $translator;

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
