<?php

declare(strict_types=1);

namespace Carbon\SecureBackendLogin\Domain\Repository;

use Carbon\SecureBackendLogin\Domain\Model\PolicySetting;
use Neos\Flow\Annotations as Flow;
use Neos\Flow\Persistence\Repository;

/**
 * Adapted from calmfox/neos-two-factor-package (MIT).
 *
 * @Flow\Scope("singleton")
 */
class PolicySettingRepository extends Repository
{
    public function current(): ?PolicySetting
    {
        $setting = $this->createQuery()->setLimit(1)->execute()->getFirst();

        return $setting instanceof PolicySetting ? $setting : null;
    }
}
