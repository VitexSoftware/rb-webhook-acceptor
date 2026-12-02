<?php

declare(strict_types=1);

/**
 * This file is part of the MultiFlexi package
 *
 * https://github.com/VitexSoftware/rb-webhook-acceptor
 *
 * (c) Vítězslav Dvořák <http://vitexsoftware.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace VitexSoftware\Raiffeisenbank\Acceptor;

/**
 * Outcome of one webhook call.
 */
final class HookResult
{
    public function __construct(
        public readonly int $status,
        public readonly string $message,
        public readonly ?int $notificationId = null,
        public readonly ?string $state = null,
    ) {
    }
}
