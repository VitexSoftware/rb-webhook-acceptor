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
 * Where transactions and accounts come from (the RB Premium API in production).
 */
interface TransactionSource
{
    /**
     * Posted transactions of one account and currency within [$from, $to].
     *
     * @return list<array<string, mixed>> transactions as decoded JSON objects (each has 'entryReference')
     */
    public function transactions(Certificate $certificate, string $clientId, string $accountNumber, string $currency, \DateTimeInterface $from, \DateTimeInterface $to): array;

    /**
     * Accounts and currency folders reachable through the certificate.
     *
     * @return list<array{accountNumber: string, currency: string}>
     */
    public function accounts(Certificate $certificate, string $clientId): array;
}
