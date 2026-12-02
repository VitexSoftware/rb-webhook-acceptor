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

namespace VitexSoftware\Raiffeisenbank\Acceptor\Test;

use VitexSoftware\Raiffeisenbank\Acceptor\Certificate;
use VitexSoftware\Raiffeisenbank\Acceptor\TransactionSource;

final class FakeTransactionSource implements TransactionSource
{
    /**
     * @var list<array{account: string, currency: string, from: \DateTimeInterface, to: \DateTimeInterface, clientId: string}>
     */
    public array $calls = [];

    /**
     * @param list<array<string, mixed>>                           $transactions
     * @param list<array{accountNumber: string, currency: string}> $accounts
     */
    public function __construct(
        public array $transactions = [],
        public array $accounts = [],
        public ?\Throwable $failure = null,
    ) {
    }

    public function transactions(Certificate $certificate, string $clientId, string $accountNumber, string $currency, \DateTimeInterface $from, \DateTimeInterface $to): array
    {
        $this->calls[] = ['account' => $accountNumber, 'currency' => $currency, 'from' => $from, 'to' => $to, 'clientId' => $clientId];

        if ($this->failure !== null) {
            throw $this->failure;
        }

        return $this->transactions;
    }

    public function accounts(Certificate $certificate, string $clientId): array
    {
        return $this->accounts;
    }

    /**
     * @return array<string, mixed>
     */
    public static function transaction(string $entryReference, float $amount = 100.0, string $direction = 'CRDT'): array
    {
        return [
            'entryReference' => $entryReference,
            'amount' => ['value' => $amount, 'currency' => 'CZK'],
            'creditDebitIndication' => $direction,
            'bookingDate' => '2026-12-02T10:00:00.000Z',
            'entryDetails' => ['transactionDetails' => ['remittanceInformation' => ['creditorReferenceInformation' => ['variable' => '2026001']]]],
        ];
    }
}
