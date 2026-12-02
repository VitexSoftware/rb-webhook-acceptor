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

use VitexSoftware\Raiffeisenbank\ApiClient;
use VitexSoftware\Raiffeisenbank\PremiumAPI\GetAccountBalanceApi;
use VitexSoftware\Raiffeisenbank\PremiumAPI\GetAccountsApi;
use VitexSoftware\Raiffeisenbank\PremiumAPI\GetTransactionListApi;

/**
 * Transactions and accounts read from the RB Premium API (vitexsoftware/rbczpremiumapi).
 *
 * The library enforces the per-certificate rate limits (shared with other MultiFlexi jobs
 * through RBAPI_RATE_LIMIT_JSON_FILE) and the 4 req/s cap of Get Transaction List.
 */
final class RbTransactionSource implements TransactionSource
{
    public const DATE_FORMAT = 'Y-m-d\TH:i:s.v\Z';
    public const MAX_PAGES = 500;

    public function __construct(private readonly bool $mocking = false)
    {
    }

    public function transactions(Certificate $certificate, string $clientId, string $accountNumber, string $currency, \DateTimeInterface $from, \DateTimeInterface $to): array
    {
        return $certificate->withTemporaryFile(function (string $certPath) use ($certificate, $clientId, $accountNumber, $currency, $from, $to): array {
            $api = new GetTransactionListApi($this->client($certPath, $certificate, $clientId));
            $utc = new \DateTimeZone('UTC');
            $fromUtc = \DateTimeImmutable::createFromInterface($from)->setTimezone($utc)->format(self::DATE_FORMAT);
            $toUtc = \DateTimeImmutable::createFromInterface($to)->setTimezone($utc)->format(self::DATE_FORMAT);
            $transactions = [];
            $page = 1;

            do {
                $result = $api->getTransactionList(self::requestId(), $accountNumber, $currency, $fromUtc, $toUtc, $page);

                foreach ((array) $result->getTransactions() as $transaction) {
                    $transactions[] = self::toArray($transaction);
                }

                $lastPage = $result->getLastPage() !== false;
                ++$page;
            } while (!$lastPage && $page <= self::MAX_PAGES);

            return $transactions;
        });
    }

    public function accounts(Certificate $certificate, string $clientId): array
    {
        return $certificate->withTemporaryFile(function (string $certPath) use ($certificate, $clientId): array {
            $client = $this->client($certPath, $certificate, $clientId);
            $accountsApi = new GetAccountsApi($client);
            $balanceApi = new GetAccountBalanceApi($client);
            $found = [];
            $page = 1;

            do {
                $result = $accountsApi->getAccounts(self::requestId(), $page, 50);

                foreach ((array) $result->getAccounts() as $account) {
                    $number = (string) $account->getAccountNumber();
                    $currencies = [(string) $account->getMainCurrency()];

                    // an account can hold several currency folders, each notified separately
                    foreach ((array) $balanceApi->getBalance(self::requestId(), $number)->getCurrencyFolders() as $folder) {
                        $currencies[] = (string) $folder->getCurrency();
                    }

                    foreach (array_unique(array_filter($currencies)) as $currency) {
                        $found[] = ['accountNumber' => $number, 'currency' => strtoupper($currency)];
                    }
                }

                ++$page;
            } while ($result->getLast() === false && $page <= self::MAX_PAGES);

            return $found;
        });
    }

    private function client(string $certPath, Certificate $certificate, string $clientId): ApiClient
    {
        return new ApiClient([
            'clientid' => $clientId,
            'cert' => [$certPath, $certificate->password],
            'mocking' => $this->mocking,
        ]);
    }

    private static function requestId(): string
    {
        return 'rbwa-'.bin2hex(random_bytes(12));
    }

    /**
     * @return array<string, mixed>
     */
    private static function toArray(mixed $model): array
    {
        return (array) json_decode((string) json_encode($model), true);
    }
}
