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
 * Accept one webhook call from the RB Premium API.
 *
 * RB sends `POST <our URL>` with `Authorization: <Security token>` and the body
 * `{"accountNumber":"1234567890","currencyId":"CZK"}` - only "something changed on this
 * account", no transaction data. The call is stored as a pending notification; the
 * transactions are fetched afterwards by {@see Fetcher}.
 */
final class HookReceiver
{
    public const MAX_BODY_BYTES = 4096;

    public function __construct(
        private readonly \PDO $pdo,
        private readonly Registry $registry,
    ) {
    }

    /**
     * @param string       $method        HTTP method
     * @param string       $authorization value of the Authorization header ('' when missing)
     * @param string       $body          raw request body
     * @param null|string  $remoteAddr    client address, checked against $allowedIps
     * @param list<string> $allowedIps    optional allowlist (exact addresses); empty = anyone
     */
    public function handle(string $method, string $authorization, string $body, ?string $remoteAddr = null, array $allowedIps = []): HookResult
    {
        if ($method !== 'POST') {
            return new HookResult(405, 'POST only');
        }

        if ($allowedIps !== [] && !\in_array((string) $remoteAddr, $allowedIps, true)) {
            return new HookResult(403, 'Forbidden');
        }

        $app = $this->registry->appByToken($authorization);

        if ($app === null) {
            return new HookResult(401, 'Unauthorized');
        }

        if (\strlen($body) > self::MAX_BODY_BYTES) {
            return new HookResult(413, 'Payload too large');
        }

        $payload = json_decode($body, true);

        if (!\is_array($payload)
            || !\is_string($payload['accountNumber'] ?? null) || !preg_match('/^[0-9-]{1,34}$/', $payload['accountNumber'])
            || !\is_string($payload['currencyId'] ?? null) || !preg_match('/^[A-Za-z]{3}$/', $payload['currencyId'])) {
            return new HookResult(400, 'Expected {"accountNumber":"...","currencyId":"..."}');
        }

        $accountNumber = $payload['accountNumber'];
        $currency = strtoupper($payload['currencyId']);
        $account = $this->registry->account($accountNumber, $currency, (int) $app['id']);

        // An unknown account still gets 200: the bank must not keep retrying a call we
        // cannot serve yet. `account:sync` resolves it once the certificate is registered.
        $state = $account === null ? 'unknown_account' : 'pending';
        $this->pdo->prepare('INSERT INTO rb_notification (app_id, account_id, account_number, currency, received_at, state) VALUES (?, ?, ?, ?, ?, ?)')
            ->execute([$app['id'], $account['id'] ?? null, $accountNumber, $currency, Database::now(), $state]);

        return new HookResult(200, 'OK', (int) $this->pdo->lastInsertId(), $state);
    }
}
