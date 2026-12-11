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
 * Two generations are understood side by side:
 *
 * - Webhook 1.0: `Authorization: <Security token>` and the body
 *   `{"accountNumber":"1234567890","currencyId":"CZK"}` - only "something changed on
 *   this account", no transaction data. The transactions are fetched afterwards by
 *   {@see Fetcher}.
 * - Webhook 2.0: HMAC-SHA256/512 in X-Signature over the canonical JSON body, plus
 *   X-Signature-Timestamp and X-Webhook-Consumer-Id. The body carries the whole
 *   ACCOUNT_MOVEMENT (movementId, amount, counterparty, ...), so the movement can be
 *   matched with the transactions downloaded by {@see Fetcher}.
 */
final class HookReceiver
{
    /**
     * Webhook 2.0 sends the full movement, far more than the 1.0 hint.
     */
    public const MAX_BODY_BYTES = 65536;
    public const WEBHOOK2_EVENT = 'ACCOUNT_MOVEMENT';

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
     * @param array<string, string> $headers request headers, names in any case
     */
    public function handle(string $method, string $authorization, string $body, ?string $remoteAddr = null, array $allowedIps = [], array $headers = []): HookResult
    {
        if ($method !== 'POST') {
            return new HookResult(405, 'POST only');
        }

        if ($allowedIps !== [] && !\in_array((string) $remoteAddr, $allowedIps, true)) {
            return new HookResult(403, 'Forbidden');
        }

        if (\strlen($body) > self::MAX_BODY_BYTES) {
            return new HookResult(413, 'Payload too large');
        }

        $payload = \json_decode($body);

        if ($payload instanceof \stdClass && ($payload->meta ?? null) instanceof \stdClass && isset($payload->meta->eventType)) {
            return $this->handleWebhook2($payload, $body, \array_change_key_case($headers, \CASE_LOWER));
        }

        return $this->handleWebhook1($authorization, $body);
    }

    /**
     * Webhook 1.0: static Security token, account/currency hint only.
     */
    private function handleWebhook1(string $authorization, string $body): HookResult
    {
        $app = $this->registry->appByToken($authorization);

        if ($app === null) {
            return new HookResult(401, 'Unauthorized');
        }

        $payload = \json_decode($body, true);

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

    /**
     * Webhook 2.0: HMAC-signed ACCOUNT_MOVEMENT.
     *
     * @param array<string, string> $headers lower-cased request headers
     */
    private function handleWebhook2(\stdClass $payload, string $body, array $headers): HookResult
    {
        $signature = \trim((string) ($headers['x-signature'] ?? ''));
        $timestamp = \trim((string) ($headers['x-signature-timestamp'] ?? ''));
        $consumerId = \trim((string) ($headers['x-webhook-consumer-id'] ?? ''));

        if ($signature === '' || $timestamp === '' || $consumerId === '') {
            return new HookResult(400, 'Missing X-Signature, X-Signature-Timestamp or X-Webhook-Consumer-Id');
        }

        if (!Signature::fresh($timestamp)) {
            return new HookResult(401, 'Stale signature timestamp');
        }

        $secretRows = $this->registry->webhookSecretsForConsumer($consumerId);

        if ($secretRows === []) {
            return new HookResult(401, 'Unauthorized');
        }

        $matched = Signature::verify(Signature::canonicalize($body), $signature, \array_column($secretRows, 'secret'));

        if ($matched === null) {
            return new HookResult(401, 'Unauthorized');
        }

        $secretRow = $secretRows[0];

        foreach ($secretRows as $row) {
            if ($row['secret'] === $matched) {
                $secretRow = $row;

                break;
            }
        }

        $appId = (int) $secretRow['app_id'];

        if ((string) $payload->meta->eventType !== self::WEBHOOK2_EVENT) {
            return new HookResult(400, 'Unsupported event type');
        }

        $eventId = \is_string($payload->meta->eventId ?? null) ? $payload->meta->eventId : '';

        if ($eventId === '' || \strlen($eventId) > 64) {
            return new HookResult(400, 'Missing meta.eventId');
        }

        $movement = $payload->payload ?? null;

        if (!$movement instanceof \stdClass) {
            return new HookResult(400, 'Missing payload');
        }

        $movementId = \is_string($movement->movementId ?? null) ? $movement->movementId : '';
        $bban = $movement->bbanAccount ?? null;
        $accountNumber = $bban instanceof \stdClass && \is_string($bban->accountNumber ?? null) ? $bban->accountNumber : '';
        $prefix = $bban instanceof \stdClass && \is_string($bban->prefix ?? null) ? $bban->prefix : null;
        $currency = $bban instanceof \stdClass && \is_string($bban->currency ?? null) ? strtoupper($bban->currency) : '';

        if ($movementId === '' || \strlen($movementId) > 64
            || !\preg_match('/^[0-9]{1,10}$/', $accountNumber)
            || ($prefix !== null && !\preg_match('/^[0-9]{1,6}$/', $prefix))
            || !\preg_match('/^[A-Z]{3}$/', $currency)) {
            return new HookResult(400, 'Unexpected ACCOUNT_MOVEMENT payload');
        }

        // A retry carries the same meta.eventId with a new meta.attemptId.
        $existing = $this->pdo->prepare('SELECT id FROM rb_notification WHERE event_id = ?');
        $existing->execute([$eventId]);
        $duplicateId = $existing->fetchColumn();

        if ($duplicateId !== false) {
            return new HookResult(200, 'Duplicate', (int) $duplicateId, 'duplicate');
        }

        $account = $this->registry->accountByBban($prefix, $accountNumber, $currency, $appId);
        $state = $account === null ? 'unknown_account' : 'pending';
        $attemptId = \is_string($payload->meta->attemptId ?? null) ? $payload->meta->attemptId : null;

        try {
            $this->pdo->prepare('INSERT INTO rb_notification (app_id, account_id, account_number, currency, received_at, state, event_id, attempt_id, movement_id, payload, source) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)')
                ->execute([
                    $appId,
                    $account['id'] ?? null,
                    $account['account_number'] ?? $accountNumber,
                    $currency,
                    Database::now(),
                    $state,
                    $eventId,
                    $attemptId,
                    $movementId,
                    $body,
                    'v2',
                ]);
        } catch (\PDOException $exception) {
            // the same event delivered twice at the same moment
            $existing->execute([$eventId]);
            $duplicateId = $existing->fetchColumn();

            if ($duplicateId !== false) {
                return new HookResult(200, 'Duplicate', (int) $duplicateId, 'duplicate');
            }

            throw $exception;
        }

        return new HookResult(200, 'OK', (int) $this->pdo->lastInsertId(), $state);
    }
}
