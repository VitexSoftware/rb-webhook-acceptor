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
 * Turn pending notifications into change events.
 *
 * For every account with a pending notification it downloads the transactions posted since
 * the last fetch (minus an overlap) and stores each transaction not seen before as one row of
 * `changes_cache`, which multiflexi-eventor then processes. Several notifications of one
 * account are served by a single download.
 */
final class Fetcher
{
    public const EVIDENCE = 'rb-transaction';
    public const OPERATION = 'create';
    public const TARGET = 'system';

    /**
     * RB returns transactions at most 90 days old.
     */
    public const MAX_LOOKBACK_DAYS = 89;
    private int $overlapMinutes;
    private int $initialLookbackHours;
    private int $maxAttempts;

    /**
     * @var callable(string, string): void
     */
    private $logger;

    public function __construct(
        private readonly \PDO $pdo,
        private readonly Registry $registry,
        private readonly TransactionSource $source,
        array $options = [],
    ) {
        $this->overlapMinutes = (int) ($options['overlap_minutes'] ?? \Ease\Shared::cfg('RB_FETCH_OVERLAP_MINUTES', 60));
        $this->initialLookbackHours = (int) ($options['initial_lookback_hours'] ?? \Ease\Shared::cfg('RB_INITIAL_LOOKBACK_HOURS', 24));
        $this->maxAttempts = (int) ($options['max_attempts'] ?? \Ease\Shared::cfg('RB_MAX_ATTEMPTS', 1000));
        $this->logger = $options['logger'] ?? static function (string $message, string $level): void {
            error_log('rb-webhook-acceptor '.$level.': '.$message);
        };
    }

    /**
     * Process every pending notification; returns the number of new change events.
     *
     * @param null|string $lockFile when given, the run is skipped (returns 0) if another run holds the lock
     */
    public function processPending(?string $lockFile = null): int
    {
        $lock = null;

        if ($lockFile !== null) {
            $lock = fopen($lockFile, 'cb');

            if ($lock === false || !flock($lock, \LOCK_EX | \LOCK_NB)) {
                $this->log('another fetch is running, skipped', 'debug');

                return 0;
            }
        }

        try {
            $created = 0;
            $accountIds = $this->pdo->query("SELECT DISTINCT account_id FROM rb_notification WHERE state = 'pending' AND account_id IS NOT NULL")->fetchAll(\PDO::FETCH_COLUMN);

            foreach ($accountIds as $accountId) {
                $created += $this->processAccount((int) $accountId);
            }

            $this->housekeeping();

            return $created;
        } finally {
            if (\is_resource($lock)) {
                flock($lock, \LOCK_UN);
                fclose($lock);
            }
        }
    }

    /**
     * Download and store new transactions of one account, then close its pending notifications.
     */
    public function processAccount(int $accountId, ?\DateTimeImmutable $now = null): int
    {
        $now ??= new \DateTimeImmutable();
        $account = $this->registry->accountById($accountId);
        $certificateRow = $this->registry->certificateById((int) $account['certificate_id']);

        try {
            $created = $this->fetchAccount($account, $certificateRow, $now);
        } catch (\Throwable $exception) {
            $error = mb_substr($exception::class.': '.$exception->getMessage(), 0, 2000);
            $this->registry->recordCertificateError((int) $certificateRow['id'], $error);
            $this->pdo->prepare("UPDATE rb_notification SET attempts = attempts + 1, last_error = ? WHERE account_id = ? AND state = 'pending'")
                ->execute([$error, $accountId]);
            $this->pdo->prepare("UPDATE rb_notification SET state = 'failed', processed_at = ? WHERE account_id = ? AND state = 'pending' AND attempts >= ?")
                ->execute([Database::now(), $accountId, $this->maxAttempts]);
            $this->log(sprintf('fetching %s/%s failed: %s', $account['account_number'], $account['currency'], $error), 'error');

            return 0;
        }

        $this->registry->recordCertificateError((int) $certificateRow['id'], null);
        $this->pdo->prepare("UPDATE rb_notification SET state = 'done', processed_at = ?, last_error = NULL WHERE account_id = ? AND state = 'pending' AND received_at <= ?")
            ->execute([Database::now(), $accountId, Database::now($now)]);

        return $created;
    }

    /**
     * @param array<string, mixed> $account
     * @param array<string, mixed> $certificateRow
     */
    private function fetchAccount(array $account, array $certificateRow, \DateTimeImmutable $now): int
    {
        $from = $account['last_fetched_at']
            ? (new \DateTimeImmutable((string) $account['last_fetched_at']))->modify(sprintf('-%d minutes', $this->overlapMinutes))
            : $now->modify(sprintf('-%d hours', $this->initialLookbackHours));
        $oldest = $now->modify(sprintf('-%d days', self::MAX_LOOKBACK_DAYS));

        if ($from < $oldest) {
            $from = $oldest;
        }

        $transactions = $this->source->transactions(
            $this->registry->openCertificate($certificateRow),
            (string) $certificateRow['xibmclientid'],
            (string) $account['account_number'],
            (string) $account['currency'],
            $from,
            $now,
        );

        $created = 0;
        $webhooks = $this->pendingWebhooks((int) $account['id']);
        $this->pdo->beginTransaction();

        try {
            foreach ($transactions as $transaction) {
                $entryReference = (string) ($transaction['entryReference'] ?? '');

                if ($this->storeTransaction($account, $transaction, $webhooks[$entryReference] ?? null)) {
                    ++$created;
                }
            }

            $this->pdo->prepare('UPDATE rb_account SET last_fetched_at = ? WHERE id = ?')->execute([Database::now($now), $account['id']]);
            $this->pdo->commit();
        } catch (\Throwable $exception) {
            $this->pdo->rollBack();

            throw $exception;
        }

        $this->log(sprintf('%s/%s: %d transactions read, %d new', $account['account_number'], $account['currency'], \count($transactions), $created), 'info');

        return $created;
    }

    /**
     * Store one transaction unless it was stored before; true when a change event was created.
     *
     * @param array<string, mixed>      $account
     * @param array<string, mixed>      $transaction
     * @param null|array<string, mixed> $webhook     movement of a Webhook 2.0 notification for this transaction
     */
    private function storeTransaction(array $account, array $transaction, ?array $webhook = null): bool
    {
        $entryReference = (string) ($transaction['entryReference'] ?? '');

        if ($entryReference === '') {
            $this->log('transaction without entryReference ignored', 'warning');

            return false;
        }

        $seen = $this->pdo->prepare('SELECT id FROM rb_seen_transaction WHERE account_id = ? AND entry_reference = ?');
        $seen->execute([$account['id'], $entryReference]);

        if ($seen->fetchColumn() !== false) {
            return false;
        }

        $this->pdo->prepare('INSERT INTO rb_seen_transaction (account_id, entry_reference) VALUES (?, ?)')->execute([$account['id'], $entryReference]);
        // the id of rb_seen_transaction only grows and is never reused: a safe inversion,
        // unlike MAX(changes_cache.inversion) which drops when the eventor wipes processed rows
        $inversion = (int) $this->pdo->lastInsertId();

        $context = [
            'accountNumber' => $account['account_number'],
            'currency' => $account['currency'],
            'entryReference' => $entryReference,
            'creditDebitIndication' => $transaction['creditDebitIndication'] ?? null,
            'transaction' => $transaction,
        ];

        if ($webhook !== null) {
            $context['webhook'] = $webhook;
        }

        $this->pdo->prepare('INSERT INTO changes_cache (inversion, recordid, evidence, operation, externalids, source, target, document_uri, context) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)')
            ->execute([
                $inversion,
                0,
                self::EVIDENCE,
                self::OPERATION,
                mb_substr('rb:'.$entryReference, 0, 300),
                $account['changesapi_id'],
                self::TARGET,
                mb_substr(Registry::serverUrl((string) $account['account_number'], (string) $account['currency']).'/'.$entryReference, 0, 500),
                json_encode($context, \JSON_UNESCAPED_UNICODE | \JSON_THROW_ON_ERROR),
            ]);

        return true;
    }

    /**
     * Movement payloads of pending Webhook 2.0 notifications, indexed by movement id
     * (= entryReference of the transaction list).
     *
     * @return array<string, array<string, mixed>>
     */
    private function pendingWebhooks(int $accountId): array
    {
        $stmt = $this->pdo->prepare("SELECT movement_id, payload FROM rb_notification WHERE account_id = ? AND state = 'pending' AND movement_id IS NOT NULL AND payload IS NOT NULL");
        $stmt->execute([$accountId]);
        $webhooks = [];

        foreach ($stmt->fetchAll() as $row) {
            $decoded = json_decode((string) $row['payload'], true);

            if (\is_array($decoded) && \is_array($decoded['payload'] ?? null)) {
                $webhooks[(string) $row['movement_id']] = $decoded['payload'];
            }
        }

        return $webhooks;
    }

    private function housekeeping(): void
    {
        $this->pdo->prepare("DELETE FROM rb_notification WHERE state IN ('done', 'failed') AND processed_at < ?")
            ->execute([Database::now(new \DateTimeImmutable('-30 days'))]);
        // A transaction older than the 90 day API window can never come back. The newest row
        // always stays: on SQLite a deleted maximum id could be handed out again, and the
        // eventor would skip the repeated inversion as already processed.
        $maxId = (int) $this->pdo->query('SELECT MAX(id) FROM rb_seen_transaction')->fetchColumn();
        $this->pdo->prepare('DELETE FROM rb_seen_transaction WHERE created < ? AND id < ?')
            ->execute([Database::now(new \DateTimeImmutable('-120 days')), $maxId]);
    }

    private function log(string $message, string $level): void
    {
        ($this->logger)($message, $level);
    }
}
