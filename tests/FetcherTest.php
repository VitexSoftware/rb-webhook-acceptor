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

use VitexSoftware\Raiffeisenbank\Acceptor\Fetcher;
use VitexSoftware\Raiffeisenbank\Acceptor\HookReceiver;
use VitexSoftware\Raiffeisenbank\Outage\OutageException;

final class FetcherTest extends DatabaseTestCase
{
    private const BODY = '{"accountNumber":"1234567890","currencyId":"CZK"}';

    public function testNewTransactionsBecomeChangeEvents(): void
    {
        [$token] = $this->seedAccount();
        $this->notify($token);
        $source = new FakeTransactionSource([FakeTransactionSource::transaction('A1'), FakeTransactionSource::transaction('A2', 50.0, 'DBIT')]);

        $this->assertSame(2, $this->fetcher($source)->processPending());

        $rows = $this->pdo->query('SELECT c.*, s.serverurl FROM changes_cache c JOIN changesapi s ON s.id = c.source ORDER BY inversion')->fetchAll();
        $this->assertCount(2, $rows);
        $this->assertSame('rb-transaction', $rows[0]['evidence']);
        $this->assertSame('create', $rows[0]['operation']);
        $this->assertSame('rb://1234567890/CZK', $rows[0]['serverurl']);
        $this->assertSame('rb:A1', $rows[0]['externalids']);
        $this->assertSame('rb://1234567890/CZK/A1', $rows[0]['document_uri']);
        $context = json_decode((string) $rows[1]['context'], true);
        $this->assertSame('DBIT', $context['creditDebitIndication']);
        $this->assertSame(50.0, (float) $context['transaction']['amount']['value']);
        $this->assertGreaterThan((int) $rows[0]['inversion'], (int) $rows[1]['inversion']);
        $this->assertSame(1, $this->rows('rb_notification', "state = 'done'"));
        $this->assertSame('client-id-1', $source->calls[0]['clientId']);
    }

    public function testSeveralNotificationsOfOneAccountNeedOneDownload(): void
    {
        [$token] = $this->seedAccount();
        $this->notify($token);
        $this->notify($token);
        $this->notify($token);
        $source = new FakeTransactionSource([FakeTransactionSource::transaction('A1')]);

        $this->fetcher($source)->processPending();

        $this->assertCount(1, $source->calls);
        $this->assertSame(3, $this->rows('rb_notification', "state = 'done'"));
    }

    public function testTransactionsSeenBeforeAreNotRepeated(): void
    {
        [$token] = $this->seedAccount();
        $source = new FakeTransactionSource([FakeTransactionSource::transaction('A1')]);
        $this->notify($token);
        $this->fetcher($source)->processPending();

        // the overlap window returns A1 again together with a new A2
        $source->transactions[] = FakeTransactionSource::transaction('A2');
        $this->notify($token);
        $this->assertSame(1, $this->fetcher($source)->processPending());
        $this->assertSame(2, $this->rows('changes_cache'));
    }

    public function testInversionKeepsGrowingAfterTheEventorWipesRows(): void
    {
        [$token] = $this->seedAccount();
        $source = new FakeTransactionSource([FakeTransactionSource::transaction('A1')]);
        $this->notify($token);
        $this->fetcher($source)->processPending();
        $first = (int) $this->pdo->query('SELECT inversion FROM changes_cache')->fetchColumn();
        $this->pdo->exec('DELETE FROM changes_cache'); // what multiflexi-eventor does after processing

        $source->transactions = [FakeTransactionSource::transaction('A2')];
        $this->notify($token);
        $this->fetcher($source)->processPending();

        $this->assertGreaterThan($first, (int) $this->pdo->query('SELECT inversion FROM changes_cache')->fetchColumn());
    }

    public function testFetchWindowStartsAtLastFetchMinusOverlap(): void
    {
        [$token, $accountId] = $this->seedAccount();
        $this->pdo->prepare('UPDATE rb_account SET last_fetched_at = ? WHERE id = ?')->execute(['2026-12-02 10:00:00', $accountId]);
        $this->notify($token);
        $source = new FakeTransactionSource();

        $this->fetcher($source, ['overlap_minutes' => 30])->processAccount($accountId, new \DateTimeImmutable('2026-12-02 12:00:00'));

        $this->assertSame('2026-12-02 09:30:00', $source->calls[0]['from']->format('Y-m-d H:i:s'));
        $this->assertSame('2026-12-02 12:00:00', $this->registry->accountById($accountId)['last_fetched_at']);
    }

    public function testFirstFetchLooksBackAndNeverPastNinetyDays(): void
    {
        [, $accountId] = $this->seedAccount();
        $source = new FakeTransactionSource();
        $now = new \DateTimeImmutable('2026-12-02 12:00:00');

        $this->fetcher($source, ['initial_lookback_hours' => 24 * 365])->processAccount($accountId, $now);

        $this->assertSame($now->modify('-89 days')->format('Y-m-d H:i:s'), $source->calls[0]['from']->format('Y-m-d H:i:s'));
    }

    public function testApiFailureKeepsNotificationPending(): void
    {
        [$token] = $this->seedAccount();
        $this->notify($token);
        $source = new FakeTransactionSource([], [], new OutageException('Raiffeisenbank API gateway is reporting an outage', 500));

        $this->assertSame(0, $this->fetcher($source)->processPending());

        $notification = $this->pdo->query('SELECT * FROM rb_notification')->fetch();
        $this->assertSame('pending', $notification['state']);
        $this->assertSame(1, (int) $notification['attempts']);
        $this->assertStringContainsString('outage', (string) $notification['last_error']);
        $this->assertNotNull($this->registry->certificates()[0]['last_error']);
        $this->assertNull($this->registry->accountById(1)['last_fetched_at']);

        // the next run succeeds and clears the error
        $source->failure = null;
        $source->transactions = [FakeTransactionSource::transaction('A1')];
        $this->assertSame(1, $this->fetcher($source)->processPending());
        $this->assertNull($this->registry->certificates()[0]['last_error']);
    }

    public function testGivesUpAfterMaxAttempts(): void
    {
        [$token] = $this->seedAccount();
        $this->notify($token);
        $source = new FakeTransactionSource([], [], new \RuntimeException('Certificate is blocked'));

        $this->fetcher($source, ['max_attempts' => 2])->processPending();
        $this->fetcher($source, ['max_attempts' => 2])->processPending();

        $this->assertSame(1, $this->rows('rb_notification', "state = 'failed'"));
    }

    public function testConcurrentRunIsSkipped(): void
    {
        [$token] = $this->seedAccount();
        $this->notify($token);
        $lockFile = tempnam(sys_get_temp_dir(), 'rblock');
        $held = fopen($lockFile, 'cb');
        flock($held, \LOCK_EX);
        $source = new FakeTransactionSource([FakeTransactionSource::transaction('A1')]);

        try {
            $this->assertSame(0, $this->fetcher($source)->processPending($lockFile));
            $this->assertSame([], $source->calls);
        } finally {
            flock($held, \LOCK_UN);
            fclose($held);
            unlink($lockFile);
        }
    }

    public function testWebhook2MovementIsMergedIntoTheChangeEvent(): void
    {
        $this->seedWebhook2();
        $this->assertSame(200, $this->receiveWebhook2(self::webhook2Body(movementId: 'A1'))->status);
        $source = new FakeTransactionSource([FakeTransactionSource::transaction('A1'), FakeTransactionSource::transaction('A2')]);

        $this->assertSame(2, $this->fetcher($source)->processPending());

        $contexts = $this->pdo->query('SELECT context FROM changes_cache ORDER BY inversion')->fetchAll(\PDO::FETCH_COLUMN);
        $withWebhook = json_decode((string) $contexts[0], true);
        $this->assertSame('A1', $withWebhook['webhook']['movementId']);
        $this->assertSame('BOOKED', $withWebhook['webhook']['status']);
        $withoutWebhook = json_decode((string) $contexts[1], true);
        $this->assertArrayNotHasKey('webhook', $withoutWebhook);
    }

    private function notify(string $token): void
    {
        $this->assertSame(200, (new HookReceiver($this->pdo, $this->registry))->handle('POST', $token, self::BODY)->status);
    }

    /**
     * @param array<string, mixed> $options
     */
    private function fetcher(FakeTransactionSource $source, array $options = []): Fetcher
    {
        return new Fetcher($this->pdo, $this->registry, $source, $options + ['logger' => static function (): void {
        }]);
    }
}
