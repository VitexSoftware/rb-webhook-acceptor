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

use VitexSoftware\Raiffeisenbank\Acceptor\HookReceiver;
use VitexSoftware\Raiffeisenbank\Acceptor\Signature;

final class HookReceiverTest extends DatabaseTestCase
{
    private const BODY = '{"accountNumber":"1234567890","currencyId":"CZK"}';

    public function testValidCallIsStoredAsPending(): void
    {
        [$token, $accountId] = $this->seedAccount();
        $result = $this->receiver()->handle('POST', $token, self::BODY);

        $this->assertSame(200, $result->status);
        $this->assertSame('pending', $result->state);
        $this->assertSame(1, $this->rows('rb_notification', "state = 'pending' AND account_id = ".$accountId));
    }

    public function testBearerPrefixIsAccepted(): void
    {
        [$token] = $this->seedAccount();

        $this->assertSame(200, $this->receiver()->handle('POST', 'Bearer '.$token, self::BODY)->status);
    }

    public function testWrongOrMissingTokenIsRejected(): void
    {
        $this->seedAccount();

        $this->assertSame(401, $this->receiver()->handle('POST', 'wrong', self::BODY)->status);
        $this->assertSame(401, $this->receiver()->handle('POST', '', self::BODY)->status);
        $this->assertSame(0, $this->rows('rb_notification'));
    }

    public function testEachAppIsIdentifiedByItsOwnToken(): void
    {
        [$firstToken] = $this->seedAccount();
        $secondToken = $this->registry->addApp('second', 'client-id-2');

        $this->receiver()->handle('POST', $secondToken, self::BODY);
        $this->receiver()->handle('POST', $firstToken, self::BODY);

        $apps = $this->pdo->query('SELECT a.name FROM rb_notification n JOIN rb_app a ON a.id = n.app_id ORDER BY n.id')->fetchAll(\PDO::FETCH_COLUMN);
        $this->assertSame(['second', 'main'], $apps);
    }

    public function testAppCannotTriggerAnotherAppsAccount(): void
    {
        $this->seedAccount(); // account belongs to app "main"
        $foreignToken = $this->registry->addApp('foreign', 'client-id-2');

        $result = $this->receiver()->handle('POST', $foreignToken, self::BODY);

        $this->assertSame(200, $result->status);
        $this->assertSame('unknown_account', $result->state);
        $this->assertSame(0, $this->rows('rb_notification', "state = 'pending'"));
    }

    public function testDisabledAppIsRejected(): void
    {
        [$token] = $this->seedAccount();
        $this->registry->setAppEnabled('main', false);

        $this->assertSame(401, $this->receiver()->handle('POST', $token, self::BODY)->status);
    }

    public function testUnknownAccountAnswers200AndWaits(): void
    {
        [$token] = $this->seedAccount();
        $result = $this->receiver()->handle('POST', $token, '{"accountNumber":"999","currencyId":"eur"}');

        $this->assertSame(200, $result->status);
        $this->assertSame('unknown_account', $result->state);
        $this->assertSame(1, $this->rows('rb_notification', "state = 'unknown_account' AND currency = 'EUR' AND account_id IS NULL"));
    }

    public function testMalformedBodyIsRejected(): void
    {
        [$token] = $this->seedAccount();

        foreach (['', 'nonsense', '{"accountNumber":"1"}', '{"accountNumber":"12; DROP","currencyId":"CZK"}', '{"accountNumber":"1","currencyId":"CZKK"}'] as $body) {
            $this->assertSame(400, $this->receiver()->handle('POST', $token, $body)->status, $body);
        }

        $this->assertSame(0, $this->rows('rb_notification'));
    }

    public function testOversizedBodyAndOtherMethodsAreRejected(): void
    {
        [$token] = $this->seedAccount();

        $this->assertSame(413, $this->receiver()->handle('POST', $token, str_repeat(' ', HookReceiver::MAX_BODY_BYTES + 1))->status);
        $this->assertSame(405, $this->receiver()->handle('PUT', $token, self::BODY)->status);
    }

    public function testIpAllowlist(): void
    {
        [$token] = $this->seedAccount();

        $this->assertSame(403, $this->receiver()->handle('POST', $token, self::BODY, '10.0.0.1', ['192.0.2.10'])->status);
        $this->assertSame(200, $this->receiver()->handle('POST', $token, self::BODY, '192.0.2.10', ['192.0.2.10'])->status);
    }

    public function testWebhook2MovementIsStoredWithEventAndPayload(): void
    {
        $this->seedWebhook2();
        $body = self::webhook2Body();
        $result = $this->receiveWebhook2($body);

        $this->assertSame(200, $result->status);
        $this->assertSame('pending', $result->state);

        $row = $this->pdo->query('SELECT * FROM rb_notification')->fetch();
        $this->assertSame('evt-1', $row['event_id']);
        $this->assertSame('att-1', $row['attempt_id']);
        $this->assertSame('A1', $row['movement_id']);
        $this->assertSame('v2', $row['source']);
        $this->assertSame($body, $row['payload']);
        $this->assertNotNull($row['account_id']);
    }

    public function testWebhook2RetryWithSameEventIdIsIgnored(): void
    {
        $this->seedWebhook2();
        $this->receiveWebhook2(self::webhook2Body());
        $result = $this->receiveWebhook2(self::webhook2Body(attemptId: 'att-2'));

        $this->assertSame(200, $result->status);
        $this->assertSame('duplicate', $result->state);
        $this->assertSame(1, $this->rows('rb_notification'));
    }

    public function testWebhook2RejectsWrongSignatureAndStaleTimestamp(): void
    {
        $this->seedWebhook2();
        $body = self::webhook2Body();
        $stale = (int) floor(microtime(true) * 1000) - (Signature::MAX_AGE_SECONDS * 1000) - 1;

        $this->assertSame(401, $this->receiveWebhook2($body, 'wrong-secret')->status);
        $this->assertSame(401, $this->receiveWebhook2($body, null, $stale)->status);
        $this->assertSame(0, $this->rows('rb_notification'));
    }

    public function testWebhook2RejectsMissingHeadersAndUnknownConsumer(): void
    {
        $this->seedWebhook2();
        $body = self::webhook2Body();

        $this->assertSame(400, (new HookReceiver($this->pdo, $this->registry))->handle('POST', '', $body)->status);
        $this->assertSame(401, $this->receiveWebhook2($body, null, null, 'unknown-consumer')->status);
        $this->assertSame(0, $this->rows('rb_notification'));
    }

    public function testExpiredWebhookSecretIsNotUsed(): void
    {
        $this->seedAccount();
        $this->registry->addWebhookSecret(self::WEBHOOK_CONSUMER, 'main', self::WEBHOOK_SECRET, '2020-01-01 00:00:00');

        $this->assertSame(401, $this->receiveWebhook2(self::webhook2Body())->status);
        $this->assertSame(0, $this->rows('rb_notification'));
    }

    public function testWebhook2UnknownAccountAnswers200AndWaits(): void
    {
        $this->seedWebhook2();
        $result = $this->receiveWebhook2(self::webhook2Body(accountNumber: '999'));

        $this->assertSame(200, $result->status);
        $this->assertSame('unknown_account', $result->state);
        $this->assertSame(1, $this->rows('rb_notification', "state = 'unknown_account' AND account_id IS NULL"));
    }

    public function testWebhook2MatchesStoredPrefixedAccountNumber(): void
    {
        $this->seedWebhook2('000609-1234567890');

        $this->assertSame('pending', $this->receiveWebhook2(self::webhook2Body())->state);
    }

    public function testWebhook2MatchesPrefixedWebhookToPlainAccountNumber(): void
    {
        $this->seedWebhook2();

        $this->assertSame('pending', $this->receiveWebhook2(self::webhook2Body(prefix: '000609'))->state);
    }

    public function testWebhook2MalformedMovementAndEventTypeAreRejected(): void
    {
        $this->seedWebhook2();
        $malformed = '{"meta":{"eventId":"evt-2","eventType":"ACCOUNT_MOVEMENT"},"payload":{"movementId":"A1","bbanAccount":{"accountNumber":"1234567890"}}}';

        $this->assertSame(400, $this->receiveWebhook2($malformed)->status);
        $this->assertSame(400, $this->receiveWebhook2(str_replace('ACCOUNT_MOVEMENT', 'OTHER', self::webhook2Body(eventId: 'evt-3')))->status);
        $this->assertSame(0, $this->rows('rb_notification'));
    }

    private function receiver(): HookReceiver
    {
        return new HookReceiver($this->pdo, $this->registry);
    }
}
