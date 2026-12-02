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

    private function receiver(): HookReceiver
    {
        return new HookReceiver($this->pdo, $this->registry);
    }
}
