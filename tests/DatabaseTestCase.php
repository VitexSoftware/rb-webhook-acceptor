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

use PHPUnit\Framework\TestCase;
use VitexSoftware\Raiffeisenbank\Acceptor\Certificate;
use VitexSoftware\Raiffeisenbank\Acceptor\Crypto;
use VitexSoftware\Raiffeisenbank\Acceptor\Database;
use VitexSoftware\Raiffeisenbank\Acceptor\HookReceiver;
use VitexSoftware\Raiffeisenbank\Acceptor\HookResult;
use VitexSoftware\Raiffeisenbank\Acceptor\Registry;
use VitexSoftware\Raiffeisenbank\Acceptor\Signature;

/**
 * Fresh SQLite database migrated with the real Phinx migrations for every test.
 */
abstract class DatabaseTestCase extends TestCase
{
    protected const WEBHOOK_CONSUMER = 'consumer-1';
    protected const WEBHOOK_SECRET = 'webhook-2-secret';
    protected \PDO $pdo;
    protected Registry $registry;
    private string $dbFile;

    protected function setUp(): void
    {
        $this->dbFile = tempnam(sys_get_temp_dir(), 'rbwa').'.sqlite';
        $pdo = Database::configure(new \PDO('sqlite:'.$this->dbFile));

        $config = new \Phinx\Config\Config([
            'paths' => ['migrations' => [__DIR__.'/../db/migrations']],
            'environments' => [
                'default_environment' => 'test',
                'test' => ['adapter' => 'sqlite', 'name' => $this->dbFile, 'suffix' => '', 'connection' => $pdo],
            ],
        ]);
        $manager = new \Phinx\Migration\Manager($config, new \Symfony\Component\Console\Input\ArrayInput([]), new \Symfony\Component\Console\Output\NullOutput());
        $manager->migrate('test');

        $this->pdo = Database::configure(new \PDO('sqlite:'.$this->dbFile));
        $this->registry = new Registry($this->pdo, new Crypto(Crypto::generateKey()));
    }

    protected function tearDown(): void
    {
        @unlink($this->dbFile);
    }

    protected static function testCertificate(): Certificate
    {
        return Certificate::fromFile(__DIR__.'/fixtures/test.p12', 'secret');
    }

    /**
     * App + certificate + account; returns [token, accountId].
     *
     * @return array{0: string, 1: int}
     */
    protected function seedAccount(string $accountNumber = '1234567890', string $currency = 'CZK'): array
    {
        $token = $this->registry->addApp('main', 'client-id-1');
        $certificate = $this->registry->addCertificate('main', self::testCertificate());

        return [$token, $this->registry->upsertAccount((int) $certificate['id'], $accountNumber, $currency)];
    }

    protected function rows(string $table, string $where = '1 = 1'): int
    {
        return (int) $this->pdo->query('SELECT COUNT(*) FROM '.$table.' WHERE '.$where)->fetchColumn();
    }

    /**
     * App + certificate + account + a Webhook 2.0 secret.
     */
    protected function seedWebhook2(string $accountNumber = '1234567890', string $currency = 'CZK'): void
    {
        $this->seedAccount($accountNumber, $currency);
        $this->registry->addWebhookSecret(self::WEBHOOK_CONSUMER, 'main', self::WEBHOOK_SECRET);
    }

    protected static function webhook2Body(string $eventId = 'evt-1', string $movementId = 'A1', string $accountNumber = '1234567890', string $currency = 'CZK', ?string $prefix = null, string $attemptId = 'att-1'): string
    {
        $bban = ['accountNumber' => $accountNumber, 'bankCode' => '5500', 'currency' => $currency];

        if ($prefix !== null) {
            $bban['prefix'] = $prefix;
        }

        return json_encode([
            'meta' => [
                'eventId' => $eventId,
                'attemptId' => $attemptId,
                'eventType' => 'ACCOUNT_MOVEMENT',
                'timestamp' => '2026-12-11T10:00:00.000Z',
            ],
            'payload' => [
                'movementId' => $movementId,
                'status' => 'BOOKED',
                'direction' => 'CREDIT',
                'bbanAccount' => $bban,
                'amount' => ['value' => 100.0, 'currency' => $currency],
            ],
        ], \JSON_THROW_ON_ERROR);
    }

    /**
     * @return array<string, string>
     */
    protected static function webhook2Headers(string $body, ?string $secret = null, ?int $timestamp = null, string $consumer = self::WEBHOOK_CONSUMER): array
    {
        return [
            'X-Signature' => 'sha256='.hash_hmac('sha256', Signature::canonicalize($body), $secret ?? self::WEBHOOK_SECRET),
            'X-Signature-Timestamp' => (string) ($timestamp ?? (int) floor(microtime(true) * 1000)),
            'X-Webhook-Consumer-Id' => $consumer,
        ];
    }

    protected function receiveWebhook2(string $body, ?string $secret = null, ?int $timestamp = null, string $consumer = self::WEBHOOK_CONSUMER): HookResult
    {
        return (new HookReceiver($this->pdo, $this->registry))->handle('POST', '', $body, null, [], self::webhook2Headers($body, $secret, $timestamp, $consumer));
    }
}
