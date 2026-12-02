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
use VitexSoftware\Raiffeisenbank\Acceptor\Registry;

/**
 * Fresh SQLite database migrated with the real Phinx migrations for every test.
 */
abstract class DatabaseTestCase extends TestCase
{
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
}
