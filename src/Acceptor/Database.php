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
 * PDO connection built from the DB_* configuration (same keys as dbconfig-common writes).
 */
final class Database
{
    public static function connect(): \PDO
    {
        $driver = (string) \Ease\Shared::cfg('DB_CONNECTION', 'sqlite');
        $database = (string) \Ease\Shared::cfg('DB_DATABASE', '');

        if (str_contains($driver, 'sqlite')) {
            $dsn = 'sqlite:'.$database;
        } else {
            $driver = $driver === 'pgsql' ? 'pgsql' : 'mysql';
            $dsn = sprintf(
                '%s:host=%s;port=%s;dbname=%s',
                $driver,
                \Ease\Shared::cfg('DB_HOST', 'localhost'),
                \Ease\Shared::cfg('DB_PORT', $driver === 'pgsql' ? '5432' : '3306'),
                $database,
            );

            if ($driver === 'mysql') {
                $dsn .= ';charset=utf8mb4';
            }
        }

        return self::configure(new \PDO($dsn, (string) \Ease\Shared::cfg('DB_USERNAME', ''), (string) \Ease\Shared::cfg('DB_PASSWORD', '')));
    }

    public static function configure(\PDO $pdo): \PDO
    {
        $pdo->setAttribute(\PDO::ATTR_ERRMODE, \PDO::ERRMODE_EXCEPTION);
        $pdo->setAttribute(\PDO::ATTR_DEFAULT_FETCH_MODE, \PDO::FETCH_ASSOC);

        if ($pdo->getAttribute(\PDO::ATTR_DRIVER_NAME) === 'sqlite') {
            $pdo->exec('PRAGMA foreign_keys = ON');
            $pdo->exec('PRAGMA busy_timeout = 5000');
        }

        return $pdo;
    }

    /**
     * Current time as a SQL datetime string (UTC is not forced: the bank and MultiFlexi use local time).
     */
    public static function now(?\DateTimeInterface $when = null): string
    {
        return ($when ?? new \DateTimeImmutable())->format('Y-m-d H:i:s');
    }
}
