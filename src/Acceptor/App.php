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
 * Wiring shared by the web entry point and the CLI.
 */
final class App
{
    /**
     * Load configuration from the .env file (the Debian package rewrites the path).
     */
    public static function init(string $envFile): void
    {
        \Ease\Shared::init(['DB_CONNECTION', 'DB_DATABASE'], $envFile);
    }

    public static function registry(\PDO $pdo, bool $withCrypto = true): Registry
    {
        $key = $withCrypto ? self::key() : '';

        return new Registry($pdo, $key !== '' ? new Crypto($key) : null);
    }

    /**
     * Encryption key of the stored certificates.
     *
     * RB_ACCEPTOR_KEY wins; otherwise the key is read from RB_ACCEPTOR_KEY_FILE. The Debian
     * package keeps it in its own file because dbconfig-common rewrites .env on every
     * upgrade, and a lost key makes every stored certificate unreadable.
     */
    public static function key(): string
    {
        $key = trim((string) \Ease\Shared::cfg('RB_ACCEPTOR_KEY', ''));

        if ($key === '') {
            $keyFile = (string) \Ease\Shared::cfg('RB_ACCEPTOR_KEY_FILE', '/etc/rb-webhook-acceptor/acceptor.key');

            if (is_readable($keyFile)) {
                $key = trim((string) file_get_contents($keyFile));
            }
        }

        return $key;
    }

    public static function source(): TransactionSource
    {
        return new RbTransactionSource(strtolower((string) \Ease\Shared::cfg('RB_MOCKING', 'false')) === 'true');
    }

    public static function lockFile(): string
    {
        return (string) \Ease\Shared::cfg('RB_ACCEPTOR_LOCK', sys_get_temp_dir().'/rb-webhook-acceptor.lock');
    }

    /**
     * @return list<string>
     */
    public static function allowedIps(): array
    {
        return array_values(array_filter(array_map('trim', explode(',', (string) \Ease\Shared::cfg('RB_WEBHOOK_ALLOWED_IPS', '')))));
    }
}
