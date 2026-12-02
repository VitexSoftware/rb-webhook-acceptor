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

require_once __DIR__.'/vendor/autoload.php';

\VitexSoftware\Raiffeisenbank\Acceptor\App::init(__DIR__.'/.env');

$adapter = (string) \Ease\Shared::cfg('DB_CONNECTION', 'sqlite');
$database = (string) \Ease\Shared::cfg('DB_DATABASE', '');

if (str_contains($adapter, 'sqlite')) {
    $adapter = 'sqlite';

    if ($database !== '' && !file_exists($database)) {
        touch($database);
    }
}

$prefix = __DIR__.'/db/';
$environment = [
    'adapter' => $adapter,
    'name' => $database,
    'suffix' => '',
    'connection' => \VitexSoftware\Raiffeisenbank\Acceptor\Database::connect(),
];

return [
    'paths' => [
        'migrations' => [$prefix.'migrations'],
    ],
    'environments' => [
        'default_environment' => 'production',
        'production' => $environment,
    ],
];
