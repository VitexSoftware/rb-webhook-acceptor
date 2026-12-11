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

use VitexSoftware\Raiffeisenbank\Acceptor\App;
use VitexSoftware\Raiffeisenbank\Acceptor\Database;
use VitexSoftware\Raiffeisenbank\Acceptor\Fetcher;
use VitexSoftware\Raiffeisenbank\Acceptor\HookReceiver;

require_once __DIR__.'/../vendor/autoload.php';

App::init(__DIR__.'/../.env');

header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');

$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

if ($method === 'GET') {
    // no information about the installation for anonymous visitors
    echo 'RB webhook acceptor'.\PHP_EOL;

    exit;
}

// Apache in CGI/FPM mode strips Authorization unless CGIPassAuth is on; the
// shipped Apache configuration also copies it to REDIRECT_HTTP_AUTHORIZATION.
$authorization = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';

$headers = [];

foreach ($_SERVER as $name => $value) {
    if (str_starts_with($name, 'HTTP_')) {
        $headers[strtolower(str_replace('_', '-', substr($name, 5)))] = (string) $value;
    }
}

if (\function_exists('getallheaders')) {
    foreach (getallheaders() as $name => $value) {
        $headers[strtolower($name)] = (string) $value;

        if (strcasecmp($name, 'Authorization') === 0) {
            $authorization = $value;
        }
    }
}

try {
    $pdo = Database::connect();
    $registry = App::registry($pdo);
    $result = (new HookReceiver($pdo, $registry))->handle(
        $method,
        (string) $authorization,
        (string) file_get_contents('php://input', false, null, 0, HookReceiver::MAX_BODY_BYTES + 1),
        $_SERVER['REMOTE_ADDR'] ?? null,
        App::allowedIps(),
        $headers,
    );
} catch (\Throwable $exception) {
    error_log('rb-webhook-acceptor: '.$exception->getMessage());
    http_response_code(500);
    echo 'Internal error'.\PHP_EOL;

    exit;
}

http_response_code($result->status);
echo $result->message.\PHP_EOL;

// Answer the bank first, then fetch right away where the SAPI allows it (PHP-FPM).
// Otherwise, or when another fetch is running, the rb-webhook-fetch timer catches up.
if ($result->state === 'pending' && \function_exists('fastcgi_finish_request')) {
    fastcgi_finish_request();

    try {
        (new Fetcher($pdo, $registry, App::source()))->processPending(App::lockFile());
    } catch (\Throwable $exception) {
        error_log('rb-webhook-acceptor fetch: '.$exception->getMessage());
    }
}
