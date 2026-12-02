<?php

declare(strict_types=1);

require_once '/usr/share/php/Ease/autoload.php';
require_once '/usr/share/php/Raiffeisenbank/autoload.php';

spl_autoload_register(static function (string $class): void {
    $prefix = 'VitexSoftware\\Raiffeisenbank\\Acceptor\\';

    if (str_starts_with($class, $prefix)) {
        $file = '/usr/lib/rb-webhook-acceptor/Acceptor/'.str_replace('\\', '/', substr($class, \strlen($prefix))).'.php';

        if (file_exists($file)) {
            require $file;
        }
    }
});
