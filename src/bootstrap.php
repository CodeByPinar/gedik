<?php
declare(strict_types=1);

const GEDIK_VERSION = '0.1.0';
const GEDIK_ROOT = __DIR__ . '/..';

spl_autoload_register(static function (string $class): void {
    if (str_starts_with($class, 'Gedik\\')) {
        $file = __DIR__ . '/' . str_replace('\\', '/', substr($class, 6)) . '.php';
        if (is_file($file)) {
            require $file;
        }
    }
});

require __DIR__ . '/helpers.php';

date_default_timezone_set('Europe/Istanbul');
mb_internal_encoding('UTF-8');

\Gedik\Config::load();
