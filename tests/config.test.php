<?php
// Test yapılandırması. Ortam değişkenleriyle ezilebilir (CI).
$host = getenv('GEDIK_TEST_DB_HOST') ?: '127.0.0.1';
$port = getenv('GEDIK_TEST_DB_PORT') ?: '3306';
$dsn = "mysql:host=$host;port=$port;dbname=gedik_test;charset=utf8mb4";

return [
    'db'         => ['dsn' => $dsn, 'user' => 'gedik_test_app', 'pass' => getenv('GEDIK_TEST_APP_PASS') ?: 'app-test-pass'],
    'db_migrate' => ['dsn' => $dsn, 'user' => 'gedik_test_migrate', 'pass' => getenv('GEDIK_TEST_MIGRATE_PASS') ?: 'migrate-test-pass'],
    'scan_dir' => getenv('GEDIK_TEST_SCAN_DIR') ?: sys_get_temp_dir() . '/gedik-test-scans',
    'secure_cookies' => false,
    'debug' => true,
];
