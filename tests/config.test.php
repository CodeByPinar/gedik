<?php
// Test yapılandırması. Ortam değişkenleriyle ezilebilir (CI).
$host = getenv('YAMA_TEST_DB_HOST') ?: '127.0.0.1';
$port = getenv('YAMA_TEST_DB_PORT') ?: '3306';
$dsn = "mysql:host=$host;port=$port;dbname=yama_test;charset=utf8mb4";

return [
    'db'         => ['dsn' => $dsn, 'user' => 'yama_test_app', 'pass' => getenv('YAMA_TEST_APP_PASS') ?: 'app-test-pass'],
    'db_migrate' => ['dsn' => $dsn, 'user' => 'yama_test_migrate', 'pass' => getenv('YAMA_TEST_MIGRATE_PASS') ?: 'migrate-test-pass'],
    'scan_dir' => getenv('YAMA_TEST_SCAN_DIR') ?: sys_get_temp_dir() . '/yama-test-scans',
    'secure_cookies' => false,
    'debug' => true,
];
