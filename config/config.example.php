<?php
// Yama yapılandırması.
// Sunucuda bu dosya /etc/yama/config.php olarak durur (depoda DEĞİL),
// sahibi root:yama, izinleri 640. Farklı bir yol için YAMA_CONFIG
// ortam değişkenini kullanın. install.sh bu dosyayı kendisi üretir.

return [
    // Uygulamanın kullandığı hesap: yalnızca SELECT/INSERT/UPDATE/DELETE.
    'db' => [
        'dsn'  => 'mysql:host=localhost;dbname=yama;charset=utf8mb4',
        'user' => 'yama_app',
        'pass' => 'DEGISTIR',
    ],

    // Yalnızca bin/migrate.php kullanır: tablo ve tetikleyici oluşturabilir.
    'db_migrate' => [
        'dsn'  => 'mysql:host=localhost;dbname=yama;charset=utf8mb4',
        'user' => 'yama_migrate',
        'pass' => 'DEGISTIR',
    ],

    // HTTPS arkasında true olmalı (oturum çerezi yalnızca HTTPS ile gider).
    'secure_cookies' => true,

    // Ham tarama dosyalarının saklandığı dizin (uygulama kullanıcısı yazabilmeli).
    // Boş bırakılırsa dosyalar saklanmaz; yalnızca SHA-256 özeti kaydedilir.
    'scan_dir' => '/var/lib/yama/scans',

    // Hata ayrıntılarını ekrana bas. Üretimde false.
    'debug' => false,
];
