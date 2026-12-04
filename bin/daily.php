<?php
declare(strict_types=1);

// Günlük görev (gedik-daily.timer): süresi dolan istisnaları kapatır ve
// bulgularını yeniden açar. Panel ve istisna sayfası da aynı işi yapar;
// bu görev kimse giriş yapmasa da durumların güncel kalmasını sağlar.

require __DIR__ . '/../src/bootstrap.php';

if (PHP_SAPI !== 'cli') {
    exit(1);
}
$n = \Gedik\Exceptions::expireDue();
echo date('Y-m-d H:i') . " süresi dolan istisna: $n\n";
// Onaylanmadan bırakılan yükleme ön izlemeleri bir günden sonra silinir.
$p = \Gedik\Scans::purgePending();
echo date('Y-m-d H:i') . " silinen bekleyen yükleme: $p\n";
