<?php
declare(strict_types=1);

// Entegrasyon testleri — GERÇEK bir MariaDB'ye karşı çalışır ve test
// veritabanını SIFIRLAR. Asla üretim veritabanına yöneltmeyin.
//
//   GEDIK_CONFIG=tests/config.test.php php tests/run.php
//
// Testler uygulama hesabıyla (gedik_app) çalışır; böylece kuralların
// yalnızca uygulama kodunda değil, veritabanında da geçerli olduğu
// doğrulanır.

require __DIR__ . '/../src/bootstrap.php';

use Gedik\Assets;
use Gedik\Auth;
use Gedik\Config;
use Gedik\Csv;
use Gedik\Db;
use Gedik\Demo\ScanFiles;
use Gedik\Exceptions;
use Gedik\Feeds;
use Gedik\Findings;
use Gedik\Gedik;
use Gedik\Scans;
use Gedik\Seq;
use Gedik\Stats;
use Gedik\Totp;

if (!str_contains((string) Config::get('db.dsn'), 'test')) {
    fwrite(STDERR, "Güvenlik: test veritabanı adında 'test' geçmeli.\n");
    exit(2);
}

$passed = 0;
$failed = 0;
function test(string $name, callable $fn): void
{
    global $passed, $failed;
    try {
        $fn();
        $passed++;
        echo "  \033[32m✓\033[0m $name\n";
    } catch (\Throwable $e) {
        $failed++;
        echo "  \033[31m✗\033[0m $name\n      " . get_class($e) . ': ' . $e->getMessage() . ' (' . basename($e->getFile()) . ':' . $e->getLine() . ")\n";
    }
}
function ok(bool $cond, string $msg = 'beklenen koşul sağlanmadı'): void
{
    if (!$cond) {
        throw new \RuntimeException($msg);
    }
}
function last_of(array $a): mixed
{
    return $a[array_key_last($a)];
}
function throws(callable $fn, string $contains = ''): void
{
    try {
        $fn();
    } catch (\Throwable $e) {
        if ($contains !== '' && !str_contains($e->getMessage(), $contains)) {
            throw new \RuntimeException("Hata bekleniyordu ama mesaj farklı: {$e->getMessage()}");
        }
        return;
    }
    throw new \RuntimeException('Hata bekleniyordu, oluşmadı.' . ($contains ? " ($contains)" : ''));
}

// ------------------------------------------------------------------ Sıfırla ve kur
echo "Test veritabanı sıfırlanıyor…\n";
$mig = Db::connect('db_migrate');
$mig->exec('SET FOREIGN_KEY_CHECKS = 0');
foreach ($mig->query('SHOW TABLES')->fetchAll(PDO::FETCH_COLUMN) as $t) {
    $mig->exec("DROP TABLE `$t`");
}
$mig->exec('SET FOREIGN_KEY_CHECKS = 1');
passthru(PHP_BINARY . ' ' . escapeshellarg(__DIR__ . '/../bin/migrate.php'), $code);
ok($code === 0, 'migration başarısız');

$scanDir = (string) Config::get('scan_dir');
if (!is_dir($scanDir)) {
    mkdir($scanDir, 0700, true);
}
array_map('unlink', glob("$scanDir/*.gz") ?: []);

$_SESSION = [];
// Şablonlardaki tanımsız dizin gibi uyarılar da test hatası sayılsın.
set_error_handler(static function (int $no, string $msg, string $file, int $line): bool {
    throw new \ErrorException($msg, 0, $no, $file, $line);
});
$mk = static fn (string $email, string $role): array => [
    'id' => Db::insert('INSERT INTO users (email, name, role, password_hash) VALUES (?, ?, ?, ?)',
        [$email, ucfirst(strtok($email, '@')), $role, password_hash('x', PASSWORD_DEFAULT)]),
    'email' => $email, 'name' => ucfirst(strtok($email, '@')), 'role' => $role, 'totp_enabled' => 0,
];
$admin = $mk('admin@test.local', 'admin');
$editor = $mk('editor@test.local', 'editor');
$approver = $mk('approver@test.local', 'approver');
Auth::actAs($editor);

$fx = __DIR__ . '/fixtures';
$tmp = sys_get_temp_dir() . '/gedik-test-' . getmypid();
@mkdir($tmp, 0700);
$n = 0;
/** İçeriği geçici dosyaya yazıp içe aktarır. */
$imp = static function (string $content, string $name, array $opt = [], string $scanner = 'auto') use ($tmp, &$n): string {
    $p = $tmp . '/' . (++$n) . '-' . $name;
    file_put_contents($p, $content);
    return Scans::import($p, $name, $opt, $scanner);
};
$at = static fn (int $daysAgo): int => strtotime(date('Y-m-d', strtotime("-$daysAgo days")) . ' 10:00:00');
$scan = static fn (string $code): array => Scans::get($code);
$fid = static function (string $ip, string $plugin) : int {
    return (int) Db::value('SELECT f.id FROM findings f JOIN assets a ON a.id = f.asset_id JOIN vulns v ON v.id = f.vuln_id WHERE a.ip = ? AND v.plugin_id = ?', [$ip, $plugin]);
};
$F = static fn (int $id): array => Findings::get($id);
$day = static fn (int $daysAgo): string => date('Y-m-d', strtotime("-$daysAgo days"));

echo "\nŞema\n";
test('migration tekrar çalıştırılabilir', function () {
    exec(PHP_BINARY . ' ' . escapeshellarg(__DIR__ . '/../bin/migrate.php'), $out, $code);
    ok($code === 0 && str_contains(implode("\n", $out), 'güncel'));
});
test('kod üreteci PREFIX-YIL-NNNN', fn () => ok((bool) preg_match('/^TST-\d{4}-0001$/', Seq::next('TST'))));
test('uygulama hesabı tetikleyici silemez', fn () => throws(fn () => Db::exec('DROP TRIGGER trg_finding_bd')));
test('SLA ayarları ve birimler yüklü', fn () => ok(setting('sla_critical') === '15' && setting('sla_kev') === '7'
    && (int) Db::value('SELECT COUNT(*) FROM departments') === 4));

echo "\nPuanlama ve SLA\n";
test('CVSS → önem derecesi (NVD eşikleri)', fn () => ok(Gedik::severityFromCvss(9.0) === 'critical' && Gedik::severityFromCvss(8.9) === 'high'
    && Gedik::severityFromCvss(4.0) === 'medium' && Gedik::severityFromCvss(0.1) === 'low' && Gedik::severityFromCvss(0.0) === null && Gedik::severityFromCvss(null) === null));
test('SLA: iç ağ, internet (yarısı), KEV (en çok 7 gün)', fn () => ok(Gedik::slaDays('high') === 30 && Gedik::slaDays('high', 'internet') === 15
    && Gedik::slaDays('critical', 'internet') === 8 && Gedik::slaDays('critical', 'internet', true) === 7 && Gedik::slaDays('low', 'internal', true) === 7
    && Gedik::slaDays('medium', 'dmz') === 90));
test('son tarih açılış gününden sayılır', fn () => ok(Gedik::dueDate('2026-01-01 23:50:00', 'medium') === '2026-04-01'));
test('öncelik puanı ve kademeler', function () {
    ok(Gedik::priority(10.0, 'critical', true, 0.97, 'internet', 5) === 100, 'üst sınır');
    ok(Gedik::priority(null, 'low', false, null, 'internal', 1) === 10, 'CVSS yoksa önem derecesinden');
    ok(Gedik::priority(7.5, 'high', false, 0.0, 'internal', 3) === 40);
    ok(Gedik::tier(70) === 'P1' && Gedik::tier(69) === 'P2' && Gedik::tier(50) === 'P2' && Gedik::tier(30) === 'P3' && Gedik::tier(29) === 'P4');
});
test('CVE ayıklama ve doğrulama', fn () => ok(Gedik::normalizeCve(' cve-2021-44228 ') === 'CVE-2021-44228' && Gedik::normalizeCve('CVE-21-1') === null
    && Gedik::cvesFrom('CVE-2021-1, cve-2021-44228;CVE-2017-0144 CVE-2021-44228') === ['CVE-2021-44228', 'CVE-2017-0144']));

echo "\nAyrıştırıcılar (örnek dosyalar)\n";
test('dosya türü içerikten tanınır', fn () => ok(Scans::detect("$fx/sample.nessus", 'x.xml') === 'nessus' && Scans::detect("$fx/sample-openvas.xml", 'r.xml') === 'openvas'
    && Scans::detect("$fx/sample-nmap.xml", 'n.xml') === 'nmap' && Scans::detect("$fx/sample.csv", 's.csv') === 'csv'));
test('sıkıştırılmış dosya reddedilir', fn () => throws(fn () => Scans::detect("$fx/epss.csv.gz", 'x.nessus'), 'Sıkıştırılmış'));
test('Nessus: 2 varlık, 4 bulgu, bilgi düzeyi atlanır, portlar tekilleşir', function () use ($fx) {
    $p = Scans::parse('nessus', "$fx/sample.nessus");
    ok(count($p->hosts) === 2 && count($p->findings) === 4 && $p->infoN === 3 && count($p->ports) === 2);
    ok($p->hosts['192.0.2.11']['hostname'] === 'win-fs', 'NetBIOS adı küçük harfe');
    ok($p->scannedAt === date('Y-m-d H:i:s', strtotime('Mon Mar 2 10:20:00 2026')), 'tarama zamanı en son HOST_END');
    $ms = array_values(array_filter($p->findings, fn ($f) => $f['plugin_id'] === '97833'))[0];
    ok($ms['severity'] === 'critical' && $ms['cves'] === ['CVE-2017-0143', 'CVE-2017-0144'] && $ms['port'] === 445);
    $icmp = array_values(array_filter($p->findings, fn ($f) => $f['plugin_id'] === '10114'))[0];
    ok($icmp['protocol'] === 'icmp' && $icmp['port'] === 0);
});
test('OpenVAS: Log atlanır, CVSS v3 ve CVE/URL kaynakları okunur', function () use ($fx) {
    $p = Scans::parse('openvas', "$fx/sample-openvas.xml");
    ok(count($p->findings) === 2 && $p->infoN === 1 && count($p->hosts) === 2);
    $a = $p->findings[0];
    ok($a['severity'] === 'high' && $a['cvss3'] === 7.5 && $a['cves'] === ['CVE-2023-44487', 'CVE-2023-45802'] && $a['port'] === 443
        && str_contains((string) $a['refs'], 'httpd.apache.org') && str_contains($a['solution'], '2.4.58'));
    ok($p->hosts['198.51.100.5']['os'] === 'Ubuntu 22.04' && $p->scannedAt === date('Y-m-d H:i:s', strtotime('2026-03-05T09:30:00Z')));
});
test('Nmap: kapalı port ve kapalı host atlanır, ürün/sürüm birleşir', function () use ($fx) {
    $p = Scans::parse('nmap', "$fx/sample-nmap.xml");
    ok(count($p->hosts) === 2 && !$p->findings && count($p->ports) === 3);
    ok($p->ports[1]['product'] === 'MariaDB 10.6.12' && $p->ports[2]['protocol'] === 'udp');
});
test('CSV: Nessus CSV başlıkları, bilgi satırı, ad ile host', function () use ($fx) {
    $p = Scans::parse('csv', "$fx/sample.csv");
    ok(count($p->hosts) === 3 && count($p->findings) === 3 && $p->infoN === 1);
    ok(isset($p->hosts['web02.example.test']) && $p->hosts['web02.example.test']['ip'] === null);
    $w = array_values(array_filter($p->findings, fn ($f) => $f['plugin_id'] === 'csv-99999'))[0];
    ok($w['severity'] === 'critical' && count($w['cves']) === 2, 'önem boşsa CVSS\'ten');
});
test('CSV: Türkçe başlıklar ve noktalı virgül (Excel)', function () use ($tmp) {
    file_put_contents("$tmp/tr.csv", ScanFiles::csv([['ip' => '10.1.1.1', 'items' => [['id' => 'X1', 'title' => 'Deneme', 'sev' => 3, 'cvss' => 7.2, 'port' => 80]]]]));
    $p = Scans::parse('csv', "$tmp/tr.csv");
    ok(count($p->findings) === 1 && $p->findings[0]['severity'] === 'high' && $p->findings[0]['cvss3'] === 7.2 && $p->findings[0]['plugin_id'] === 'csv-X1');
});
test('CSV: gerekli sütun yoksa açıklayıcı hata', function () use ($tmp) {
    file_put_contents("$tmp/bad.csv", "a,b\n1,2\n");
    throws(fn () => Scans::parse('csv', "$tmp/bad.csv"), 'başlıkları tanınmadı');
});
test('XML dış varlık (XXE) çözülmez', function () use ($tmp) {
    file_put_contents("$tmp/xxe.nessus", '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
        . '<NessusClientData_v2><Report name="x"><ReportHost name="10.2.2.2"><HostProperties/><ReportItem port="1" protocol="tcp" severity="2" pluginID="1" pluginName="&x;"/></ReportHost></Report></NessusClientData_v2>');
    try {
        $p = Scans::parse('nessus', "$tmp/xxe.nessus");
        ok(!str_contains((string) ($p->findings[0]['title'] ?? ''), 'root:'), 'dosya içeriği okundu');
    } catch (\Throwable) {
        ok(true);
    }
});

echo "\nKEV ve EPSS\n";
test('KEV JSON içe aktarılır, geçersiz satır atlanır', function () use ($fx) {
    ok(Feeds::importKev("$fx/kev.json") === 2);
    ok((int) Db::value('SELECT ransomware FROM kev WHERE cve = ?', ['CVE-2017-0144']) === 1 && Feeds::latest()['kev']['version'] === '2026.03.01');
});
test('KEV olmayan dosya reddedilir', fn () => throws(fn () => Feeds::importKev("$fx/sample.csv"), 'KEV dosyası değil'));
test('EPSS CSV ve .gz içe aktarılır; tarih sürüm olarak okunur', function () use ($fx) {
    ok(Feeds::importEpss("$fx/epss.csv") === 3 && Feeds::importEpss("$fx/epss.csv.gz") === 3);
    ok(Feeds::latest()['epss']['version'] === '2026-03-01' && (int) Db::value('SELECT COUNT(*) FROM epss') === 3);
});

echo "\nBulgu yaşam döngüsü\n";
$h1 = ['ip' => '10.9.0.1', 'hostname' => 'srv1.test.local', 'os' => 'Ubuntu 22.04'];
$h2 = ['ip' => '10.9.0.2', 'hostname' => 'srv2.test.local', 'os' => 'Windows Server 2019'];
$iA = ['id' => '1001', 'title' => 'A: OpenSSH', 'sev' => 3, 'cvss' => 7.5, 'port' => 22, 'svc' => 'ssh', 'cves' => ['CVE-2024-6387'], 'output' => 'kanıt A'];
$iB = ['id' => '1002', 'title' => 'B: TLS 1.0', 'sev' => 2, 'cvss' => 5.3, 'port' => 443, 'svc' => 'www'];
$iC = ['id' => '1003', 'title' => 'C: MS17-010', 'sev' => 4, 'cvss' => 8.1, 'port' => 445, 'cves' => ['CVE-2017-0144']];
$sA = $imp(ScanFiles::nessus([$h1 + ['items' => [$iA, $iB], 'ports' => [['port' => 22, 'svc' => 'ssh']]], $h2 + ['items' => [$iC]]], $at(40)), 'a.nessus');
$A = $fid('10.9.0.1', '1001');
$B = $fid('10.9.0.1', '1002');
$C = $fid('10.9.0.2', '1003');
test('ilk tarama: varlıklar ve 3 yeni bulgu açılır', function () use ($scan, $sA, $A, $B, $C) {
    $s = $scan($sA);
    ok($s['status'] === 'done' && (int) $s['host_n'] === 2 && (int) $s['new_n'] === 3 && (int) $s['fixed_n'] === 0 && $A && $B && $C);
    ok((int) Db::value("SELECT COUNT(*) FROM assets WHERE code LIKE 'VRL-%'") === 2);
});
test('son tarih önem derecesi ve KEV\'den', function () use ($F, $A, $B, $C, $day) {
    ok($F($A)['due_date'] === date('Y-m-d', strtotime($day(40) . ' +30 days')), 'yüksek 30 gün');
    ok($F($B)['due_date'] === date('Y-m-d', strtotime($day(40) . ' +90 days')), 'orta 90 gün');
    ok($F($C)['due_date'] === date('Y-m-d', strtotime($day(40) . ' +7 days')), 'KEV 7 gün');
    ok($F($C)['days_left'] < 0 && $F($C)['kev'] === true);
});
test('açılış olayı tarama numarasıyla yazılır', fn () => ok(Findings::events($A)[0]['kind'] === 'opened' && Findings::events($A)[0]['scan_code'] === $sA));
test('aynı dosya ikinci kez aktarılamaz', fn () => throws(fn () => Scans::import(glob("$tmp/1-a.nessus")[0], 'a.nessus'), 'zaten içe aktarılmış'));
test('ham dosya SHA-256 adıyla sıkıştırılmış saklanır', function () use ($scan, $sA) {
    $f = Scans::storedFile($scan($sA));
    ok($f !== null && str_contains((string) gzdecode((string) file_get_contents($f)), 'NessusClientData_v2'));
});

$sB = $imp(ScanFiles::nessus([$h1 + ['items' => [$iA]], $h2 + ['items' => [$iC]]], $at(20)), 'b.nessus');
test('taramada görülmeyen bulgu "Giderildi" olur', function () use ($scan, $sB, $F, $B, $A) {
    ok((int) $scan($sB)['fixed_n'] === 1 && $F($B)['status'] === 'fixed' && (int) $F($B)['fixed_scan_id'] === (int) $scan($sB)['id']);
    ok($F($A)['status'] === 'open' && substr($F($A)['last_seen'], 0, 10) === date('Y-m-d', strtotime('-20 days')));
});

$sZ = $imp(ScanFiles::nessus([$h1 + ['items' => [$iB]]], $at(30)), 'z-eski.nessus');
test('daha eski tarihli tarama yeni bilgiyi ezmez', function () use ($scan, $sZ, $F, $A, $B, $day) {
    ok((int) $scan($sZ)['fixed_n'] === 0 && (int) $scan($sZ)['reopened_n'] === 0);
    ok($F($A)['status'] === 'open' && substr($F($A)['last_seen'], 0, 10) === $day(20), 'A kapanmamalı');
    ok($F($B)['status'] === 'fixed', 'B yeniden açılmamalı');
});

test('önizleme ne olacağını söyler ama hiçbir şey kaydetmez', function () use ($tmp, $h1, $iA, $iB, $at, $B) {
    $count = static fn () => [Db::value('SELECT COUNT(*) FROM scans'), Db::value('SELECT COUNT(*) FROM finding_events'), Db::value('SELECT COUNT(*) FROM assets'),
        Db::value("SELECT last FROM sequences WHERE name = 'TRM'"), Findings::get($B)['status']];
    $before = $count();
    file_put_contents("$tmp/prev.nessus", ScanFiles::nessus([$h1 + ['items' => [$iA, $iB]], ['ip' => '10.9.0.77', 'items' => []]], $at(10)));
    $p = Scans::preview("$tmp/prev.nessus", 'prev.nessus');
    ok($p['reopened_n'] === 1 && $p['new_n'] === 0 && $p['host_n'] === 2 && $p['asset_new_n'] === 1 && $p['sev']['high'] === 1 && !$p['older']);
    ok($count() === $before, 'önizleme veritabanını değiştirdi');
    $old = Scans::preview("$tmp/prev.nessus", 'prev.nessus', ['scanned_at' => date('Y-m-d', strtotime('-60 days')) . 'T10:00']);
    ok($old['older'] === true && $old['fixed_n'] === 0);
});
$sC = $imp(ScanFiles::nessus([$h1 + ['items' => [$iA, $iB]]], $at(10)), 'c.nessus');
test('giderilmiş bulgu yeniden görülürse yeniden açılır, SLA baştan başlar', function () use ($scan, $sC, $F, $B, $day) {
    $b = $F($B);
    ok((int) $scan($sC)['reopened_n'] === 1 && $b['status'] === 'open' && (int) $b['reopened_n'] === 1 && $b['fixed_at'] === null);
    ok($b['due_date'] === date('Y-m-d', strtotime($day(10) . ' +90 days')) && last_of(Findings::events($B))['kind'] === 'reopened');
    ok(substr($b['first_seen'], 0, 10) === $day(40), 'ilk görülme değişmez');
});
test('taramada olmayan varlığın bulguları kapanmaz', fn () => ok($F($C)['status'] === 'open'));

$iD = ['id' => '1.3.6.1.4.1.25623.1.0.5001', 'title' => 'D: weak cipher', 'sev' => 2, 'cvss' => 5.9, 'port' => 443];
$sO = $imp(ScanFiles::openvas([$h1 + ['items' => [$iD]]], $at(5)), 'o.xml');
$D = $fid('10.9.0.1', '1.3.6.1.4.1.25623.1.0.5001');
test('başka tarayıcının taraması bu tarayıcının bulgularını kapatmaz', fn () => ok((int) $scan($sO)['new_n'] === 1 && (int) $scan($sO)['fixed_n'] === 0
    && $F($A)['status'] === 'open' && $D > 0));

test('açıklık değişince SLA yeniden hesaplanır', function () use ($F, $A, $day) {
    $a = Assets::get($F($A)['asset_code']);
    Assets::update($a, ['hostname' => $a['hostname'], 'ip' => $a['ip'], 'os' => $a['os'], 'asset_type' => 'web', 'environment' => 'prod',
        'exposure' => 'internet', 'criticality' => '5', 'is_active' => '1']);
    ok($F($A)['due_date'] === date('Y-m-d', strtotime($day(40) . ' +15 days')) && last_of(Findings::events($A))['kind'] === 'due');
});
test('öncelik: CVSS, EPSS, internet ve kritiklik toplanır', function () use ($F, $A, $C) {
    ok($F($A)['priority'] === (int) round(7.5 * 5 + 0.389 * 15 + 10 + 5) && $F($A)['tier'] === 'P2');
    ok($F($C)['priority'] === (int) round(8.1 * 5 + 20 + 0.9412 * 15 + 2.5) && $F($C)['tier'] === 'P1');
});
test('liste süzgeçleri: KEV, SLA aşımı, öncelik, arama, sıralama', function () use ($A, $C) {
    ok(array_column(Findings::list(['kev' => '1']), 'id') === [$C]);
    ok(in_array($A, array_column(Findings::list(['overdue' => '1']), 'id'), true));
    ok(array_column(Findings::list(['tier' => 'P1']), 'id') === [$C]);
    ok(array_column(Findings::list(['q' => 'CVE-2024-6387']), 'id') === [$A]);
    ok(Findings::list([])[0]['id'] === $C, 'varsayılan sıra öncelik');
    ok(count(Findings::list(['status' => 'fixed'])) === 0 && count(Findings::list(['status' => 'all'])) === 4);
});
test('elle yalnızca açık ↔ çalışılıyor', function () use ($F, $A) {
    Findings::setStatus($F($A), 'in_progress', 'yama planlandı');
    ok($F($A)['status'] === 'in_progress');
    throws(fn () => Findings::setStatus($F($A), 'fixed'), 'elle verilemez');
    Findings::setStatus($F($A), 'open');
});
test('atama, iş kaydı ve not zaman çizelgesine yazılır', function () use ($F, $A, $editor) {
    Findings::assign($F($A), $editor['id'], 'ITSM-1');
    Findings::note($F($A), 'Bakım penceresi cumartesi');
    $kinds = array_column(Findings::events($A), 'kind');
    ok($F($A)['assignee_id'] == $editor['id'] && $F($A)['ticket_ref'] === 'ITSM-1' && in_array('assign', $kinds, true) && in_array('note', $kinds, true));
});

echo "\nPortlar (Nmap)\n";
$n1 = $imp(ScanFiles::nmap([$h1 + ['ports' => [['port' => 22, 'svc' => 'ssh', 'product' => 'OpenSSH 8.9p1'], ['port' => 3306, 'svc' => 'mysql']]],
    ['ip' => '10.9.0.9', 'ports' => [['port' => 80, 'svc' => 'http']]]], $at(15)), 'n1.xml');
test('Nmap bulgu açmaz; yeni varlık ve portlar eklenir', function () use ($scan, $n1) {
    $s = $scan($n1);
    ok((int) $s['finding_n'] === 0 && (int) $s['new_n'] === 0 && (int) $s['host_n'] === 2 && (int) $s['port_new_n'] === 2);
    ok((bool) Db::value("SELECT 1 FROM assets WHERE ip = '10.9.0.9'"));
});
$n2 = $imp(ScanFiles::nmap([$h1 + ['ports' => [['port' => 22, 'svc' => 'ssh']]]], $at(3)), 'n2.xml');
test('sonraki Nmap taramasında görünmeyen port kapanır', function () use ($F, $A) {
    $ports = array_column(Assets::ports((int) $F($A)['asset_id']), 'state', 'port');
    ok($ports[22] === 'open' && $ports[3306] === 'closed');
    ok($F($A)['status'] !== 'fixed', 'Nmap bulgu kapatmaz');
});

echo "\nCSV\n";
$c1 = $imp((string) file_get_contents("$fx/sample.csv"), 'sample.csv', ['scanned_at' => date('Y-m-d', strtotime('-2 days')) . 'T09:00']);
test('CSV aktarımı: elle tarih, ad ile varlık', function () use ($scan, $c1) {
    $s = $scan($c1);
    ok((int) $s['host_n'] === 3 && (int) $s['new_n'] === 3 && (int) $s['fixed_n'] === 0 && substr($s['scanned_at'], 0, 10) === date('Y-m-d', strtotime('-2 days')));
    ok((bool) Db::value("SELECT 1 FROM assets WHERE hostname = 'web02.example.test' AND ip IS NULL"));
});
$c2 = $imp("Host,Name,Risk,Port,Plugin ID\n192.0.2.20,Expired TLS certificate,Medium,443,51192\n", 'c2.csv', ['close_missing' => '1', 'scanned_at' => date('Y-m-d', strtotime('-1 day')) . 'T09:00']);
test('CSV "eksikleri kapat" yalnızca kapsanan varlıkta', function () use ($scan, $c2, $fid) {
    ok((int) $scan($c2)['fixed_n'] === 1 && $fid('192.0.2.20', 'csv-42873') > 0);
    ok(Findings::get($fid('192.0.2.20', 'csv-42873'))['status'] === 'fixed' && Findings::get($fid('192.0.2.20', 'csv-51192'))['status'] === 'open');
    ok(Db::value("SELECT f.status FROM findings f JOIN vulns v ON v.id = f.vuln_id WHERE v.plugin_id = 'csv-99999'") === 'open');
});
test('CSV dışa aktarımında formül kaçışlanır', fn () => ok(Csv::cell('=HYPERLINK("x") title') === "'=HYPERLINK(\"x\") title" && Csv::cell('Ali') === 'Ali'));

echo "\nVeritabanı kuralları\n";
test('bulgu silinemez', fn () => throws(fn () => Db::exec('DELETE FROM findings WHERE id = ?', [$A])));
test('bulgunun varlığı, zafiyeti, portu değiştirilemez', fn () => throws(fn () => Db::exec('UPDATE findings SET port = 1 WHERE id = ?', [$A])));
test('ilk görülme değiştirilemez', fn () => throws(fn () => Db::exec('UPDATE findings SET first_seen = NOW() WHERE id = ?', [$A])));
test('tarama olmadan "Giderildi" yazılamaz', fn () => throws(fn () => Db::exec("UPDATE findings SET status = 'fixed', fixed_at = NOW() WHERE id = ?", [$A])));
test('onaylı istisna olmadan risk kabulü yazılamaz', fn () => throws(fn () => Db::exec("UPDATE findings SET status = 'risk_accepted' WHERE id = ?", [$A])));
test('tamamlanan tarama değiştirilemez ve silinemez', function () use ($sA) {
    throws(fn () => Db::exec("UPDATE scans SET name = 'x' WHERE code = ?", [$sA]));
    throws(fn () => Db::exec('DELETE FROM scans WHERE code = ?', [$sA]));
});
test('gelecek tarihli tarama kaydedilemez', fn () => throws(fn () => Db::insert(
    "INSERT INTO scans (code, scanner, name, file_name, file_sha256, file_size, scanned_at) VALUES ('TRM-T', 'csv', 'x', 'x', REPEAT('a', 64), 1, NOW() + INTERVAL 3 DAY)")));
test('zaman çizelgesi değiştirilemez ve silinemez', function () use ($A) {
    throws(fn () => Db::exec("UPDATE finding_events SET detail = 'x' WHERE finding_id = ?", [$A]));
    throws(fn () => Db::exec('DELETE FROM finding_events WHERE finding_id = ?', [$A]));
});
test('bulgusu olan varlık silinemez', fn () => throws(fn () => Db::exec('DELETE FROM assets WHERE ip = ?', ['10.9.0.1'])));
test('denetim izi değiştirilemez ve silinemez', function () {
    throws(fn () => Db::exec('UPDATE audit_log SET action = ? LIMIT 1', ['x']));
    throws(fn () => Db::exec('DELETE FROM audit_log LIMIT 1'));
});

echo "\nİstisnalar\n";
Auth::actAs($editor);
$exp = date('Y-m-d', strtotime('+60 days'));
test('gerekçe en az 20 karakter (tetikleyici)', fn () => throws(fn () => Exceptions::request('risk_acceptance', [$A], 'kısa', null, $exp)));
test('risk kabulünde bitiş tarihi zorunlu', fn () => throws(fn () => Exceptions::request('risk_acceptance', [$A], str_repeat('gerekçe ', 4), null, null), 'bitiş tarihi zorunlu'));
test('risk kabulü en fazla exception_max_days', fn () => throws(fn () => Exceptions::request('risk_acceptance', [$A], str_repeat('gerekçe ', 4), null, date('Y-m-d', strtotime('+400 days')))));
test('kapalı bulgu için istisna istenemez', fn () => throws(fn () => Exceptions::request('risk_acceptance', [$fid('192.0.2.20', 'csv-42873')], str_repeat('gerekçe ', 4), null, $exp), 'açık değil'));
$x1 = Exceptions::request('risk_acceptance', [$A, $C], 'Bakım penceresi üç ay sonra; telafi edici önlem var.', 'Port yalnızca VPN\'den erişilebilir.', $exp);
test('istek onaya gider; bulgular değişmez', fn () => ok(Exceptions::get($x1)['status'] === 'pending' && $F($A)['status'] === 'open'
    && (bool) preg_match('/^IST-\d{4}-\d{4}$/', $x1)));
test('aynı bulgu için ikinci bekleyen istek açılamaz', fn () => throws(fn () => Exceptions::request('false_positive', [$A], str_repeat('gerekçe ', 4), null, null), 'onay bekleyen'));
test('isteyen kendi isteğini onaylayamaz (tetikleyici)', fn () => throws(fn () => Exceptions::approve(Exceptions::get($x1))));
Auth::actAs($approver);
test('ret gerekçesiz olmaz (tetikleyici)', fn () => throws(fn () => Exceptions::reject(Exceptions::get($x1), '')));
Exceptions::approve(Exceptions::get($x1), 'Uygun.');
test('onayla bulgular "Risk kabul" olur ve SLA dışına çıkar', function () use ($F, $A, $C, $x1, $approver) {
    $x = Exceptions::get($x1);
    ok($x['status'] === 'approved' && (int) $x['decided_by'] === $approver['id'] && $F($A)['status'] === 'risk_accepted' && $F($C)['status'] === 'risk_accepted');
    ok($F($A)['days_left'] === null && !in_array($A, array_column(Findings::list(['overdue' => '1']), 'id'), true));
});
test('onaylı istisnanın içeriği ve bulgu listesi değiştirilemez', function () use ($x1, $B) {
    throws(fn () => Db::exec("UPDATE exceptions SET reason = 'değiştirilmiş gerekçe metni burada' WHERE code = ?", [$x1]));
    throws(fn () => Db::exec("UPDATE exceptions SET expires_on = expires_on + INTERVAL 300 DAY WHERE code = ?", [$x1]));
    throws(fn () => Db::exec('INSERT INTO exception_findings (exception_id, finding_id) VALUES (?, ?)', [Exceptions::get($x1)['id'], $B]));
    throws(fn () => Db::exec('DELETE FROM exceptions WHERE code = ?', [$x1]));
});
test('karar verilmiş istisnaya yeniden karar verilemez', fn () => throws(fn () => Exceptions::reject(Exceptions::get($x1), 'x'), 'karar verilmiş'));
test('geri alma gerekçesiz olmaz', fn () => throws(fn () => Exceptions::revoke(Exceptions::get($x1), ''), 'gerekçe'));
Exceptions::revoke(Exceptions::get($x1), 'Telafi edici önlem kaldırıldı.');
test('geri alınca bulgular yeniden açılır', fn () => ok(Exceptions::get($x1)['status'] === 'revoked' && $F($A)['status'] === 'open' && $F($C)['status'] === 'open'
    && str_contains((string) last_of(Findings::events($A))['detail'], 'Açık')));

Auth::actAs($editor);
$x2 = Exceptions::request('false_positive', [$D], 'Sunucu bu şifre takımını kabul etmiyor; elle doğrulandı (openssl s_client).', null, null);
Auth::actAs($approver);
Exceptions::approve(Exceptions::get($x2));
test('yanlış pozitif: süresiz olabilir', fn () => ok($F($D)['status'] === 'false_positive' && Exceptions::get($x2)['expires_on'] === null));
$imp(ScanFiles::openvas([$h1 + ['items' => [$iD]]], $at(1)), 'o2.xml');
$imp(ScanFiles::openvas([$h1 + ['items' => []]], strtotime('-2 hours')), 'o3.xml');
test('yanlış pozitif tarama görse de görmese de korunur', fn () => ok($F($D)['status'] === 'false_positive'));

// Süresi dolan istisna: oturum saati geriye alınarak geçmişte onaylanmış bir kabul kurulur.
Auth::actAs($editor);
Db::exec('SET timestamp = ' . strtotime('-30 days'));
$x3 = Exceptions::request('risk_acceptance', [$C], 'Geçici kabul: yama üretici onayı bekliyor, iki hafta.', null, date('Y-m-d', strtotime('-20 days')));
Auth::actAs($approver);
Exceptions::approve(Exceptions::get($x3), 'İki hafta.');
Db::exec('SET timestamp = DEFAULT');
test('süresi dolan istisna kapanır, bulgular yeniden açılır', function () use ($x3, $F, $C) {
    ok($F($C)['status'] === 'risk_accepted');
    ok(Exceptions::expireDue() === 1 && Exceptions::get($x3)['status'] === 'expired' && $F($C)['status'] === 'open');
    ok(Exceptions::expireDue() === 0, 'ikinci çalıştırmada değişiklik yok');
});
test('süresi geçmiş istisna onaylanamaz (tetikleyici)', function () use ($editor, $approver, $B) {
    Auth::actAs($editor);
    Db::exec('SET timestamp = ' . strtotime('-30 days'));
    $x = Exceptions::request('risk_acceptance', [$B], 'Deneme: süresi geçecek kabul isteği burada.', null, date('Y-m-d', strtotime('-25 days')));
    Db::exec('SET timestamp = DEFAULT');
    Auth::actAs($approver);
    throws(fn () => Exceptions::approve(Exceptions::get($x)));
    Exceptions::reject(Exceptions::get($x), 'Süresi geçmiş.');
});
test('risk kabulündeki bulgu taramada görülmezse giderilir', function () use ($editor, $approver, $imp, $h1, $at, $F, $B, $iA) {
    Auth::actAs($editor);
    $x = Exceptions::request('risk_acceptance', [$B], 'Uygulama ekibi TLS 1.0 istemcisini çeyrek sonunda kaldıracak.', null, date('Y-m-d', strtotime('+30 days')));
    Auth::actAs($approver);
    Exceptions::approve(Exceptions::get($x));
    ok($F($B)['status'] === 'risk_accepted');
    Auth::actAs($editor);
    $imp(ScanFiles::nessus([$h1 + ['items' => [$iA]]], strtotime('-1 hour')), 'd.nessus');
    ok($F($B)['status'] === 'fixed');
});

echo "\nAyarlar ve istatistik\n";
test('SLA ayarı değişince açık bulguların son tarihi güncellenir', function () use ($F, $A, $day) {
    Db::exec("REPLACE INTO settings (k, v) VALUES ('sla_high', '20')");
    settings_reset();
    ok(Findings::recomputeDue() >= 1 && $F($A)['due_date'] === date('Y-m-d', strtotime($day(40) . ' +10 days')));
    Db::exec("REPLACE INTO settings (k, v) VALUES ('sla_high', '30')");
    settings_reset();
    Findings::recomputeDue();
});
test('özet, SLA uyumu ve eğilim hesaplanır', function () {
    $s = Stats::summary();
    ok($s['active_n'] >= 4 && $s['kev_n'] === 1 && $s['assets_n'] >= 5 && $s['sla_n'] >= 2 && $s['sla_pct'] !== null);
    $t = Stats::trend();
    ok(count($t) === 12 && $t[11]['date'] === date('Y-m-d') && array_sum(array_slice($t[11], 1)) === $s['active_n'] + $s['accepted_n'] + 0);
    ok(count(Stats::topAssets()) >= 1 && count(Stats::byDepartment()) >= 0 && count(Stats::topVulns()) >= 1);
});
test('internete açık riskli port uyarısı; kapanan port düşer', function () use ($imp, $h1) {
    ok(!in_array(3306, array_column(Stats::riskyExposed(), 'port'), true), 'kapalı port uyarı vermemeli');
    $imp(ScanFiles::nmap([$h1 + ['ports' => [['port' => 22, 'svc' => 'ssh'], ['port' => 3389, 'svc' => 'ms-wbt-server']]]], strtotime('-30 minutes')), 'n3.xml');
    ok(in_array(3389, array_column(Stats::riskyExposed(), 'port'), true));
});

echo "\nGüvenlik ve yardımcılar\n";
test('TOTP doğrulaması ve aynı kodun tekrar kullanılamaması', function () {
    $s = Totp::newSecret();
    $step = intdiv(time(), 30);
    $now = Totp::verify($s, Totp::code($s, $step));
    ok($now !== null && Totp::verify($s, Totp::code($s, $step + 20)) === null);
    ok(Totp::verify($s, Totp::code($s, $step), $now) === null, 'aynı kod ikinci kez kabul edildi');
});
test('demo dosya üreticileri ayrıştırıcıdan geçer', function () use ($tmp) {
    file_put_contents("$tmp/k.json", ScanFiles::kev([['CVE-2021-44228', 'Apache', 'Log4j2', 'x', '2021-12-10', true]], '2026.01.01'));
    file_put_contents("$tmp/e.csv", ScanFiles::epss(['CVE-2021-44228' => [0.9, 0.99]], '2026-01-01'));
    ok(json_decode((string) file_get_contents("$tmp/k.json"), true)['vulnerabilities'][0]['knownRansomwareCampaignUse'] === 'Known');
    ok(str_starts_with((string) file_get_contents("$tmp/e.csv"), '#model_version'));
});

echo "\nSayfalar (duman testi)\n";
// Yol dosyaları kendi değişkenlerini tanımlar; testin değişkenlerini ezmesinler.
$routes = (static function (): array {
    $r = require __DIR__ . '/../src/routes.php';
    foreach (glob(__DIR__ . '/../src/routes/*.php') as $file) {
        $r = array_merge($r, require $file);
    }
    return $r;
})();
$get = static function (string $path) use ($routes): string {
    foreach ($routes as [$m, $pattern, $handler]) {
        if ($m === 'GET' && preg_match('#^' . $pattern . '$#u', $path, $match)) {
            return (string) $handler(...array_filter($match, 'is_string', ARRAY_FILTER_USE_KEY));
        }
    }
    throw new \RuntimeException("Yol yok: $path");
};
Auth::actAs($admin);
$assetCode = $F($A)['asset_code'];
$vulnId = $F($A)['vuln_id'];
$_SESSION['scan_pending']['0123456789abcdef0123456789abcdef'] = ['name' => 'p.nessus', 'opt' => [], 'scanner' => 'nessus',
    'preview' => Scans::preview("$fx/sample.nessus", 'x.nessus', [], 'nessus'), 'user' => $admin['id']];
touch(Scans::pendingDir() . '/0123456789abcdef0123456789abcdef.upload');
$pages = ['/setup', '/scans/check/0123456789abcdef0123456789abcdef', '/', '/findings', '/findings?status=all', '/findings?status=fixed', '/findings?kev=1&overdue=1&sort=due&severity=critical', '/findings?assignee=none&q=ssh',
    "/findings/$A", "/findings/$B", "/findings/$D", "/vulns/$vulnId",
    '/exceptions', '/exceptions?status=all', '/exceptions?status=expired', "/exceptions/$x1", "/exceptions/$x2", "/exceptions/$x3",
    "/exceptions/new?kind=risk_acceptance&ids=$A,$C", "/exceptions/new?kind=false_positive&ids=$A",
    '/assets', '/assets?active=0&exposure=internet', "/assets/$assetCode", "/assets/$assetCode?status=all", "/assets/$assetCode/edit", '/assets/new',
    '/scans', '/scans/new', "/scans/$sA", "/scans/$sB", "/scans/$sC", "/scans/$sO", "/scans/$n1", "/scans/$c1",
    '/feeds', '/reports', '/reports/summary', "/reports/asset/$assetCode", '/departments', '/users', '/settings', '/audit', '/me/security'];
foreach ($pages as $p) {
    test("GET $p", function () use ($get, $p) {
        [$path, $q] = array_pad(explode('?', $p, 2), 2, '');
        $_GET = [];
        parse_str($q, $_GET);
        $html = $get($path);
        ok(str_contains($html, '</html>') && !str_contains($html, 'Warning:') && !str_contains($html, 'Deprecated:'), 'sayfa eksik ya da uyarı içeriyor');
    });
}
$_GET = [];
@unlink(Scans::pendingDir() . '/0123456789abcdef0123456789abcdef.upload');
test('kurulum yapılmadıysa panelde yönlendirme kartı görünür', fn () => ok(str_contains($get('/'), 'href="/setup"')));
test('statik dosya klasörü uygulama yollarıyla çakışmaz', function () use ($routes) {
    // nginx /static/ altını doğrudan dosyadan sunar; aynı önekle uygulama yolu olmamalı.
    foreach ($routes as [, $pattern]) {
        ok(!str_starts_with(ltrim($pattern, '#~^'), '/static'), "yol /static ile başlıyor: $pattern");
    }
    ok(is_file(__DIR__ . '/../public/static/app.js'));
});
test('bilinmeyen kayıt 404', fn () => throws(fn () => $get('/findings/999999'), 'bulunamadı'));
test('formül ve HTML içeren başlık sayfada kaçışlanır', function () use ($get) {
    $_GET = ['status' => 'all'];
    $html = $get('/findings');
    $_GET = [];
    ok(str_contains($html, '=HYPERLINK(&quot;x&quot;) title') && !str_contains($html, '=HYPERLINK("x")'));
});
Auth::actAs($mk('viewer@test.local', 'viewer'));
test('izleyici panel ve bulguları görür', fn () => ok(str_contains($get('/findings'), '</html>')));
test('izleyici yönetim sayfalarını açamaz', fn () => throws(fn () => $get('/users')));
test('izleyici tarama yükleme formunu açamaz', fn () => throws(fn () => $get('/scans/new')));
test('izleyici istisna isteyemez', fn () => throws(fn () => $get("/exceptions/new?kind=risk_acceptance&ids=$A")));
Auth::actAs($approver);
test('onaylayıcı varlık düzenleyemez', fn () => throws(fn () => $get("/assets/$assetCode/edit")));

array_map('unlink', glob("$tmp/*") ?: []);
@rmdir($tmp);
echo "\n" . ($failed ? "\033[31m$failed başarısız\033[0m, " : '') . "$passed başarılı\n";
exit($failed ? 1 : 0);
