<?php
declare(strict_types=1);

// DEMO verisi: hayali "Örnek Lojistik A.Ş." için 16 varlık, son 100 güne
// yayılmış 11 tarama (Nmap, Nessus, OpenVAS, CSV), istisnalar ve atamalar.
// Tarama dosyaları bu betikte üretilir ve gerçek içe aktarma kodundan
// geçer; giderilen, yeniden açılan ve süresi geçen bulgular bu yüzden
// gerçek akışın sonucudur.
//
// KEV ve EPSS kayıtları DEMO alt kümesidir: CVE numaraları gerçek, EPSS
// puanları örnektir. Gerçek kullanımda dosyaları CISA ve FIRST'ten indirin.
//
// Kullanım: php bin/seed-demo.php
// GÜVENLİK: Veritabanında kullanıcı varsa çalışmaz. Demo parolası herkesçe
// bilinir; bu betik yalnızca deneme/sunum kurulumları içindir.

require __DIR__ . '/../src/bootstrap.php';

use Gedik\Assets;
use Gedik\Auth;
use Gedik\Db;
use Gedik\Demo\ScanFiles;
use Gedik\Exceptions;
use Gedik\Feeds;
use Gedik\Findings;
use Gedik\Scans;

if (PHP_SAPI !== 'cli') {
    exit(1);
}
if ((int) Db::value('SELECT COUNT(*) FROM users') > 0) {
    fwrite(STDERR, "Veritabanında kullanıcı var; demo verisi yalnızca boş kuruluma yüklenir.\n");
    exit(1);
}

const DEMO_PASSWORD = 'demo-parola-2026';

$users = [];
foreach ([
    'admin'    => ['admin@ornek-lojistik.test',   'Deniz Yılmaz',  'admin'],
    'editor'   => ['ayse@ornek-lojistik.test',    'Ayşe Kaya',     'editor'],
    'approver' => ['mehmet@ornek-lojistik.test',  'Mehmet Demir',  'approver'],
    'editor2'  => ['zeynep@ornek-lojistik.test',  'Zeynep Arslan', 'editor'],
    'viewer'   => ['denetci@ornek-lojistik.test', 'Can Öztürk',    'viewer'],
] as $key => [$email, $name, $role]) {
    $users[$key] = [
        'id' => Db::insert('INSERT INTO users (email, name, role, password_hash) VALUES (?, ?, ?, ?)',
            [$email, $name, $role, password_hash(DEMO_PASSWORD, PASSWORD_DEFAULT)]),
        'email' => $email, 'name' => $name, 'role' => $role,
    ];
}
$as = static function (string $key) use ($users): int {
    Auth::actAs($users[$key]);
    return (int) $users[$key]['id'];
};
Db::exec("REPLACE INTO settings (k, v) VALUES ('org_name', 'Örnek Lojistik A.Ş.'), ('setup_done', '1')");
settings_reset();
$dep = array_column(Db::all('SELECT id, name FROM departments'), 'id', 'name');

$tmp = sys_get_temp_dir() . '/gedik-demo-' . bin2hex(random_bytes(4));
mkdir($tmp, 0700);
$file = static function (string $name, string $content) use ($tmp): string {
    $p = "$tmp/$name";
    file_put_contents($p, $content);
    return $p;
};
$day = static fn (int $ago, int $hour = 2): int => strtotime(date('Y-m-d', strtotime("-$ago days")) . sprintf(' %02d:30:00', $hour));

// ------------------------------------------------------------------ KEV ve EPSS (demo alt kümesi)
$as('editor');
$kev = [
    ['CVE-2021-44228', 'Apache', 'Log4j2', 'Apache Log4j2 Remote Code Execution Vulnerability', '2021-12-10', true],
    ['CVE-2023-4966', 'Citrix', 'NetScaler ADC and NetScaler Gateway', 'Citrix NetScaler ADC and Gateway Buffer Overflow Vulnerability', '2023-10-18', true],
    ['CVE-2021-34527', 'Microsoft', 'Windows', 'Microsoft Windows Print Spooler Remote Code Execution Vulnerability', '2021-11-03', true],
    ['CVE-2017-0144', 'Microsoft', 'SMBv1', 'Microsoft SMBv1 Remote Code Execution Vulnerability', '2022-02-10', true],
    ['CVE-2019-0708', 'Microsoft', 'Remote Desktop Services', 'Microsoft Remote Desktop Services Remote Code Execution Vulnerability', '2021-11-03', true],
    ['CVE-2023-44487', 'IETF', 'HTTP/2', 'HTTP/2 Rapid Reset Attack Vulnerability', '2023-10-10', false],
    ['CVE-2023-27532', 'Veeam', 'Backup & Replication', 'Veeam Backup & Replication Cloud Connect Missing Authentication for Critical Function Vulnerability', '2023-08-22', true],
    ['CVE-2023-6345', 'Google', 'Skia', 'Google Skia Integer Overflow Vulnerability', '2023-11-30', false],
];
Feeds::importKev($file('known_exploited_vulnerabilities.json', ScanFiles::kev($kev, date('Y.m.d'))));
Feeds::importEpss($file('epss_scores.csv', ScanFiles::epss([
    'CVE-2021-44228' => [0.94358, 0.99961], 'CVE-2023-4966' => [0.94290, 0.99942], 'CVE-2021-34527' => [0.93912, 0.99870],
    'CVE-2017-0144' => [0.94120, 0.99910], 'CVE-2019-0708' => [0.94400, 0.99970], 'CVE-2023-44487' => [0.81230, 0.98810],
    'CVE-2023-27532' => [0.86450, 0.99210], 'CVE-2023-6345' => [0.21500, 0.96100], 'CVE-2024-6387' => [0.38900, 0.97320],
    'CVE-2016-2183' => [0.04120, 0.91800], 'CVE-2023-5869' => [0.01350, 0.84500], 'CVE-2022-0778' => [0.02240, 0.88600],
    'CVE-2020-11022' => [0.02870, 0.89900], 'CVE-2024-20674' => [0.00890, 0.81200], 'CVE-1999-0517' => [0.07300, 0.94100],
    'CVE-1999-0524' => [0.00350, 0.71000],
], date('Y-m-d'))));

// ------------------------------------------------------------------ Zafiyet kataloğu
// n: Nessus eklenti no, o: OpenVAS OID son eki (demo numaraları)
$V = [
    'log4shell' => ['n' => 900101, 'o' => '900101', 'port' => 8443, 'svc' => 'https-alt', 'title' => 'Apache Log4j < 2.15.0 Remote Code Execution (Log4Shell)', 'sev' => 4, 'cvss' => 10.0, 'cves' => ['CVE-2021-44228'],
        'vector' => 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 'solution' => 'Log4j kütüphanesini 2.17.1 ya da üstüne yükseltin. Geçici önlem: log4j2.formatMsgNoLookups=true.',
        'desc' => 'Uygulamanın kullandığı Log4j sürümü JNDI araması ile uzaktan kod çalıştırmaya açık.', 'output' => "Path: /opt/portal/lib/log4j-core-2.14.1.jar\nInstalled version : 2.14.1\nFixed version     : 2.17.1"],
    'citrixbleed' => ['n' => 900102, 'o' => '900102', 'title' => 'Citrix ADC and Gateway Sensitive Information Disclosure (CVE-2023-4966)', 'sev' => 4, 'cvss' => 9.4, 'cves' => ['CVE-2023-4966'],
        'solution' => 'NetScaler 13.1-49.15 ya da üstüne yükseltin ve tüm oturumları sonlandırın.', 'desc' => 'Kimlik doğrulaması olmadan oturum belirteçleri sızdırılabilir.', 'output' => 'Installed version: 13.1-48.47'],
    'printnightmare' => ['n' => 900103, 'title' => 'Windows Print Spooler Remote Code Execution (PrintNightmare)', 'sev' => 3, 'cvss' => 8.8, 'cves' => ['CVE-2021-34527'],
        'solution' => 'Temmuz 2021 ve sonrası güvenlik güncellemelerini kurun; gerekmiyorsa Print Spooler hizmetini kapatın.', 'desc' => 'Print Spooler hizmeti yetkili kullanıcının SYSTEM yetkisiyle kod çalıştırmasına izin veriyor.',
        'output' => "Remote version : 10.0.14393.4467\nShould be      : 10.0.14393.4470"],
    'ms17010' => ['n' => 900104, 'title' => 'MS17-010: Microsoft Windows SMB Server Remote Code Execution (EternalBlue)', 'sev' => 4, 'cvss' => 8.1, 'cves' => ['CVE-2017-0144'],
        'solution' => 'MS17-010 güncellemesini kurun ve SMBv1\'i kapatın.', 'desc' => 'SMBv1 sunucusu uzaktan kod çalıştırmaya açık.'],
    'bluekeep' => ['n' => 900105, 'title' => 'Microsoft RDP RCE (BlueKeep) (CVE-2019-0708)', 'sev' => 4, 'cvss' => 9.8, 'cves' => ['CVE-2019-0708'],
        'solution' => 'Güncellemeyi kurun; RDP\'yi yalnızca yönetim ağına açın ve NLA\'yı etkinleştirin.', 'desc' => 'Uzak Masaüstü Hizmetleri kimlik doğrulaması olmadan kod çalıştırmaya açık.'],
    'eol2008' => ['n' => 900106, 'title' => 'Microsoft Windows Server 2008 R2 Unsupported Version Detection', 'sev' => 4, 'cvss' => 10.0, 'cves' => [],
        'solution' => 'Desteklenen bir Windows Server sürümüne geçin.', 'desc' => 'İşletim sistemi üretici desteği dışında; yeni açıklar için güncelleme çıkmıyor.'],
    'eolwin10' => ['n' => 900107, 'title' => 'Microsoft Windows 10 Version 21H2 Unsupported Version Detection', 'sev' => 4, 'cvss' => 10.0, 'cves' => [],
        'solution' => 'Windows 10 22H2 ya da Windows 11\'e yükseltin.', 'desc' => 'Sürüm güvenlik güncellemesi almıyor.'],
    'kb2024' => ['n' => 900108, 'title' => 'KB5034127: Windows Server 2019 Security Update (January 2024)', 'sev' => 3, 'cvss' => 9.0, 'cves' => ['CVE-2024-20674'],
        'solution' => 'Ocak 2024 toplu güncellemesini kurun.', 'desc' => 'Kerberos güvenlik özelliği atlatma dahil birden çok açık.'],
    'regresshion' => ['n' => 900109, 'o' => '900109', 'title' => 'OpenSSH < 9.8p1 Signal Handler Race Condition (regreSSHion)', 'sev' => 3, 'cvss' => 8.1, 'cves' => ['CVE-2024-6387'],
        'solution' => 'OpenSSH\'i dağıtımın yamalı paketine yükseltin. Geçici önlem: LoginGraceTime 0.', 'desc' => 'Kimliği doğrulanmamış saldırgan root yetkisiyle kod çalıştırabilir (glibc tabanlı Linux).',
        'port' => 22, 'svc' => 'ssh', 'output' => 'Installed: OpenSSH_8.9p1 Ubuntu-3ubuntu0.6'],
    'http2' => ['o' => '900110', 'title' => 'HTTP/2 Rapid Reset Denial of Service (CVE-2023-44487)', 'sev' => 3, 'cvss' => 7.5, 'cves' => ['CVE-2023-44487'], 'port' => 443,
        'solution' => 'nginx 1.25.3 ya da dağıtımın yamalı sürümüne yükseltin; http2 eşzamanlı akış sınırını düşürün.', 'desc' => 'Akış sıfırlama ile sunucu kaynakları tüketilebilir.'],
    'tls10' => ['n' => 900111, 'o' => '900111', 'title' => 'TLS Version 1.0 Protocol Detection', 'sev' => 2, 'cvss' => 6.5, 'cves' => [], 'port' => 443, 'svc' => 'www',
        'solution' => 'TLS 1.0 ve 1.1\'i kapatın, yalnızca TLS 1.2 ve 1.3 bırakın.', 'desc' => 'Sunucu eski ve zayıf TLS 1.0 protokolünü kabul ediyor.'],
    'sweet32' => ['n' => 900112, 'o' => '900112', 'title' => 'SSL Medium Strength Cipher Suites Supported (SWEET32)', 'sev' => 3, 'cvss' => 7.5, 'cves' => ['CVE-2016-2183'], 'port' => 443, 'svc' => 'www',
        'solution' => '3DES ve 64 bit blok şifreleri kapatın.', 'desc' => 'Sunucu 64 bit blok şifreli (3DES) şifre takımlarını kabul ediyor.'],
    'certexp' => ['o' => '900113', 'title' => 'SSL Certificate Expired', 'sev' => 2, 'cvss' => 5.3, 'cves' => [], 'port' => 443,
        'solution' => 'Sertifikayı yenileyin.', 'desc' => 'Sunucu sertifikasının geçerlilik süresi dolmuş.'],
    'postgres' => ['n' => 900114, 'title' => 'PostgreSQL 13.x < 13.13 Multiple Vulnerabilities', 'sev' => 3, 'cvss' => 8.8, 'cves' => ['CVE-2023-5869'], 'port' => 5432, 'svc' => 'postgresql',
        'solution' => 'PostgreSQL 13.13 ya da üstüne yükseltin.', 'desc' => 'Dizi değiştirme fonksiyonlarında tam sayı taşması ile kod çalıştırma.', 'output' => 'Installed version: 13.11'],
    'smbsign' => ['n' => 900115, 'title' => 'SMB Signing not required', 'sev' => 2, 'cvss' => 5.3, 'cves' => [], 'port' => 445, 'svc' => 'cifs',
        'solution' => 'Grup ilkesiyle "Microsoft network server: Digitally sign communications (always)" ayarını etkinleştirin.', 'desc' => 'SMB imzası zorunlu değil; ortadaki adam saldırısına açık.'],
    'telnet' => ['n' => 900116, 'title' => 'Unencrypted Telnet Server', 'sev' => 2, 'cvss' => 6.5, 'cves' => [], 'port' => 23, 'svc' => 'telnet',
        'solution' => 'Telnet\'i kapatın, SSH kullanın.', 'desc' => 'Yönetim trafiği şifresiz.'],
    'snmp' => ['n' => 900117, 'title' => 'SNMP Agent Default Community Name (public)', 'sev' => 3, 'cvss' => 7.5, 'cves' => ['CVE-1999-0517'], 'port' => 161, 'proto' => 'udp', 'svc' => 'snmp',
        'solution' => 'Varsayılan topluluk adını kaldırın; SNMPv3 kullanın.', 'desc' => 'Cihaz "public" topluluk adıyla yapılandırma bilgisi veriyor.'],
    'openssl' => ['n' => 900118, 'o' => '900118', 'title' => 'OpenSSL 1.1.1 < 1.1.1n Infinite Loop (CVE-2022-0778)', 'sev' => 3, 'cvss' => 7.5, 'cves' => ['CVE-2022-0778'], 'port' => 443,
        'solution' => 'OpenSSL 1.1.1n ya da üstüne yükseltin.', 'desc' => 'Hazırlanmış sertifika ile hizmet dışı bırakma.'],
    'jquery' => ['n' => 900119, 'o' => '900119', 'title' => 'jQuery 1.2 < 3.5.0 Multiple XSS', 'sev' => 2, 'cvss' => 6.1, 'cves' => ['CVE-2020-11022'], 'port' => 443, 'svc' => 'www',
        'solution' => 'jQuery 3.5.0 ya da üstüne yükseltin.', 'desc' => 'Güvenilmeyen HTML\'in işlenmesinde siteler arası betik çalıştırma.', 'output' => "URL: /assets/js/jquery-1.12.4.min.js\nInstalled: 1.12.4"],
    'icmpts' => ['n' => 900120, 'o' => '900120', 'title' => 'ICMP Timestamp Request Remote Date Disclosure', 'sev' => 1, 'cvss' => 2.1, 'cves' => ['CVE-1999-0524'], 'port' => 0, 'proto' => 'icmp',
        'solution' => 'Güvenlik duvarında ICMP timestamp isteklerini engelleyin.', 'desc' => 'Sunucu saati uzaktan öğrenilebiliyor.'],
    'sshkex' => ['n' => 900121, 'o' => '900121', 'title' => 'SSH Weak Key Exchange Algorithms Enabled', 'sev' => 1, 'cvss' => 3.7, 'cves' => [], 'port' => 22, 'svc' => 'ssh',
        'solution' => 'diffie-hellman-group1-sha1 ve group-exchange-sha1 algoritmalarını kapatın.', 'desc' => 'SSH sunucusu zayıf anahtar değişim algoritmalarını kabul ediyor.'],
    'trace' => ['n' => 900122, 'o' => '900122', 'title' => 'HTTP TRACE / TRACK Methods Allowed', 'sev' => 2, 'cvss' => 5.3, 'cves' => [], 'port' => 443, 'svc' => 'www',
        'solution' => 'Web sunucusunda TRACE yöntemini kapatın.', 'desc' => 'TRACE yöntemi açık.'],
    'veeam' => ['n' => 900123, 'title' => 'Veeam Backup and Replication Credential Disclosure (CVE-2023-27532)', 'sev' => 3, 'cvss' => 7.5, 'cves' => ['CVE-2023-27532'], 'port' => 9401, 'svc' => 'veeam',
        'solution' => 'Veeam B&R 12 (build 12.0.0.1420 P20230223) ya da 11a (11.0.1.1261 P20230227) sürümüne yükseltin.', 'desc' => 'Kimliği doğrulanmamış kullanıcı yapılandırma veritabanındaki şifreli kimlik bilgilerini alabilir.'],
    'chrome' => ['n' => 900124, 'title' => 'Google Chrome < 119.0.6045.199 Multiple Vulnerabilities', 'sev' => 3, 'cvss' => 8.8, 'cves' => ['CVE-2023-6345'],
        'solution' => 'Chrome\'u güncelleyin; otomatik güncellemenin ilkeyle kapatılmadığını kontrol edin.', 'desc' => 'Skia bileşeninde tam sayı taşması; aktif olarak istismar ediliyor.', 'output' => "Path: C:\\Program Files\\Google\\Chrome\\Application\nInstalled version: 118.0.5993.118"],
];

$item = static function (string $key, string $scanner, array $over = []) use ($V): array {
    $v = $V[$key];
    return $over + [
        'id' => $scanner === 'nessus' ? (string) $v['n'] : '1.3.6.1.4.1.25623.1.0.' . $v['o'],
        'title' => $v['title'], 'sev' => $v['sev'], 'cvss' => $v['cvss'], 'cves' => $v['cves'], 'vector' => $v['vector'] ?? null,
        'port' => $v['port'] ?? 0, 'proto' => $v['proto'] ?? 'tcp', 'svc' => $v['svc'] ?? 'general',
        'solution' => $v['solution'], 'desc' => $v['desc'], 'output' => $v['output'] ?? null,
    ];
};

// ------------------------------------------------------------------ Varlıklar
// [ip, ad, işletim sistemi, tür, ortam, açıklık, kritiklik, birim, sahibi, portlar]
$H = [
    'www'    => ['203.0.113.10', 'www.ornek-lojistik.test', 'Ubuntu 22.04', 'web', 'prod', 'internet', 4, 'Yazılım Geliştirme', 'editor2', [[22, 'ssh', 'OpenSSH 8.9p1'], [80, 'http', 'nginx 1.18.0'], [443, 'https', 'nginx 1.18.0']]],
    'portal' => ['203.0.113.11', 'portal.ornek-lojistik.test', 'Ubuntu 20.04', 'web', 'prod', 'internet', 5, 'Yazılım Geliştirme', 'editor2', [[443, 'https', 'nginx 1.18.0'], [8443, 'https-alt', 'Apache Tomcat 9.0.50']]],
    'vpn'    => ['203.0.113.20', 'vpn.ornek-lojistik.test', 'Citrix NetScaler 13.1', 'network', 'prod', 'internet', 5, 'Ağ ve Güvenlik', 'editor', [[443, 'https', 'Citrix NetScaler'], [22, 'ssh', 'OpenSSH 7.4']]],
    'mail'   => ['203.0.113.25', 'mail.ornek-lojistik.test', 'Debian 11', 'server', 'prod', 'internet', 4, 'Altyapı', 'editor', [[25, 'smtp', 'Postfix'], [443, 'https', 'nginx 1.18.0'], [993, 'imaps', 'Dovecot']]],
    'proxy'  => ['10.10.1.10', 'dmz-proxy01.ornek.local', 'Ubuntu 22.04', 'server', 'prod', 'dmz', 3, 'Ağ ve Güvenlik', 'editor', [[22, 'ssh', 'OpenSSH 8.9p1'], [3128, 'http-proxy', 'Squid 5.2']]],
    'dc01'   => ['10.0.0.10', 'dc01.ornek.local', 'Windows Server 2019', 'server', 'prod', 'internal', 5, 'Altyapı', 'editor', [[53, 'domain', ''], [88, 'kerberos-sec', ''], [389, 'ldap', ''], [445, 'microsoft-ds', '']]],
    'dc02'   => ['10.0.0.11', 'dc02.ornek.local', 'Windows Server 2019', 'server', 'prod', 'internal', 5, 'Altyapı', 'editor', [[53, 'domain', ''], [88, 'kerberos-sec', ''], [389, 'ldap', ''], [445, 'microsoft-ds', '']]],
    'erpdb'  => ['10.0.0.20', 'erp-db01.ornek.local', 'Rocky Linux 8.8', 'database', 'prod', 'internal', 5, 'Yazılım Geliştirme', 'editor2', [[22, 'ssh', 'OpenSSH 8.0'], [5432, 'postgresql', 'PostgreSQL 13.11']]],
    'erpapp' => ['10.0.0.21', 'erp-app01.ornek.local', 'Windows Server 2016', 'server', 'prod', 'internal', 5, 'Yazılım Geliştirme', 'editor2', [[443, 'https', 'Microsoft IIS 10.0'], [3389, 'ms-wbt-server', '']]],
    'fs01'   => ['10.0.0.30', 'fs01.ornek.local', 'Windows Server 2008 R2', 'server', 'prod', 'internal', 4, 'Altyapı', 'editor', [[445, 'microsoft-ds', ''], [3389, 'ms-wbt-server', '']]],
    'print'  => ['10.0.0.40', 'print01.ornek.local', 'Windows Server 2016', 'server', 'prod', 'internal', 2, 'Bilgi İşlem', 'editor', [[445, 'microsoft-ds', ''], [9100, 'jetdirect', '']]],
    'backup' => ['10.0.0.50', 'backup01.ornek.local', 'Windows Server 2019', 'server', 'prod', 'internal', 5, 'Altyapı', 'editor', [[443, 'https', ''], [9401, 'veeam', 'Veeam Backup']]],
    'pc15'   => ['10.0.2.15', 'depo-pc-15.ornek.local', 'Windows 10 21H2', 'workstation', 'prod', 'internal', 2, 'Bilgi İşlem', null, [[445, 'microsoft-ds', '']]],
    'pc16'   => ['10.0.2.16', 'depo-pc-16.ornek.local', 'Windows 10 22H2', 'workstation', 'prod', 'internal', 2, 'Bilgi İşlem', null, [[445, 'microsoft-ds', '']]],
    'sw01'   => ['10.0.3.1', 'core-sw01.ornek.local', 'Cisco IOS 15.2', 'network', 'prod', 'internal', 4, 'Ağ ve Güvenlik', 'editor', [[22, 'ssh', 'Cisco SSH 1.25'], [23, 'telnet', 'Cisco telnetd']]],
    'testweb' => ['10.0.0.60', 'test-web01.ornek.local', 'Ubuntu 20.04', 'web', 'test', 'internal', 2, 'Yazılım Geliştirme', 'editor2', [[22, 'ssh', 'OpenSSH 8.2p1'], [443, 'https', 'Apache httpd 2.4.41']]],
];
$nmapHosts = static function (array $keys, array $extra = []) use ($H): array {
    $out = [];
    foreach ($keys as $k) {
        [$ip, $name, $os, , , , , , , $ports] = $H[$k];
        $out[] = ['ip' => $ip, 'hostname' => $name, 'os' => $os, 'ports' => array_map(static fn ($p) => ['port' => $p[0], 'svc' => $p[1], 'product' => $p[2]], array_merge($ports, $extra[$k] ?? []))];
    }
    return $out;
};

// Hangi bulgu hangi taramada görülür: [host => [zafiyet => [tarama sıraları]]]
$internal = [
    'dc01'    => ['kb2024' => [1], 'smbsign' => [1, 2, 3, 4], 'icmpts' => [1, 2, 3, 4]],
    'dc02'    => ['kb2024' => [1, 2], 'smbsign' => [1, 2, 3, 4]],
    'erpdb'   => ['postgres' => [1, 2, 3, 4], 'sshkex' => [1, 2, 3, 4], 'openssl' => [1, 2]],
    'erpapp'  => ['tls10' => [2, 3, 4], 'sweet32' => [1, 2, 3, 4]],
    'fs01'    => ['bluekeep' => [1, 2, 3, 4], 'eol2008' => [1, 2, 3, 4], 'ms17010' => [1, 2, 3], 'smbsign' => [1, 2, 3, 4]],
    'print'   => ['printnightmare' => [1, 3, 4], 'smbsign' => [1, 2, 3, 4]],
    'backup'  => ['veeam' => [1, 2, 3], 'tls10' => [1, 2, 3, 4]],
    'pc15'    => ['chrome' => [1, 2], 'eolwin10' => [1, 2, 3, 4]],
    'pc16'    => ['chrome' => [1, 2, 3, 4]],
    'pc17'    => ['chrome' => [4], 'smbsign' => [4]],
    'sw01'    => ['snmp' => [1, 2, 3, 4], 'telnet' => [1, 2, 3, 4], 'sshkex' => [1, 2, 3, 4]],
    'testweb' => ['tls10' => [1, 2, 3, 4], 'trace' => [1, 2], 'jquery' => [1, 2, 3, 4], 'regresshion' => [1, 2, 3]],
];
$dmz = [
    'www'    => ['regresshion' => [1, 2, 3, 4], 'http2' => [1], 'tls10' => [1, 2], 'jquery' => [1, 2, 3, 4], 'trace' => [3, 4]],
    'portal' => ['log4shell' => [1], 'sweet32' => [1, 2, 3, 4]],
    'vpn'    => ['citrixbleed' => [1], 'sshkex' => [1, 2, 3, 4]],
    'mail'   => ['certexp' => [3, 4], 'tls10' => [1, 2, 3, 4], 'openssl' => [1, 2, 3, 4]],
    'proxy'  => ['icmpts' => [1, 2, 3, 4], 'regresshion' => [2, 3, 4]],
];
$H['pc17'] = ['10.0.2.17', 'depo-pc-17.ornek.local', 'Windows 11 23H2', 'workstation', 'prod', 'internal', 2, 'Bilgi İşlem', null, [[445, 'microsoft-ds', '']]];
$scanHosts = static function (array $matrix, int $n, string $scanner) use ($H, $item): array {
    $out = [];
    foreach ($matrix as $k => $vulns) {
        $items = [];
        foreach ($vulns as $v => $when) {
            if (in_array($n, $when, true)) {
                $items[] = $item($v, $scanner);
            }
        }
        if ($k === 'pc17' && $n < 4) {
            continue;
        }
        [$ip, $name, $os, , , , , , , $ports] = $H[$k];
        $out[] = ['ip' => $ip, 'hostname' => $name, 'os' => $os, 'items' => $items,
            'ports' => array_map(static fn ($p) => ['port' => $p[0], 'svc' => $p[1]], $ports)];
    }
    return $out;
};

$imported = [];
$import = static function (string $name, string $content, string $title, ?int $at = null) use ($file, &$imported): string {
    $code = Scans::import($file($name, $content), $name, ['name' => $title] + ($at ? ['scanned_at' => date('Y-m-d H:i', $at)] : []));
    $imported[] = $code;
    return $code;
};

// 1) Nmap keşfi; varlık bilgileri tamamlanır.
$as('editor');
$import('kesif-2026-q3.xml', ScanFiles::nmap($nmapHosts(array_keys(array_diff_key($H, ['pc17' => 1]))), $day(100, 1)), 'Ağ keşfi (Nmap)');
foreach ($H as $k => [$ip, $name, $os, $type, $env, $exp, $crit, $dept, $owner]) {
    $a = Db::one('SELECT * FROM assets WHERE ip = ?', [$ip]);
    if ($a) {
        Assets::update($a, ['hostname' => $name, 'ip' => $ip, 'os' => $os, 'asset_type' => $type, 'environment' => $env, 'exposure' => $exp,
            'criticality' => $crit, 'department_id' => $dep[$dept], 'owner_id' => $owner ? $users[$owner]['id'] : null, 'is_active' => '1',
            'notes' => $k === 'fs01' ? 'Eski dosya sunucusu. Paylaşımlar Q1 2027\'de yeni sunucuya taşınacak.' : null]);
    }
}

// 2) Tarama takvimi: iç ağ Nessus, DMZ OpenVAS (son 100 gün).
$import('ic-ag-1.nessus', ScanFiles::nessus($scanHosts($internal, 1, 'nessus'), $day(95), 'İç ağ aylık'), 'İç ağ aylık tarama');
$import('dmz-1.xml', ScanFiles::openvas($scanHosts($dmz, 1, 'openvas'), $day(88, 3)), 'DMZ ve dış yüz');
$import('ic-ag-2.nessus', ScanFiles::nessus($scanHosts($internal, 2, 'nessus'), $day(60), 'İç ağ aylık'), 'İç ağ aylık tarama');
$import('dmz-2.xml', ScanFiles::openvas($scanHosts($dmz, 2, 'openvas'), $day(55, 3)), 'DMZ ve dış yüz');
$import('ic-ag-3.nessus', ScanFiles::nessus($scanHosts($internal, 3, 'nessus'), $day(30), 'İç ağ aylık'), 'İç ağ aylık tarama');
$import('dmz-3.xml', ScanFiles::openvas($scanHosts($dmz, 3, 'openvas'), $day(25, 3)), 'DMZ ve dış yüz');
// Nmap: DMZ proxy'de RDP açılmış.
$import('kesif-2026-q4.xml', ScanFiles::nmap($nmapHosts(array_keys(array_diff_key($H, ['pc17' => 1])), ['proxy' => [[3389, 'ms-wbt-server', '']]]), $day(8, 1)), 'Ağ keşfi (Nmap)');
$as('editor2');
$import('ic-ag-4.nessus', ScanFiles::nessus($scanHosts($internal, 4, 'nessus'), $day(6), 'İç ağ aylık'), 'İç ağ aylık tarama');
Assets::update(Db::one("SELECT * FROM assets WHERE ip = '10.0.2.17'"), ['hostname' => 'depo-pc-17.ornek.local', 'ip' => '10.0.2.17', 'os' => 'Windows 11 23H2',
    'asset_type' => 'workstation', 'environment' => 'prod', 'exposure' => 'internal', 'criticality' => 2, 'department_id' => $dep['Bilgi İşlem'], 'is_active' => '1']);
$import('dmz-4.xml', ScanFiles::openvas($scanHosts($dmz, 4, 'openvas'), $day(4, 3)), 'DMZ ve dış yüz');
// Sızma testi bulguları (CSV).
$import('sizma-testi-portal.csv', ScanFiles::csv([['ip' => '203.0.113.11', 'hostname' => 'portal.ornek-lojistik.test', 'items' => [
    ['id' => 'PT-01', 'title' => 'Kimlik doğrulamasız API uç noktası (/api/v1/shipments)', 'sev' => 3, 'cvss' => 7.5, 'port' => 443,
        'desc' => 'Gönderi listesi oturum açmadan alınabiliyor.', 'solution' => 'Uç noktayı kimlik doğrulama arkasına alın.'],
    ['id' => 'PT-02', 'title' => 'Sipariş detayında yetki kontrolü eksik (IDOR)', 'sev' => 3, 'cvss' => 8.1, 'port' => 443,
        'desc' => 'Sipariş numarası değiştirilerek başka müşterinin siparişi görülebiliyor.', 'solution' => 'Sunucu tarafında sahiplik kontrolü ekleyin.'],
    ['id' => 'PT-03', 'title' => 'Oturum çerezinde Secure ve HttpOnly bayrakları yok', 'sev' => 1, 'cvss' => 3.1, 'port' => 443,
        'desc' => 'JSESSIONID çerezi bayraksız.', 'solution' => 'Çerezi Secure, HttpOnly ve SameSite=Lax ile gönderin.'],
]]]), 'Portal sızma testi (dış firma)', $day(3, 15));

// ------------------------------------------------------------------ Atama ve iş kayıtları
$active = Findings::list(['status' => 'active']);
$ticket = 4100;
foreach ($active as $f) {
    $owner = Db::value('SELECT owner_id FROM assets WHERE code = ?', [$f['asset_code']]);
    if ($f['severity'] === 'low' || $owner === null || $f['hostname'] === 'depo-pc-16.ornek.local') {
        continue;
    }
    $as((int) $owner === $users['editor2']['id'] ? 'editor2' : 'editor');
    Findings::assign($f, (int) $owner, in_array($f['severity'], ['critical', 'high'], true) ? 'ITSM-' . $ticket++ : null);
    if ($f['severity'] === 'critical' || str_contains($f['title'], 'regreSSHion')) {
        Findings::setStatus(Findings::get((int) $f['id']), 'in_progress', 'Değişiklik kaydı açıldı, bakım penceresi planlandı.');
    }
}
$byTitle = static function (string $host, string $like): array {
    $id = (int) Db::value('SELECT f.id FROM findings f JOIN assets a ON a.id = f.asset_id JOIN vulns v ON v.id = f.vuln_id
        WHERE a.hostname = ? AND v.title LIKE ? ORDER BY f.id LIMIT 1', [$host, "%$like%"]);
    return Findings::get($id) ?? throw new RuntimeException("Demo bulgusu yok: $host / $like");
};
$as('editor');
Findings::note($byTitle('print01.ornek.local', 'PrintNightmare'), 'Ekim güncellemesi sonrası geri alma yapılmış; yama yeniden uygulanacak. Hizmet kapatılamıyor (depo etiket yazıcıları).');
Findings::note($byTitle('dmz-proxy01.ornek.local', 'regreSSHion'), 'SSH yalnızca yönetim VLAN\'ına açık; yine de paket güncellenecek.');

// ------------------------------------------------------------------ İstisnalar
$as('editor');
$fsIds = [(int) $byTitle('fs01.ornek.local', 'BlueKeep')['id'], (int) $byTitle('fs01.ornek.local', 'Unsupported')['id']];
$x1 = Exceptions::request('risk_acceptance', $fsIds,
    'Sunucu 2027 ilk çeyreğinde kapatılacak; uygulama üreticisi 2008 R2 dışında desteklemiyor. Yükseltme taşıma projesiyle birlikte yapılacak.',
    "RDP yalnızca yönetim VLAN'ından erişilebilir (FW kuralı 214).\nSMBv1 kapatıldı.\nSunucu EDR ile izleniyor.", date('Y-m-d', strtotime('+120 days')));
$x2 = Exceptions::request('risk_acceptance', [(int) $byTitle('core-sw01.ornek.local', 'Telnet')['id']],
    'Telnet yalnızca eski konsol sunucusundan kullanılıyor; switch yenilemesi bütçe onayı bekliyor.',
    'Telnet erişimi ACL ile yalnızca 10.0.9.5 adresine açık.', date('Y-m-d', strtotime('+5 days')));
$x3 = Exceptions::request('risk_acceptance', [(int) $byTitle('dc01.ornek.local', 'SMB Signing')['id'], (int) $byTitle('dc02.ornek.local', 'SMB Signing')['id']],
    'SMB imzası zorunlu yapılınca eski depo el terminalleri paylaşıma bağlanamıyor.', null, date('Y-m-d', strtotime('+365 days')));
$as('editor2');
$x4 = Exceptions::request('false_positive', [(int) $byTitle('erp-db01.ornek.local', 'PostgreSQL')['id']],
    'Rocky Linux paketi postgresql-13.11-1.el8_8 güvenlik yamasını backport ile içeriyor (RHSA). Tarayıcı yalnızca sürüm numarasına bakıyor.',
    null, null);
$as('approver');
Exceptions::approve(Exceptions::get($x1), 'Taşıma projesi takvimi ekte. 120 gün sonra yeniden değerlendirilecek.');
Exceptions::approve(Exceptions::get($x2), 'Switch yenilemesi onaylanana kadar.');
Exceptions::reject(Exceptions::get($x3), 'Etki alanı denetleyicilerinde SMB imzası zorunlu. El terminalleri için ayrı paylaşım sunucusu kurulsun.');

// Temizlik
array_map('unlink', glob("$tmp/*"));
rmdir($tmp);
Auth::actAs(null);

$s = \Gedik\Stats::summary();
echo "Demo verisi yüklendi: {$s['assets_n']} varlık, " . count($imported) . " tarama, {$s['active_n']} açık bulgu ({$s['critical_n']} kritik, {$s['overdue_n']} süresi geçen).\n";
echo "Kullanıcılar (parola: " . DEMO_PASSWORD . "):\n";
foreach ($users as $u) {
    echo "  {$u['email']}  ({$u['role']})\n";
}
