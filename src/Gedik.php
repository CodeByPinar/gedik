<?php
declare(strict_types=1);

namespace Gedik;

/** Sabit listeler, SLA ve öncelik hesabı. */
final class Gedik
{
    public const SEVERITIES = [
        'critical' => 'Kritik',
        'high'     => 'Yüksek',
        'medium'   => 'Orta',
        'low'      => 'Düşük',
    ];

    public const STATUSES = [
        'open'           => 'Açık',
        'in_progress'    => 'Çalışılıyor',
        'risk_accepted'  => 'Risk kabul edildi',
        'false_positive' => 'Hatalı tespit',
        'fixed'          => 'Giderildi',
    ];

    /** Çözüm bekleyen (SLA'ya tabi) durumlar. */
    public const ACTIVE = ['open', 'in_progress'];

    public const SCANNERS = [
        'nessus'  => 'Nessus',
        'openvas' => 'OpenVAS / Greenbone',
        'nmap'    => 'Nmap',
        'csv'     => 'Excel / CSV',
    ];

    public const ASSET_TYPES = [
        'server'      => 'Sunucu',
        'workstation' => 'Bilgisayar',
        'network'     => 'Ağ cihazı',
        'web'         => 'Web uygulaması',
        'database'    => 'Veritabanı',
        'cloud'       => 'Bulut kaynağı',
        'other'       => 'Diğer',
    ];

    public const ENVIRONMENTS = ['prod' => 'Üretim', 'test' => 'Test', 'dev' => 'Geliştirme'];

    public const EXPOSURES = [
        'internet' => 'İnternetten erişilebilir',
        'dmz'      => 'DMZ (ara bölge)',
        'internal' => 'Yalnızca iç ağ',
    ];

    public const CRITICALITY = [
        5 => '5 · Çok yüksek',
        4 => '4 · Yüksek',
        3 => '3 · Orta',
        2 => '2 · Düşük',
        1 => '1 · Çok düşük',
    ];

    public const EXCEPTION_KINDS = [
        'risk_acceptance' => 'Risk kabulü',
        'false_positive'  => 'Hatalı tespit',
    ];

    public const EXCEPTION_STATUSES = [
        'pending'  => 'Onay bekliyor',
        'approved' => 'Onaylandı',
        'rejected' => 'Reddedildi',
        'revoked'  => 'Geri alındı',
        'expired'  => 'Süresi doldu',
    ];

    public const EVENT_KINDS = [
        'opened'    => 'Açıldı',
        'reopened'  => 'Yeniden açıldı',
        'fixed'     => 'Giderildi',
        'status'    => 'Durum',
        'assign'    => 'Atama',
        'note'      => 'Not',
        'exception' => 'İstisna',
        'due'       => 'Son tarih',
    ];

    /**
     * Saldırganların sık hedef aldığı servisler. Nmap port listesinde işaretlenir;
     * internete açık varlıkta görünmeleri ayrıca uyarı üretir.
     */
    public const RISKY_PORTS = [
        21 => 'FTP (şifresiz)', 23 => 'Telnet (şifresiz)', 69 => 'TFTP', 135 => 'MS RPC', 139 => 'NetBIOS',
        445 => 'SMB', 1433 => 'MS SQL', 1521 => 'Oracle', 2049 => 'NFS', 3306 => 'MySQL / MariaDB',
        3389 => 'RDP', 5432 => 'PostgreSQL', 5900 => 'VNC', 6379 => 'Redis', 9200 => 'Elasticsearch',
        11211 => 'Memcached', 27017 => 'MongoDB',
    ];

    /** CVSS v3 puanından önem derecesi (NVD eşikleri). 0 → null (bilgi). */
    public static function severityFromCvss(?float $score): ?string
    {
        if ($score === null) {
            return null;
        }
        return match (true) {
            $score >= 9.0 => 'critical',
            $score >= 7.0 => 'high',
            $score >= 4.0 => 'medium',
            $score > 0.0  => 'low',
            default       => null,
        };
    }

    /** Önem derecesine göre SLA günü; internete açıklık ve KEV kısaltır. */
    public static function slaDays(string $severity, string $exposure = 'internal', bool $kev = false): int
    {
        $days = max(1, (int) setting('sla_' . $severity, (string) ['critical' => 15, 'high' => 30, 'medium' => 90, 'low' => 180][$severity]));
        if ($exposure === 'internet' && setting('sla_internet_halve', '1') === '1') {
            $days = max(1, intdiv($days + 1, 2));
        }
        if ($kev) {
            $days = min($days, max(1, (int) setting('sla_kev', '7')));
        }
        return $days;
    }

    public static function dueDate(string $openedAt, string $severity, string $exposure = 'internal', bool $kev = false): string
    {
        return date('Y-m-d', strtotime(substr($openedAt, 0, 10) . ' +' . self::slaDays($severity, $exposure, $kev) . ' days'));
    }

    /**
     * Öncelik puanı (0–100). Sıralama içindir, tek başına karar ölçütü değildir.
     *   CVSS × 5 (en çok 50) + KEV 20 + EPSS × 15 + açıklık (internet 10, DMZ 5) + kritiklik (1→0 … 5→5)
     */
    public static function priority(?float $cvss, string $severity, bool $kev, ?float $epss, string $exposure, int $criticality): int
    {
        $cvss ??= ['critical' => 9.5, 'high' => 7.5, 'medium' => 5.0, 'low' => 2.0][$severity] ?? 0.0;
        $exp = ['internet' => 10, 'dmz' => 5][$exposure] ?? 0;
        $crit = (max(1, min(5, $criticality)) - 1) * 1.25;
        $p = $cvss * 5 + ($kev ? 20 : 0) + ($epss ?? 0.0) * 15 + $exp + $crit;
        return (int) max(0, min(100, round($p)));
    }

    /** Öncelik kademesi: P1 ≥ 70, P2 ≥ 50, P3 ≥ 30, P4. */
    public static function tier(int $priority): string
    {
        return match (true) {
            $priority >= 70 => 'P1',
            $priority >= 50 => 'P2',
            $priority >= 30 => 'P3',
            default         => 'P4',
        };
    }

    public static function normalizeCve(string $s): ?string
    {
        $s = strtoupper(trim($s));
        return preg_match('/^CVE-\d{4}-\d{4,7}$/', $s) ? $s : null;
    }

    /** "CVE-2021-44228, CVE-2021-45046" gibi metinden CVE listesi. */
    public static function cvesFrom(string $text): array
    {
        preg_match_all('/CVE-\d{4}-\d{4,7}/i', $text, $m);
        return array_values(array_unique(array_map('strtoupper', $m[0])));
    }
}
