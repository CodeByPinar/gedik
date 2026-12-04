<?php
declare(strict_types=1);

namespace Gedik;

/** Panel ve rapor ölçüleri. */
final class Stats
{
    public static function summary(): array
    {
        $s = Db::one(
            "SELECT SUM(f.status IN ('open','in_progress')) AS active_n,
                    SUM(f.status IN ('open','in_progress') AND v.severity = 'critical') AS critical_n,
                    SUM(f.status IN ('open','in_progress') AND v.severity = 'high') AS high_n,
                    SUM(f.status IN ('open','in_progress') AND v.severity = 'medium') AS medium_n,
                    SUM(f.status IN ('open','in_progress') AND v.severity = 'low') AS low_n,
                    SUM(f.status IN ('open','in_progress') AND f.due_date < CURDATE()) AS overdue_n,
                    SUM(f.status IN ('open','in_progress') AND f.due_date BETWEEN CURDATE() AND CURDATE() + INTERVAL ? DAY) AS soon_n,
                    SUM(f.status IN ('open','in_progress') AND f.assignee_id IS NULL) AS unassigned_n,
                    SUM(f.status = 'risk_accepted') AS accepted_n,
                    SUM(f.status = 'false_positive') AS fp_n,
                    SUM(f.status = 'fixed' AND f.fixed_at >= NOW() - INTERVAL 30 DAY) AS fixed30_n,
                    SUM(f.status IN ('open','in_progress') AND f.first_seen >= NOW() - INTERVAL 30 DAY) AS new30_n,
                    SUM(f.status IN ('open','in_progress') AND EXISTS (SELECT 1 FROM vuln_cves vc JOIN kev k ON k.cve = vc.cve WHERE vc.vuln_id = v.id)) AS kev_n
               FROM findings f JOIN vulns v ON v.id = f.vuln_id JOIN assets a ON a.id = f.asset_id AND a.is_active = 1",
            [(int) setting('warn_days', '7')]
        );
        $s = array_map('intval', $s ?? []);
        $s['assets_n'] = (int) Db::value('SELECT COUNT(*) FROM assets WHERE is_active = 1');
        $s['internet_n'] = (int) Db::value("SELECT COUNT(*) FROM assets WHERE is_active = 1 AND exposure = 'internet'");
        $s['pending_ex_n'] = (int) Db::value("SELECT COUNT(*) FROM exceptions WHERE status = 'pending'");
        $s['last_scan'] = Db::one('SELECT code, name, scanned_at FROM scans ORDER BY scanned_at DESC LIMIT 1');
        $s['stale_n'] = (int) Db::value('SELECT COUNT(*) FROM assets WHERE is_active = 1 AND (last_seen IS NULL OR last_seen < NOW() - INTERVAL 30 DAY)');
        return $s + self::sla();
    }

    /**
     * Son 90 günde giderilen bulgular: süresinde giderilme oranı ve ortalama
     * giderme süresi (gün, önem derecesine göre).
     */
    public static function sla(int $days = 90): array
    {
        $rows = Db::all(
            "SELECT v.severity, COUNT(*) AS n, SUM(DATE(f.fixed_at) <= f.due_date) AS ontime_n, AVG(DATEDIFF(f.fixed_at, f.opened_at)) AS mttr
               FROM findings f JOIN vulns v ON v.id = f.vuln_id
              WHERE f.status = 'fixed' AND f.fixed_at >= NOW() - INTERVAL ? DAY GROUP BY v.severity", [$days]);
        $by = [];
        $n = 0;
        $ok = 0;
        foreach ($rows as $r) {
            $by[$r['severity']] = ['n' => (int) $r['n'], 'ontime_pct' => (int) round(100 * $r['ontime_n'] / max(1, $r['n'])), 'mttr' => (int) round((float) $r['mttr'])];
            $n += (int) $r['n'];
            $ok += (int) $r['ontime_n'];
        }
        return ['sla_n' => $n, 'sla_pct' => $n ? (int) round(100 * $ok / $n) : null, 'sla_by' => $by];
    }

    /** Son $weeks haftanın her hafta sonunda açık bulgu sayısı (önem derecesine göre). */
    public static function trend(int $weeks = 12): array
    {
        $out = [];
        for ($i = $weeks - 1; $i >= 0; $i--) {
            $d = date('Y-m-d 23:59:59', strtotime("-$i weeks"));
            $r = Db::one(
                "SELECT SUM(v.severity = 'critical') AS critical, SUM(v.severity = 'high') AS high, SUM(v.severity = 'medium') AS medium, SUM(v.severity = 'low') AS low
                   FROM findings f JOIN vulns v ON v.id = f.vuln_id
                  WHERE f.first_seen <= ? AND (f.fixed_at IS NULL OR f.fixed_at > ?) AND f.status <> 'false_positive'", [$d, $d]);
            $out[] = ['date' => substr($d, 0, 10)] + array_map('intval', $r ?? []);
        }
        return $out;
    }

    /** Açık bulgusu en riskli varlıklar (öncelik puanı toplamı). */
    public static function topAssets(int $limit = 8): array
    {
        $by = [];
        foreach (Findings::list(['status' => 'active']) as $f) {
            $k = $f['asset_code'];
            $by[$k] ??= ['code' => $k, 'label' => trim(($f['hostname'] ?? '') . ' ' . ($f['ip'] ?? '')), 'exposure' => $f['exposure'], 'score' => 0, 'n' => 0, 'p1' => 0];
            $by[$k]['score'] += $f['priority'];
            $by[$k]['n']++;
            $by[$k]['p1'] += $f['tier'] === 'P1' ? 1 : 0;
        }
        usort($by, static fn ($a, $b) => $b['score'] <=> $a['score']);
        return array_slice($by, 0, $limit);
    }

    public static function byDepartment(): array
    {
        return Db::all(
            "SELECT COALESCE(d.name, 'Birimi atanmamış') AS name, COUNT(*) AS n,
                    SUM(v.severity IN ('critical','high')) AS ch_n, SUM(f.due_date < CURDATE()) AS overdue_n
               FROM findings f JOIN vulns v ON v.id = f.vuln_id JOIN assets a ON a.id = f.asset_id AND a.is_active = 1
          LEFT JOIN departments d ON d.id = a.department_id
              WHERE f.status IN ('open','in_progress')
           GROUP BY d.id ORDER BY ch_n DESC, n DESC");
    }

    /** En çok varlığı etkileyen zafiyetler. */
    public static function topVulns(int $limit = 10): array
    {
        return Db::all(
            "SELECT v.id, v.title, v.severity, v.cvss3, COUNT(DISTINCT f.asset_id) AS asset_n,
                    EXISTS (SELECT 1 FROM vuln_cves vc JOIN kev k ON k.cve = vc.cve WHERE vc.vuln_id = v.id) AS kev
               FROM findings f JOIN vulns v ON v.id = f.vuln_id
              WHERE f.status IN ('open','in_progress')
           GROUP BY v.id ORDER BY FIELD(v.severity, 'critical', 'high', 'medium', 'low'), asset_n DESC LIMIT " . $limit);
    }

    /** İnternete açık varlıklarda riskli servisler (Nmap). */
    public static function riskyExposed(): array
    {
        $ports = array_keys(Gedik::RISKY_PORTS);
        return Db::all(
            "SELECT a.code, a.hostname, a.ip, a.exposure, ap.port, ap.protocol, ap.service, ap.first_seen
               FROM asset_ports ap JOIN assets a ON a.id = ap.asset_id AND a.is_active = 1
              WHERE ap.state = 'open' AND a.exposure IN ('internet','dmz') AND ap.port IN (" . implode(',', $ports) . ')
           ORDER BY a.exposure, a.code, ap.port');
    }
}
