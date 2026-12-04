<?php
declare(strict_types=1);

namespace Gedik;

use Gedik\Import\CsvImport;
use Gedik\Import\Nessus;
use Gedik\Import\Nmap;
use Gedik\Import\OpenVas;
use Gedik\Import\Parsed;

/**
 * Tarama dosyasını içe aktarır ve bulguların yaşam döngüsünü yürütür:
 *  - ilk kez görülen bulgu açılır, SLA son tarihi verilir;
 *  - giderilmiş bulgu yeniden görülürse yeniden açılır;
 *  - taramanın kapsadığı varlıkta, aynı tarayıcının önceki bulgusu bu taramada
 *    yoksa "giderildi" olur (tarama tarihiyle).
 * Eski tarihli bir dosya yüklenirse daha yeni bilgiler ezilmez.
 */
final class Scans
{
    public static function detect(string $path, string $fileName): string
    {
        $head = (string) file_get_contents($path, false, null, 0, 4096);
        if ($head !== '' && $head[0] === "\x1f" && ($head[1] ?? '') === "\x8b") {
            throw new \DomainException('Sıkıştırılmış dosyayı açıp yükleyin.');
        }
        return match (true) {
            Nessus::sniff($head)  => 'nessus',
            Nmap::sniff($head)    => 'nmap',
            OpenVas::sniff($head) => 'openvas',
            str_ends_with(strtolower($fileName), '.csv') || !str_contains($head, '<') => 'csv',
            default               => throw new \DomainException('Dosya türü tanınmadı. Nessus (.nessus), OpenVAS XML, Nmap XML ya da CSV yükleyin.'),
        };
    }

    public static function parse(string $scanner, string $path): Parsed
    {
        return match ($scanner) {
            'nessus'  => Nessus::parse($path),
            'openvas' => OpenVas::parse($path),
            'nmap'    => Nmap::parse($path),
            'csv'     => CsvImport::parse($path),
            default   => throw new \DomainException('Geçersiz tarayıcı türü.'),
        };
    }

    /**
     * @param array $opt name, scanned_at (formdan, isteğe bağlı), notes, close_missing (CSV için)
     * @return string tarama kodu
     */
    /**
     * Dosyayı kaydetmeden dener: içe aktarmanın tamamı bir işlem içinde
     * çalışır ve geri alınır. Kullanıcıya "ne olacak" özetini gösterir.
     */
    public static function preview(string $path, string $fileName, array $opt = [], string $scanner = 'auto'): array
    {
        try {
            self::import($path, $fileName, $opt, $scanner, true);
        } catch (ScanPreview $p) {
            return $p->result;
        }
        throw new \LogicException('Önizleme sonuç vermedi.');
    }

    public static function import(string $path, string $fileName, array $opt = [], string $scanner = 'auto', bool $dryRun = false): string
    {
        if (!is_file($path) || filesize($path) === 0) {
            throw new \DomainException('Dosya boş.');
        }
        $scanner = $scanner === 'auto' ? self::detect($path, $fileName) : $scanner;
        if (!isset(Gedik::SCANNERS[$scanner])) {
            throw new \DomainException('Geçersiz tarayıcı türü.');
        }
        $sha = hash_file('sha256', $path);
        if ($dup = Db::value('SELECT code FROM scans WHERE file_sha256 = ?', [$sha])) {
            throw new \DomainException("Bu dosya zaten içe aktarılmış: $dup");
        }
        $parsed = self::parse($scanner, $path);
        if (!$parsed->hosts) {
            throw new \DomainException('Dosyada varlık bulunamadı.');
        }
        $scannedAt = datetime_or_null($opt['scanned_at'] ?? null) ?? $parsed->scannedAt ?? date('Y-m-d H:i:s');
        $closeMissing = $scanner === 'nessus' || $scanner === 'openvas' || ($scanner === 'csv' && ($opt['close_missing'] ?? '') === '1');
        $name = str_or_null($opt['name'] ?? null, 200) ?? (Gedik::SCANNERS[$scanner] . ' · ' . date('d.m.Y', strtotime($scannedAt)));

        $code = Db::tx(static function () use ($parsed, $scanner, $sha, $path, $fileName, $scannedAt, $closeMissing, $name, $opt, $dryRun) {
            $assetsBefore = (int) Db::value('SELECT COUNT(*) FROM assets');
            $code = Seq::next('TRM');
            $scanId = Db::insert(
                'INSERT INTO scans (code, scanner, name, file_name, file_sha256, file_size, scanned_at, notes, imported_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [$code, $scanner, $name, mb_substr(basename($fileName), 0, 255), $sha, filesize($path), $scannedAt, str_or_null($opt['notes'] ?? null, 2000), Auth::id()]
            );
            $assets = [];
            foreach ($parsed->hosts as $key => $h) {
                $assets[$key] = Assets::fromScan($h, $scannedAt);
                Db::exec('INSERT IGNORE INTO scan_hosts (scan_id, asset_id) VALUES (?, ?)', [$scanId, $assets[$key]]);
            }

            $c = ['new' => 0, 'reopened' => 0, 'fixed' => 0, 'ports' => 0];
            $vulnIds = [];
            foreach ($parsed->findings as $f) {
                $vid = $vulnIds[$f['plugin_id']] ??= self::upsertVuln($scanner, $f);
                self::applyFinding($assets[$f['host']], $vid, $f, $scanId, $scannedAt, $c);
            }
            if ($closeMissing) {
                $c['fixed'] = self::closeMissing($scanId, $scanner, $scannedAt);
            }
            foreach ($parsed->ports as $p) {
                $c['ports'] += self::applyPort($assets[$p['host']], $p, $scanId, $scannedAt);
            }
            if ($scanner === 'nmap') {
                Db::exec(
                    "UPDATE asset_ports ap JOIN scan_hosts sh ON sh.asset_id = ap.asset_id AND sh.scan_id = ?
                        SET ap.state = 'closed' WHERE ap.state = 'open' AND ap.last_seen < ?", [$scanId, $scannedAt]);
            }
            Db::exec(
                "UPDATE scans SET status = 'done', host_n = ?, finding_n = ?, info_n = ?, new_n = ?, reopened_n = ?, fixed_n = ?, port_new_n = ? WHERE id = ?",
                [count($parsed->hosts), count($parsed->findings), $parsed->infoN, $c['new'], $c['reopened'], $c['fixed'], $c['ports'], $scanId]
            );
            if ($dryRun) {
                $sev = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0];
                foreach ($parsed->findings as $f) {
                    $sev[$f['severity']]++;
                }
                $latest = Db::value("SELECT MAX(scanned_at) FROM scans WHERE scanner = ? AND id <> ? AND status = 'done'", [$scanner, $scanId]);
                throw new ScanPreview([
                    'scanner' => $scanner, 'name' => $name, 'scanned_at' => $scannedAt, 'file_name' => basename($fileName), 'file_size' => filesize($path),
                    'host_n' => count($parsed->hosts), 'asset_new_n' => (int) Db::value('SELECT COUNT(*) FROM assets') - $assetsBefore,
                    'finding_n' => count($parsed->findings), 'info_n' => $parsed->infoN, 'sev' => $sev,
                    'new_n' => $c['new'], 'reopened_n' => $c['reopened'], 'fixed_n' => $c['fixed'], 'port_new_n' => $c['ports'],
                    'close_missing' => $closeMissing, 'older' => $latest !== null && $latest > $scannedAt, 'latest' => $latest,
                    'hosts' => array_slice(array_values($parsed->hosts), 0, 200),
                ]);
            }
            return $code;
        });
        self::store($path, $sha);
        Audit::log('scan.import', 'scan', $code, ['scanner' => $scanner, 'file' => basename($fileName), 'sha256' => $sha]);
        return $code;
    }

    private static function upsertVuln(string $scanner, array $f): int
    {
        $src = $scanner === 'nmap' ? 'csv' : $scanner;
        Db::exec(
            'INSERT INTO vulns (scanner, plugin_id, title, severity, cvss3, cvss_vector, description, solution, refs)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON DUPLICATE KEY UPDATE title = VALUES(title), severity = VALUES(severity), cvss3 = COALESCE(VALUES(cvss3), cvss3),
                cvss_vector = COALESCE(VALUES(cvss_vector), cvss_vector), description = COALESCE(VALUES(description), description),
                solution = COALESCE(VALUES(solution), solution), refs = COALESCE(VALUES(refs), refs)',
            [$src, $f['plugin_id'], $f['title'], $f['severity'], $f['cvss3'], $f['vector'], $f['description'], $f['solution'], $f['refs']]
        );
        $id = (int) Db::value('SELECT id FROM vulns WHERE scanner = ? AND plugin_id = ?', [$src, $f['plugin_id']]);
        foreach ($f['cves'] as $cve) {
            Db::exec('INSERT IGNORE INTO vuln_cves (vuln_id, cve) VALUES (?, ?)', [$id, $cve]);
        }
        return $id;
    }

    private static function applyFinding(int $assetId, int $vulnId, array $f, int $scanId, string $at, array &$c): void
    {
        $ex = Db::one('SELECT * FROM findings WHERE asset_id = ? AND vuln_id = ? AND port = ? AND protocol = ?',
            [$assetId, $vulnId, $f['port'], $f['protocol']]);
        if ($ex === null) {
            $due = self::due($assetId, $vulnId, $at);
            $id = Db::insert(
                'INSERT INTO findings (asset_id, vuln_id, port, protocol, service, evidence, first_seen, last_seen, opened_at, first_scan_id, last_scan_id, due_date)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [$assetId, $vulnId, $f['port'], $f['protocol'], $f['service'], $f['evidence'], $at, $at, $at, $scanId, $scanId, $due]
            );
            Findings::event($id, 'opened', 'Son tarih ' . fmt_date($due), $scanId, $at);
            $c['new']++;
            return;
        }
        if ($at <= $ex['last_seen']) {
            return; // aynı ya da daha eski tarama: yeni bilgi yok
        }
        if ($ex['status'] === 'fixed') {
            if ($at <= $ex['fixed_at']) {
                return;
            }
            $due = self::due($assetId, $vulnId, $at);
            Db::exec(
                "UPDATE findings SET status = 'open', fixed_at = NULL, fixed_scan_id = NULL, reopened_n = reopened_n + 1, opened_at = ?,
                        last_seen = ?, last_scan_id = ?, evidence = COALESCE(?, evidence), due_date = ? WHERE id = ?",
                [$at, $at, $scanId, $f['evidence'], $due, $ex['id']]
            );
            Findings::event((int) $ex['id'], 'reopened', 'Giderildikten sonra yeniden görüldü. Son tarih ' . fmt_date($due), $scanId, $at);
            $c['reopened']++;
            return;
        }
        Db::exec('UPDATE findings SET last_seen = ?, last_scan_id = ?, evidence = COALESCE(?, evidence), service = COALESCE(?, service) WHERE id = ?',
            [$at, $scanId, $f['evidence'], $f['service'], $ex['id']]);
    }

    /** Kapsanan varlıklarda, aynı tarayıcının bu taramada görmediği bulgular giderilir. */
    private static function closeMissing(int $scanId, string $scanner, string $at): int
    {
        $src = $scanner === 'nmap' ? 'csv' : $scanner;
        $rows = Db::all(
            "SELECT f.id FROM findings f JOIN vulns v ON v.id = f.vuln_id
               JOIN scan_hosts sh ON sh.asset_id = f.asset_id AND sh.scan_id = ?
              WHERE v.scanner = ? AND f.status IN ('open','in_progress','risk_accepted') AND f.last_seen < ?",
            [$scanId, $src, $at]
        );
        foreach ($rows as $r) {
            Db::exec("UPDATE findings SET status = 'fixed', fixed_at = ?, fixed_scan_id = ? WHERE id = ?", [$at, $scanId, $r['id']]);
            Findings::event((int) $r['id'], 'fixed', 'Taramada görülmedi; giderildi olarak doğrulandı.', $scanId, $at);
        }
        return count($rows);
    }

    private static function applyPort(int $assetId, array $p, int $scanId, string $at): int
    {
        $ex = Db::one('SELECT * FROM asset_ports WHERE asset_id = ? AND protocol = ? AND port = ?', [$assetId, $p['protocol'], $p['port']]);
        if ($ex === null) {
            Db::exec(
                'INSERT INTO asset_ports (asset_id, protocol, port, service, product, first_seen, last_seen, first_scan_id, last_scan_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
                [$assetId, $p['protocol'], $p['port'], $p['service'], $p['product'], $at, $at, $scanId, $scanId]
            );
            return 1;
        }
        if ($at < $ex['last_seen']) {
            return 0;
        }
        Db::exec(
            "UPDATE asset_ports SET state = 'open', last_seen = ?, last_scan_id = ?, service = COALESCE(?, service), product = COALESCE(?, product)
              WHERE asset_id = ? AND protocol = ? AND port = ?",
            [$at, $scanId, $p['service'], $p['product'], $assetId, $p['protocol'], $p['port']]
        );
        return $ex['state'] === 'closed' ? 1 : 0;
    }

    private static function due(int $assetId, int $vulnId, string $at): string
    {
        $r = Db::one(
            'SELECT v.severity, a.exposure, EXISTS (SELECT 1 FROM vuln_cves vc JOIN kev k ON k.cve = vc.cve WHERE vc.vuln_id = v.id) AS kev
               FROM vulns v, assets a WHERE v.id = ? AND a.id = ?', [$vulnId, $assetId]);
        return Gedik::dueDate($at, $r['severity'], $r['exposure'], (int) $r['kev'] === 1);
    }

    /** Ham dosyayı (sıkıştırılmış) saklar; denetimde özet ile doğrulanabilir. */
    private static function store(string $path, string $sha): void
    {
        $dir = (string) Config::get('scan_dir', '');
        if ($dir === '' || !is_dir($dir) || !is_writable($dir)) {
            return;
        }
        $target = rtrim($dir, '/') . "/$sha.gz";
        if (!is_file($target)) {
            file_put_contents($target, gzencode((string) file_get_contents($path), 6), LOCK_EX);
        }
    }

    /** Önizlemesi yapılmış, onay bekleyen yüklemeler için geçici dizin. */
    public static function pendingDir(): string
    {
        $base = (string) Config::get('scan_dir', '');
        $dir = rtrim($base !== '' && is_dir($base) ? $base : sys_get_temp_dir(), '/') . '/pending';
        if (!is_dir($dir)) {
            mkdir($dir, 0700, true);
        }
        return $dir;
    }

    /** Bir günden eski bekleyen yüklemeleri siler. */
    public static function purgePending(int $maxAge = 86400): int
    {
        $n = 0;
        foreach (glob(self::pendingDir() . '/*.upload') ?: [] as $f) {
            if (filemtime($f) < time() - $maxAge && unlink($f)) {
                $n++;
            }
        }
        return $n;
    }

    public static function storedFile(array $scan): ?string
    {
        $dir = (string) Config::get('scan_dir', '');
        $f = rtrim($dir, '/') . '/' . $scan['file_sha256'] . '.gz';
        return $dir !== '' && is_file($f) ? $f : null;
    }

    public static function get(string $code): ?array
    {
        return Db::one('SELECT s.*, u.name AS imported_by_name FROM scans s LEFT JOIN users u ON u.id = s.imported_by WHERE s.code = ?', [$code]);
    }

    public static function list(int $limit = 200): array
    {
        return Db::all('SELECT s.*, u.name AS imported_by_name FROM scans s LEFT JOIN users u ON u.id = s.imported_by ORDER BY s.scanned_at DESC, s.id DESC LIMIT ' . $limit);
    }

    public static function hosts(int $scanId): array
    {
        return Db::all(
            "SELECT a.*, (SELECT COUNT(*) FROM findings f WHERE f.asset_id = a.id AND f.status IN ('open','in_progress')) AS active_n,
                    (SELECT COUNT(*) FROM findings f WHERE f.asset_id = a.id AND f.first_scan_id = sh.scan_id) AS new_n,
                    (SELECT COUNT(*) FROM findings f WHERE f.asset_id = a.id AND f.fixed_scan_id = sh.scan_id) AS fixed_n
               FROM scan_hosts sh JOIN assets a ON a.id = sh.asset_id WHERE sh.scan_id = ? ORDER BY a.ip, a.hostname", [$scanId]);
    }
}
