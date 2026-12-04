<?php
declare(strict_types=1);

namespace Gedik;

/**
 * CISA KEV (JSON) ve FIRST EPSS (CSV, .gz olabilir) dosyalarını içe aktarır.
 * Sunucunun internete çıkması gerekmez: dosyalar indirilip yüklenir.
 */
final class Feeds
{
    public const SOURCES = [
        'kev'  => ['CISA Known Exploited Vulnerabilities', 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', 'known_exploited_vulnerabilities.json'],
        'epss' => ['FIRST EPSS', 'https://www.first.org/epss/data_stats', 'epss_scores-YYYY-MM-DD.csv.gz'],
    ];

    public static function importKev(string $path): int
    {
        $raw = self::read($path);
        $j = json_decode($raw, true);
        if (!is_array($j) || !isset($j['vulnerabilities']) || !is_array($j['vulnerabilities'])) {
            throw new \DomainException('KEV dosyası değil ("vulnerabilities" listesi bekleniyordu).');
        }
        $rows = [];
        foreach ($j['vulnerabilities'] as $v) {
            $cve = Gedik::normalizeCve((string) ($v['cveID'] ?? ''));
            $added = (string) ($v['dateAdded'] ?? '');
            if ($cve === null || !is_date($added)) {
                continue;
            }
            $due = (string) ($v['dueDate'] ?? '');
            $rows[$cve] = [$cve, mb_substr((string) ($v['vendorProject'] ?? ''), 0, 200), mb_substr((string) ($v['product'] ?? ''), 0, 200),
                mb_substr((string) ($v['vulnerabilityName'] ?? ''), 0, 400), $added, is_date($due) ? $due : null,
                strtolower((string) ($v['knownRansomwareCampaignUse'] ?? '')) === 'known' ? 1 : 0];
        }
        if (!$rows) {
            throw new \DomainException('KEV dosyasında geçerli kayıt yok.');
        }
        $n = Db::tx(static function () use ($rows, $j, $path) {
            Db::exec('DELETE FROM kev');
            self::bulk('INSERT INTO kev (cve, vendor, product, name, date_added, due_date, ransomware) VALUES ', 7, array_values($rows));
            Db::exec('INSERT INTO feed_imports (feed, version, file_sha256, row_n, imported_by) VALUES (?, ?, ?, ?, ?)',
                ['kev', mb_substr((string) ($j['catalogVersion'] ?? $j['dateReleased'] ?? ''), 0, 60) ?: null, hash_file('sha256', $path), count($rows), Auth::id()]);
            Findings::recomputeDue();
            return count($rows);
        });
        Audit::log('feed.kev', 'feed', null, ['rows' => $n]);
        return $n;
    }

    public static function importEpss(string $path): int
    {
        $raw = self::read($path);
        $version = null;
        $rows = [];
        foreach (preg_split('/\r?\n/', $raw) as $line) {
            if ($line === '') {
                continue;
            }
            if ($line[0] === '#') {
                if (preg_match('/score_date:([0-9T:\-+.Z]+)/', $line, $m)) {
                    $version = substr($m[1], 0, 10);
                }
                continue;
            }
            $c = str_getcsv($line, ',', '"', '');
            if (count($c) < 3 || !is_numeric($c[1]) || !is_numeric($c[2])) {
                continue; // başlık satırı
            }
            if (($cve = Gedik::normalizeCve($c[0])) !== null) {
                $rows[] = [$cve, max(0, min(1, (float) $c[1])), max(0, min(1, (float) $c[2]))];
            }
        }
        if (!$rows) {
            throw new \DomainException('EPSS dosyası değil (cve,epss,percentile sütunları bekleniyordu).');
        }
        Db::tx(static function () use ($rows, $version, $path) {
            Db::exec('DELETE FROM epss');
            self::bulk('INSERT INTO epss (cve, score, percentile) VALUES ', 3, $rows, ' ON DUPLICATE KEY UPDATE score = VALUES(score)');
            Db::exec('INSERT INTO feed_imports (feed, version, file_sha256, row_n, imported_by) VALUES (?, ?, ?, ?, ?)',
                ['epss', $version, hash_file('sha256', $path), count($rows), Auth::id()]);
        });
        Audit::log('feed.epss', 'feed', null, ['rows' => count($rows), 'date' => $version]);
        return count($rows);
    }

    public static function latest(): array
    {
        $out = [];
        foreach (array_keys(self::SOURCES) as $f) {
            $out[$f] = Db::one('SELECT fi.*, u.name AS user_name FROM feed_imports fi LEFT JOIN users u ON u.id = fi.imported_by WHERE feed = ? ORDER BY id DESC LIMIT 1', [$f]);
        }
        return $out;
    }

    private static function read(string $path): string
    {
        $raw = (string) file_get_contents($path);
        if (str_starts_with($raw, "\x1f\x8b")) {
            $raw = gzdecode($raw);
            if ($raw === false) {
                throw new \DomainException('Sıkıştırılmış dosya açılamadı.');
            }
        }
        return preg_replace('/^\xEF\xBB\xBF/', '', $raw);
    }

    /** 1000'erli çok satırlı INSERT. */
    private static function bulk(string $head, int $cols, array $rows, string $tail = ''): void
    {
        $ph = '(' . implode(',', array_fill(0, $cols, '?')) . ')';
        foreach (array_chunk($rows, 1000) as $chunk) {
            Db::exec($head . implode(',', array_fill(0, count($chunk), $ph)) . $tail, array_merge(...$chunk));
        }
    }
}
