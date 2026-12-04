<?php
declare(strict_types=1);

namespace Gedik\Import;

use Gedik\Csv;
use Gedik\Gedik;

/**
 * Genel CSV. Sütunlar başlık adlarından tanınır (Türkçe ya da İngilizce);
 * Nessus'un CSV dışa aktarımı da bu yolla okunur. Zorunlu: başlık ve
 * (IP ya da ad) ve (önem ya da CVSS).
 */
final class CsvImport
{
    /** alan → kabul edilen başlıklar (küçük harf) */
    public const COLUMNS = [
        'ip'          => ['ip', 'ip address', 'ip adresi', 'host ip', 'address', 'adres'],
        'hostname'    => ['hostname', 'host', 'fqdn', 'dns name', 'sunucu', 'varlık', 'ad'],
        'os'          => ['os', 'operating system', 'işletim sistemi'],
        'title'       => ['title', 'name', 'vulnerability', 'plugin name', 'zafiyet', 'başlık'],
        'severity'    => ['severity', 'risk', 'risk factor', 'önem', 'önem derecesi'],
        'cvss'        => ['cvss', 'cvss3', 'cvss v3', 'cvss v3.0 base score', 'cvss3 base score', 'cvss puanı'],
        'cve'         => ['cve', 'cves', 'cve listesi'],
        'port'        => ['port'],
        'protocol'    => ['protocol', 'protokol'],
        'plugin_id'   => ['plugin id', 'plugin_id', 'id', 'kimlik', 'kural'],
        'description' => ['description', 'synopsis', 'açıklama'],
        'solution'    => ['solution', 'çözüm'],
        'refs'        => ['see also', 'references', 'kaynaklar'],
        'evidence'    => ['plugin output', 'output', 'kanıt', 'evidence'],
    ];

    private const SEV = [
        'critical' => 'critical', 'kritik' => 'critical',
        'high' => 'high', 'yüksek' => 'high',
        'medium' => 'medium', 'moderate' => 'medium', 'orta' => 'medium',
        'low' => 'low', 'düşük' => 'low',
        'info' => null, 'informational' => null, 'none' => null, 'bilgi' => null, 'log' => null,
    ];

    public static function parse(string $path): Parsed
    {
        $rows = Csv::parse($path);
        if (!$rows) {
            throw new \DomainException('CSV dosyasında veri satırı yok.');
        }
        $map = self::mapHeaders(array_keys($rows[0]));
        if (!isset($map['title']) || (!isset($map['ip']) && !isset($map['hostname'])) || (!isset($map['severity']) && !isset($map['cvss']))) {
            throw new \DomainException('CSV başlıkları tanınmadı. Gerekli sütunlar: başlık (title), IP ya da ad (ip / hostname), önem ya da CVSS (severity / cvss).');
        }
        $out = new Parsed();
        foreach ($rows as $n => $r) {
            $v = static fn (string $k): string => isset($map[$k]) ? trim((string) ($r[$map[$k]] ?? '')) : '';
            $host = $out->host($v('ip') ?: null, $v('hostname') ?: null, $v('os') ?: null);
            $title = $v('title');
            if ($host === null || $title === '') {
                continue;
            }
            $cvss = is_numeric(str_replace(',', '.', $v('cvss'))) ? (float) str_replace(',', '.', $v('cvss')) : null;
            $sevText = mb_strtolower($v('severity'));
            $sev = $sevText !== '' && array_key_exists($sevText, self::SEV) ? self::SEV[$sevText] : Gedik::severityFromCvss($cvss);
            $out->finding($host, [
                'plugin_id'   => $v('plugin_id') !== '' ? 'csv-' . $v('plugin_id') : 'csv-' . substr(sha1(mb_strtolower($title)), 0, 16),
                'title'       => $title,
                'severity'    => $sev,
                'cvss3'       => $cvss,
                'cves'        => Gedik::cvesFrom($v('cve')),
                'port'        => (int) $v('port'),
                'protocol'    => $v('protocol') ?: 'tcp',
                'description' => $v('description'),
                'solution'    => $v('solution'),
                'refs'        => $v('refs'),
                'evidence'    => $v('evidence'),
            ]);
        }
        if (!$out->hosts) {
            throw new \DomainException('CSV dosyasında geçerli IP ya da ad içeren satır bulunamadı.');
        }
        return $out;
    }

    /** Başlık listesinden alan → gerçek başlık eşlemesi. */
    public static function mapHeaders(array $headers): array
    {
        $norm = [];
        foreach ($headers as $h) {
            // mb_strtolower("İ") birleşik nokta bırakır; sadeleştir.
            $norm[str_replace("i\u{307}", 'i', mb_strtolower(trim((string) $h)))] = $h;
        }
        $map = [];
        foreach (self::COLUMNS as $field => $aliases) {
            foreach ($aliases as $a) {
                if (isset($norm[$a])) {
                    $map[$field] = $norm[$a];
                    break;
                }
            }
        }
        // "Host" sütunu IP içeriyorsa (Nessus CSV) ip alanı olarak da kullanılır.
        if (!isset($map['ip']) && isset($map['hostname'])) {
            $map['ip'] = $map['hostname'];
        }
        return $map;
    }
}
