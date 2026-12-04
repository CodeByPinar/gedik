<?php
declare(strict_types=1);

namespace Gedik\Import;

/**
 * Nessus v2 (.nessus) dosyası.
 * NessusClientData_v2 / Report / ReportHost / ReportItem
 */
final class Nessus
{
    private const SEV = [0 => null, 1 => 'low', 2 => 'medium', 3 => 'high', 4 => 'critical'];

    public static function parse(string $path): Parsed
    {
        $xml = Parsed::xml($path);
        if ($xml->getName() !== 'NessusClientData_v2' || !isset($xml->Report)) {
            throw new \DomainException('Nessus dosyası değil (NessusClientData_v2 bekleniyordu).');
        }
        $out = new Parsed();
        $latest = null;
        foreach ($xml->Report->ReportHost as $rh) {
            $props = [];
            foreach ($rh->HostProperties->tag ?? [] as $tag) {
                $props[(string) $tag['name']] = (string) $tag;
            }
            $name = (string) $rh['name'];
            $host = $out->host(
                $props['host-ip'] ?? $name,
                $props['host-fqdn'] ?? $props['hostname'] ?? $props['netbios-name'] ?? $name,
                $props['operating-system'] ?? $props['os'] ?? null
            );
            if ($host === null) {
                continue;
            }
            foreach (['HOST_END', 'HOST_START'] as $k) {
                if (isset($props[$k]) && ($ts = strtotime($props[$k])) !== false) {
                    $latest = max($latest ?? 0, $ts);
                    break;
                }
            }
            foreach ($rh->ReportItem as $it) {
                $cvss = isset($it->cvss3_base_score) ? (float) $it->cvss3_base_score : null;
                $sev = self::SEV[(int) $it['severity']] ?? null;
                $cves = [];
                foreach ($it->cve as $c) {
                    $cves[] = (string) $c;
                }
                $out->finding($host, [
                    'plugin_id'   => (string) $it['pluginID'],
                    'title'       => (string) $it['pluginName'],
                    'severity'    => $sev,
                    'cvss3'       => $cvss,
                    'vector'      => isset($it->cvss3_vector) ? (string) $it->cvss3_vector : null,
                    'cves'        => $cves,
                    'port'        => (int) $it['port'],
                    'protocol'    => (string) $it['protocol'],
                    'service'     => (string) $it['svc_name'],
                    'description' => (string) ($it->description ?? $it->synopsis ?? ''),
                    'solution'    => (string) ($it->solution ?? ''),
                    'refs'        => isset($it->see_also) ? (string) $it->see_also : null,
                    'evidence'    => isset($it->plugin_output) ? (string) $it->plugin_output : null,
                ]);
                if ($sev === null && (int) $it['port'] > 0 && (string) $it['pluginName'] !== '') {
                    // Bilgi düzeyindeki servis tespitleri port envanterine girer.
                    $out->port($host, (int) $it['port'], (string) $it['protocol'], (string) $it['svc_name'], null);
                }
            }
        }
        $out->scannedAt = $latest ? date('Y-m-d H:i:s', $latest) : null;
        // Aynı port birden çok bilgi eklentisinde geçebilir.
        $out->ports = array_values(array_column(array_map(
            static fn ($p) => $p + ['k' => $p['host'] . '|' . $p['protocol'] . '|' . $p['port']], $out->ports), null, 'k'));
        foreach ($out->ports as &$p) {
            unset($p['k']);
        }
        unset($p);
        return $out;
    }

    /** Dosyanın Nessus olup olmadığını ilk baytlardan anlar. */
    public static function sniff(string $head): bool
    {
        return str_contains($head, '<NessusClientData_v2');
    }
}
