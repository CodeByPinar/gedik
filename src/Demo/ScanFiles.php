<?php
declare(strict_types=1);

namespace Gedik\Demo;

/**
 * Demo ve testler için tarayıcı çıktısı üretir: Nessus v2, Greenbone XML,
 * Nmap XML ve CSV. Biçimler gerçek dışa aktarımların sadeleştirilmiş halidir.
 *
 * Host: ['ip', 'hostname', 'os', 'items' => [...], 'ports' => [...]]
 * Item: ['id', 'title', 'sev' (0–4), 'cvss', 'port', 'proto', 'svc', 'cves' => [], 'solution', 'desc', 'output']
 * Port: ['port', 'proto', 'svc', 'product']
 */
final class ScanFiles
{
    public static function nessus(array $hosts, int $ts, string $name = 'Demo taraması'): string
    {
        $x = '<?xml version="1.0" ?>' . "\n" . '<NessusClientData_v2><Policy><policyName>Basic Network Scan</policyName></Policy>'
            . '<Report name="' . self::a($name) . '" xmlns:cm="http://www.nessus.org/cm">' . "\n";
        foreach ($hosts as $i => $h) {
            $end = $ts - 60 * (count($hosts) - $i);
            $x .= '<ReportHost name="' . self::a($h['ip'] ?? $h['hostname']) . '"><HostProperties>'
                . '<tag name="HOST_START">' . date('D M j H:i:s Y', $end - 900) . '</tag>'
                . '<tag name="HOST_END">' . date('D M j H:i:s Y', $end) . '</tag>'
                . (isset($h['ip']) ? '<tag name="host-ip">' . self::a($h['ip']) . '</tag>' : '')
                . (isset($h['hostname']) ? '<tag name="host-fqdn">' . self::a($h['hostname']) . '</tag>' : '')
                . (isset($h['os']) ? '<tag name="operating-system">' . self::a($h['os']) . '</tag>' : '')
                . "</HostProperties>\n";
            foreach ($h['ports'] ?? [] as $p) {
                $x .= '<ReportItem port="' . (int) $p['port'] . '" svc_name="' . self::a($p['svc'] ?? 'unknown') . '" protocol="' . self::a($p['proto'] ?? 'tcp')
                    . '" severity="0" pluginID="11219" pluginName="Nessus SYN scanner" pluginFamily="Port scanners">'
                    . '<description>Port açık.</description><risk_factor>None</risk_factor><plugin_output>Port ' . (int) $p['port'] . '/' . self::a($p['proto'] ?? 'tcp') . ' was found to be open</plugin_output></ReportItem>' . "\n";
            }
            foreach ($h['items'] ?? [] as $it) {
                $x .= '<ReportItem port="' . (int) ($it['port'] ?? 0) . '" svc_name="' . self::a($it['svc'] ?? 'general') . '" protocol="' . self::a($it['proto'] ?? 'tcp')
                    . '" severity="' . (int) $it['sev'] . '" pluginID="' . self::a((string) $it['id']) . '" pluginName="' . self::a($it['title']) . '" pluginFamily="General">'
                    . '<description>' . self::t($it['desc'] ?? $it['title']) . '</description>'
                    . (isset($it['solution']) ? '<solution>' . self::t($it['solution']) . '</solution>' : '')
                    . '<risk_factor>' . ['None', 'Low', 'Medium', 'High', 'Critical'][(int) $it['sev']] . '</risk_factor>'
                    . (isset($it['cvss']) ? '<cvss3_base_score>' . number_format((float) $it['cvss'], 1, '.', '') . '</cvss3_base_score>' : '')
                    . (isset($it['vector']) ? '<cvss3_vector>' . self::t($it['vector']) . '</cvss3_vector>' : '');
                foreach ($it['cves'] ?? [] as $c) {
                    $x .= '<cve>' . self::t($c) . '</cve>';
                }
                $x .= (isset($it['refs']) ? '<see_also>' . self::t($it['refs']) . '</see_also>' : '')
                    . (isset($it['output']) ? '<plugin_output>' . self::t($it['output']) . '</plugin_output>' : '')
                    . "</ReportItem>\n";
            }
            $x .= "</ReportHost>\n";
        }
        return $x . "</Report></NessusClientData_v2>\n";
    }

    public static function openvas(array $hosts, int $ts): string
    {
        $iso = static fn (int $t) => gmdate('Y-m-d\TH:i:s\Z', $t);
        $x = '<?xml version="1.0" encoding="UTF-8"?>' . "\n" . '<report id="demo-' . $ts . '" format_id="a994b278-1f62-11e1-96ac-406186ea4fc5" extension="xml" content_type="text/xml">'
            . '<report id="demo-' . $ts . '"><gmp><version>22.4</version></gmp><scan_start>' . $iso($ts - 3600) . '</scan_start>' . "\n<results>\n";
        $n = 0;
        foreach ($hosts as $h) {
            foreach ($h['items'] ?? [] as $it) {
                $n++;
                $cvss = (float) ($it['cvss'] ?? 0);
                $threat = $it['sev'] === 0 ? 'Log' : ['', 'Low', 'Medium', 'High', 'High'][(int) $it['sev']];
                $x .= '<result id="r' . $n . '"><name>' . self::t($it['title']) . '</name>'
                    . '<host>' . self::t($h['ip']) . (isset($h['hostname']) ? '<hostname>' . self::t($h['hostname']) . '</hostname>' : '') . '</host>'
                    . '<port>' . (isset($it['port']) && $it['port'] ? (int) $it['port'] . '/' . self::t($it['proto'] ?? 'tcp') : 'general/tcp') . '</port>'
                    . '<nvt oid="' . self::a((string) $it['id']) . '"><type>nvt</type><name>' . self::t($it['title']) . '</name>'
                    . '<tags>summary=' . self::t(str_replace('|', '/', $it['desc'] ?? $it['title'])) . '|solution_type=VendorFix</tags>'
                    . (isset($it['solution']) ? '<solution type="VendorFix">' . self::t($it['solution']) . '</solution>' : '')
                    . '<severities score="' . $cvss . '"><severity type="cvss_base_v3"><value>' . self::t($it['vector'] ?? 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H') . '</value><score>' . $cvss . '</score></severity></severities>'
                    . '<refs>';
                foreach ($it['cves'] ?? [] as $c) {
                    $x .= '<ref type="cve" id="' . self::a($c) . '"/>';
                }
                $x .= (isset($it['refs']) ? '<ref type="url" id="' . self::a($it['refs']) . '"/>' : '') . '</refs></nvt>'
                    . '<threat>' . $threat . '</threat><severity>' . $cvss . '</severity>'
                    . '<description>' . self::t($it['output'] ?? '') . "</description></result>\n";
            }
        }
        $x .= "</results>\n";
        foreach ($hosts as $h) {
            $x .= '<host><ip>' . self::t($h['ip']) . '</ip>'
                . (isset($h['hostname']) ? '<detail><name>hostname</name><value>' . self::t($h['hostname']) . '</value></detail>' : '')
                . (isset($h['os']) ? '<detail><name>best_os_txt</name><value>' . self::t($h['os']) . '</value></detail>' : '')
                . "</host>\n";
        }
        return $x . '<scan_end>' . $iso($ts) . "</scan_end></report></report>\n";
    }

    public static function nmap(array $hosts, int $ts): string
    {
        $x = '<?xml version="1.0" encoding="UTF-8"?>' . "\n" . '<nmaprun scanner="nmap" args="nmap -sV -O -oX demo.xml 10.0.0.0/24" start="' . ($ts - 1800) . '" version="7.94" xmloutputversion="1.05">' . "\n";
        foreach ($hosts as $h) {
            $x .= '<host><status state="' . ($h['down'] ?? false ? 'down' : 'up') . '" reason="syn-ack"/><address addr="' . self::a($h['ip']) . '" addrtype="ipv4"/>'
                . (isset($h['hostname']) ? '<hostnames><hostname name="' . self::a($h['hostname']) . '" type="PTR"/></hostnames>' : '<hostnames/>') . '<ports>';
            foreach ($h['ports'] ?? [] as $p) {
                [$prod, $ver] = array_pad(explode(' ', (string) ($p['product'] ?? ''), 2), 2, '');
                $x .= '<port protocol="' . self::a($p['proto'] ?? 'tcp') . '" portid="' . (int) $p['port'] . '"><state state="' . self::a($p['state'] ?? 'open') . '" reason="syn-ack"/>'
                    . '<service name="' . self::a($p['svc'] ?? 'unknown') . '"' . ($prod !== '' ? ' product="' . self::a($prod) . '"' : '') . ($ver !== '' ? ' version="' . self::a($ver) . '"' : '') . ' method="probed" conf="10"/></port>';
            }
            $x .= '</ports>' . (isset($h['os']) ? '<os><osmatch name="' . self::a($h['os']) . '" accuracy="95"/></os>' : '') . "</host>\n";
        }
        return $x . '<runstats><finished time="' . $ts . '" timestr="' . date('D M j H:i:s Y', $ts) . '" elapsed="1800" exit="success"/><hosts up="' . count($hosts) . '" down="0" total="' . count($hosts) . "\"/></runstats></nmaprun>\n";
    }

    /** CSV: Türkçe başlıklar, noktalı virgül ayraçlı (Excel TR). */
    public static function csv(array $hosts): string
    {
        $out = fopen('php://temp', 'w+');
        fwrite($out, "\xEF\xBB\xBF");
        fputcsv($out, ['IP adresi', 'Sunucu', 'Zafiyet', 'Önem', 'CVSS', 'CVE', 'Port', 'Protokol', 'Kimlik', 'Açıklama', 'Çözüm'], ';', '"', '');
        foreach ($hosts as $h) {
            foreach ($h['items'] ?? [] as $it) {
                fputcsv($out, [$h['ip'] ?? '', $h['hostname'] ?? '', $it['title'], ['Bilgi', 'Düşük', 'Orta', 'Yüksek', 'Kritik'][(int) $it['sev']],
                    isset($it['cvss']) ? number_format((float) $it['cvss'], 1, ',', '') : '', implode(', ', $it['cves'] ?? []),
                    $it['port'] ?? '', $it['proto'] ?? 'tcp', $it['id'], $it['desc'] ?? '', $it['solution'] ?? ''], ';', '"', '');
            }
        }
        rewind($out);
        return (string) stream_get_contents($out);
    }

    /** CISA KEV biçiminde JSON. */
    public static function kev(array $rows, string $version): string
    {
        return json_encode([
            'title' => 'DEMO - CISA Catalog of Known Exploited Vulnerabilities (örnek alt küme)',
            'catalogVersion' => $version, 'dateReleased' => $version . 'T12:00:00.000Z', 'count' => count($rows),
            'vulnerabilities' => array_map(static fn ($r) => [
                'cveID' => $r[0], 'vendorProject' => $r[1], 'product' => $r[2], 'vulnerabilityName' => $r[3],
                'dateAdded' => $r[4], 'shortDescription' => '', 'requiredAction' => 'Apply mitigations per vendor instructions.',
                'dueDate' => date('Y-m-d', strtotime($r[4] . ' +21 days')), 'knownRansomwareCampaignUse' => $r[5] ? 'Known' : 'Unknown', 'notes' => '',
            ], $rows),
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    }

    /** FIRST EPSS biçiminde CSV. [cve => [score, percentile]] */
    public static function epss(array $scores, string $date): string
    {
        $s = "#model_version:v2025.03.14,score_date:{$date}T00:00:00+0000\ncve,epss,percentile\n";
        foreach ($scores as $cve => [$e, $p]) {
            $s .= $cve . ',' . number_format($e, 5, '.', '') . ',' . number_format($p, 5, '.', '') . "\n";
        }
        return $s;
    }

    private static function a(string $s): string
    {
        return htmlspecialchars($s, ENT_QUOTES | ENT_XML1, 'UTF-8');
    }

    private static function t(string $s): string
    {
        return htmlspecialchars($s, ENT_NOQUOTES | ENT_XML1, 'UTF-8');
    }
}
