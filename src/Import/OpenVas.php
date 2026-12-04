<?php
declare(strict_types=1);

namespace Gedik\Import;

use Gedik\Gedik;

/**
 * OpenVAS / Greenbone (GVM) XML raporu.
 * report / report / results / result ; host ayrıntıları report / host altında.
 */
final class OpenVas
{
    public static function parse(string $path): Parsed
    {
        $xml = Parsed::xml($path);
        $results = $xml->xpath('//results/result');
        if ($xml->getName() !== 'report' && $xml->getName() !== 'get_reports_response') {
            throw new \DomainException('OpenVAS / Greenbone raporu değil (report bekleniyordu).');
        }
        $out = new Parsed();

        // Önce host ayrıntıları: ad ve işletim sistemi.
        foreach ($xml->xpath('//report/host') ?: [] as $h) {
            $d = [];
            foreach ($h->detail as $det) {
                $d[(string) $det->name] = (string) $det->value;
            }
            $out->host((string) $h->ip, $d['hostname'] ?? $d['DNS-via-TargetDefinition'] ?? null, $d['best_os_txt'] ?? $d['OS'] ?? null);
        }

        foreach ($results ?: [] as $r) {
            $nvt = $r->nvt;
            if ((string) ($nvt->type ?? 'nvt') !== 'nvt' && (string) ($nvt->type ?? '') !== '') {
                continue;
            }
            $host = $out->host((string) $r->host, isset($r->host->hostname) ? (string) $r->host->hostname : null);
            if ($host === null) {
                continue;
            }
            $tags = self::tags((string) ($nvt->tags ?? ''));
            $score = is_numeric((string) $r->severity) ? (float) $r->severity : null;
            $vector = null;
            foreach ($nvt->severities->severity ?? [] as $s) {
                if (str_starts_with((string) $s['type'], 'cvss_base_v3')) {
                    $vector = (string) $s->value;
                    $score = is_numeric((string) $s->score) ? (float) $s->score : $score;
                }
            }
            $threat = strtolower((string) $r->threat);
            $sev = in_array($threat, ['log', 'debug', 'false positive'], true) ? null : Gedik::severityFromCvss($score);
            $cves = [];
            $urls = [];
            foreach ($nvt->refs->ref ?? [] as $ref) {
                $type = strtolower((string) $ref['type']);
                if ($type === 'cve') {
                    $cves[] = (string) $ref['id'];
                } elseif ($type === 'url') {
                    $urls[] = (string) $ref['id'];
                }
            }
            if (!$cves && isset($nvt->cve)) {
                $cves = Gedik::cvesFrom((string) $nvt->cve);
            }
            [$port, $proto] = self::port((string) $r->port);
            $out->finding($host, [
                'plugin_id'   => (string) $nvt['oid'],
                'title'       => (string) ($nvt->name ?? $r->name),
                'severity'    => $sev,
                'cvss3'       => $score,
                'vector'      => $vector,
                'cves'        => $cves,
                'port'        => $port,
                'protocol'    => $proto,
                'service'     => null,
                'description' => trim(($tags['summary'] ?? '') . (isset($tags['insight']) ? "\n\n" . $tags['insight'] : '')),
                'solution'    => isset($nvt->solution) ? (string) $nvt->solution : ($tags['solution'] ?? null),
                'refs'        => $urls ? implode("\n", array_slice($urls, 0, 20)) : null,
                'evidence'    => (string) $r->description,
            ]);
        }

        foreach (['//report/scan_end', '//report/timestamp', '//scan_end'] as $q) {
            $v = $xml->xpath($q);
            if ($v && ($ts = strtotime((string) $v[0])) !== false) {
                $out->scannedAt = date('Y-m-d H:i:s', $ts);
                break;
            }
        }
        return $out;
    }

    public static function sniff(string $head): bool
    {
        return (str_contains($head, '<report') || str_contains($head, '<get_reports_response')) && !str_contains($head, '<nmaprun');
    }

    /** "summary=...|insight=...|solution=..." → dizi. */
    private static function tags(string $s): array
    {
        $out = [];
        foreach (explode('|', $s) as $part) {
            if (str_contains($part, '=')) {
                [$k, $v] = explode('=', $part, 2);
                $out[trim($k)] = trim($v);
            }
        }
        return $out;
    }

    /** "443/tcp" → [443, tcp]; "general/tcp" → [0, tcp]. */
    private static function port(string $p): array
    {
        if (preg_match('#^(\d+)/(\w+)#', $p, $m)) {
            return [(int) $m[1], $m[2]];
        }
        if (preg_match('#/(tcp|udp|icmp)$#', $p, $m)) {
            return [0, $m[1]];
        }
        return [0, 'tcp'];
    }
}
