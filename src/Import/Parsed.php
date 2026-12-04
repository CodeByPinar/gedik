<?php
declare(strict_types=1);

namespace Gedik\Import;

use Gedik\Gedik;

/**
 * Ayrıştırıcıların ortak çıktısı. Varlık anahtarı IP, yoksa küçük harfli ad.
 *
 * hosts[key]   = ['ip' => ?, 'hostname' => ?, 'os' => ?]
 * findings[]   = ['host','plugin_id','title','severity','cvss3','vector','cves','port','protocol','service','description','solution','refs','evidence']
 * ports[]      = ['host','port','protocol','service','product']
 */
final class Parsed
{
    public ?string $scannedAt = null;
    public array $hosts = [];
    public array $findings = [];
    public array $ports = [];
    public int $infoN = 0;

    public function host(?string $ip, ?string $hostname, ?string $os = null): ?string
    {
        $ip = self::ip($ip);
        $hostname = self::hostname($hostname);
        // Bazı tarayıcılar ad alanına IP yazar.
        if ($hostname !== null && self::ip($hostname) !== null) {
            $ip ??= self::ip($hostname);
            $hostname = null;
        }
        $key = $ip ?? $hostname;
        if ($key === null) {
            return null;
        }
        $h = $this->hosts[$key] ?? ['ip' => $ip, 'hostname' => null, 'os' => null];
        $h['hostname'] ??= $hostname;
        $os = trim((string) $os);
        if ($os !== '' && $h['os'] === null) {
            $h['os'] = mb_substr(strtok($os, "\n"), 0, 200);
        }
        $this->hosts[$key] = $h;
        return $key;
    }

    /** Önem derecesi null ise (bilgi) yalnızca sayılır. */
    public function finding(string $host, array $f): void
    {
        if (($f['severity'] ?? null) === null) {
            $this->infoN++;
            return;
        }
        $cves = [];
        foreach ((array) ($f['cves'] ?? []) as $c) {
            if (($c = Gedik::normalizeCve((string) $c)) !== null) {
                $cves[$c] = true;
            }
        }
        $this->findings[] = [
            'host'        => $host,
            'plugin_id'   => mb_substr(trim((string) $f['plugin_id']), 0, 100),
            'title'       => mb_substr(trim((string) $f['title']), 0, 400),
            'severity'    => $f['severity'],
            'cvss3'       => isset($f['cvss3']) && is_numeric($f['cvss3']) ? max(0.0, min(10.0, round((float) $f['cvss3'], 1))) : null,
            'vector'      => self::str($f['vector'] ?? null, 200),
            'cves'        => array_keys($cves),
            'port'        => max(0, min(65535, (int) ($f['port'] ?? 0))),
            'protocol'    => self::protocol($f['protocol'] ?? 'tcp'),
            'service'     => self::str($f['service'] ?? null, 60),
            'description' => self::str($f['description'] ?? null, 20000),
            'solution'    => self::str($f['solution'] ?? null, 10000),
            'refs'        => self::str($f['refs'] ?? null, 5000),
            'evidence'    => self::str($f['evidence'] ?? null, 8000),
        ];
    }

    public function port(string $host, int $port, string $protocol, ?string $service, ?string $product): void
    {
        $proto = self::protocol($protocol);
        if (!in_array($proto, ['tcp', 'udp'], true) || $port < 1 || $port > 65535) {
            return;
        }
        $this->ports[] = ['host' => $host, 'port' => $port, 'protocol' => $proto,
            'service' => self::str($service, 60), 'product' => self::str($product, 200)];
    }

    public static function protocol(?string $p): string
    {
        $p = strtolower(trim((string) $p));
        return in_array($p, ['tcp', 'udp', 'icmp'], true) ? $p : ($p === '' ? 'tcp' : 'other');
    }

    public static function ip(?string $v): ?string
    {
        $v = trim((string) $v);
        return $v !== '' && filter_var($v, FILTER_VALIDATE_IP) ? $v : null;
    }

    public static function hostname(?string $v): ?string
    {
        $v = mb_strtolower(trim((string) $v));
        return $v !== '' && preg_match('/^[a-z0-9][a-z0-9._-]{0,253}$/', $v) ? $v : null;
    }

    public static function str(mixed $v, int $max): ?string
    {
        $v = trim((string) ($v ?? ''));
        return $v === '' ? null : mb_substr($v, 0, $max);
    }

    /** Güvenli XML yükleme: ağ erişimi ve dış varlık yok. */
    public static function xml(string $path): \SimpleXMLElement
    {
        $prev = libxml_use_internal_errors(true);
        $xml = simplexml_load_file($path, \SimpleXMLElement::class, LIBXML_NONET | LIBXML_COMPACT | LIBXML_PARSEHUGE);
        libxml_clear_errors();
        libxml_use_internal_errors($prev);
        if ($xml === false) {
            throw new \DomainException('Dosya geçerli bir XML değil.');
        }
        return $xml;
    }
}
