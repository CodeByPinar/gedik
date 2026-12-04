<?php
declare(strict_types=1);

namespace Gedik\Import;

/**
 * Nmap XML çıktısı (nmap -oX). Zafiyet üretmez; varlıkları ve açık portları günceller.
 */
final class Nmap
{
    public static function parse(string $path): Parsed
    {
        $xml = Parsed::xml($path);
        if ($xml->getName() !== 'nmaprun') {
            throw new \DomainException('Nmap XML dosyası değil (nmaprun bekleniyordu).');
        }
        $out = new Parsed();
        foreach ($xml->host as $h) {
            if (isset($h->status) && (string) $h->status['state'] !== 'up') {
                continue;
            }
            $ip = null;
            foreach ($h->address as $a) {
                if (in_array((string) $a['addrtype'], ['ipv4', 'ipv6'], true)) {
                    $ip = (string) $a['addr'];
                    break;
                }
            }
            $name = isset($h->hostnames->hostname) ? (string) $h->hostnames->hostname[0]['name'] : null;
            $os = isset($h->os->osmatch) ? (string) $h->os->osmatch[0]['name'] : null;
            $host = $out->host($ip, $name, $os);
            if ($host === null) {
                continue;
            }
            foreach ($h->ports->port ?? [] as $p) {
                if ((string) $p->state['state'] !== 'open') {
                    continue;
                }
                $svc = $p->service;
                $product = $svc ? trim((string) $svc['product'] . ' ' . (string) $svc['version']) : '';
                $out->port($host, (int) $p['portid'], (string) $p['protocol'], $svc ? (string) $svc['name'] : null, $product);
            }
        }
        $end = (int) ($xml->runstats->finished['time'] ?? 0) ?: (int) $xml['start'];
        $out->scannedAt = $end ? date('Y-m-d H:i:s', $end) : null;
        return $out;
    }

    public static function sniff(string $head): bool
    {
        return str_contains($head, '<nmaprun');
    }
}
