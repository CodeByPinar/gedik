<?php
declare(strict_types=1);

namespace Gedik;

final class Assets
{
    public static function get(string $code): ?array
    {
        return Db::one(
            'SELECT a.*, d.name AS department_name, u.name AS owner_name
               FROM assets a LEFT JOIN departments d ON d.id = a.department_id LEFT JOIN users u ON u.id = a.owner_id
              WHERE a.code = ?', [$code]);
    }

    public static function byId(int $id): ?array
    {
        return Db::one('SELECT * FROM assets WHERE id = ?', [$id]);
    }

    /** Liste; her varlık için açık bulgu sayıları önem derecesine göre. */
    public static function list(array $f = []): array
    {
        $where = ['1 = 1'];
        $p = [];
        if (($f['active'] ?? '1') === '1') {
            $where[] = 'a.is_active = 1';
        }
        if (($f['q'] ?? '') !== '') {
            $where[] = '(a.code LIKE ? OR a.hostname LIKE ? OR a.ip LIKE ? OR a.os LIKE ?)';
            $q = '%' . $f['q'] . '%';
            array_push($p, $q, $q, $q, $q);
        }
        foreach (['exposure', 'asset_type', 'environment'] as $k) {
            if (($f[$k] ?? '') !== '') {
                $where[] = "a.$k = ?";
                $p[] = $f[$k];
            }
        }
        if (id_or_null($f['department_id'] ?? null)) {
            $where[] = 'a.department_id = ?';
            $p[] = (int) $f['department_id'];
        }
        return Db::all(
            "SELECT a.*, d.name AS department_name,
                    SUM(f.status IN ('open','in_progress') AND v.severity = 'critical') AS crit_n,
                    SUM(f.status IN ('open','in_progress') AND v.severity = 'high') AS high_n,
                    SUM(f.status IN ('open','in_progress') AND v.severity = 'medium') AS med_n,
                    SUM(f.status IN ('open','in_progress') AND v.severity = 'low') AS low_n,
                    SUM(f.status IN ('open','in_progress') AND f.due_date < CURDATE()) AS overdue_n,
                    (SELECT COUNT(*) FROM asset_ports ap WHERE ap.asset_id = a.id AND ap.state = 'open') AS port_n
               FROM assets a
          LEFT JOIN departments d ON d.id = a.department_id
          LEFT JOIN findings f ON f.asset_id = a.id
          LEFT JOIN vulns v ON v.id = f.vuln_id
              WHERE " . implode(' AND ', $where) . '
           GROUP BY a.id
           ORDER BY crit_n DESC, high_n DESC, a.criticality DESC, a.code',
            $p
        );
    }

    /**
     * Taramadaki host'u bir varlıkla eşler; yoksa açar. Önce IP, sonra ad.
     * Ad ile eşleşen varlığın IP'si yoksa taramadaki IP yazılır.
     */
    public static function fromScan(array $h, string $seenAt): int
    {
        $a = null;
        if ($h['ip'] !== null) {
            $a = Db::one('SELECT * FROM assets WHERE ip = ?', [$h['ip']]);
        }
        if ($a === null && $h['hostname'] !== null) {
            $a = Db::one('SELECT * FROM assets WHERE hostname = ? AND (ip IS NULL OR ? IS NULL) ORDER BY id LIMIT 1', [$h['hostname'], $h['ip']]);
        }
        if ($a === null) {
            return Db::insert(
                'INSERT INTO assets (code, hostname, ip, os, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?)',
                [Seq::next('VRL'), $h['hostname'], $h['ip'], $h['os'], $seenAt, $seenAt]
            );
        }
        Db::exec(
            'UPDATE assets SET ip = COALESCE(ip, ?), hostname = COALESCE(hostname, ?),
                    os = IF(? IS NOT NULL AND (last_seen IS NULL OR last_seen <= ?), ?, os),
                    first_seen = LEAST(COALESCE(first_seen, ?), ?), last_seen = GREATEST(COALESCE(last_seen, ?), ?)
              WHERE id = ?',
            [$h['ip'], $h['hostname'], $h['os'], $seenAt, $h['os'], $seenAt, $seenAt, $seenAt, $seenAt, $a['id']]
        );
        return (int) $a['id'];
    }

    public static function create(array $in): string
    {
        $d = self::validate($in);
        $code = Seq::next('VRL');
        Db::insert(
            'INSERT INTO assets (code, hostname, ip, os, asset_type, environment, criticality, exposure, department_id, owner_id, notes)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [$code, $d['hostname'], $d['ip'], $d['os'], $d['asset_type'], $d['environment'], $d['criticality'], $d['exposure'],
             $d['department_id'], $d['owner_id'], $d['notes']]
        );
        Audit::log('asset.create', 'asset', $code, $d);
        return $code;
    }

    /** Açıklık değişince açık bulguların SLA son tarihi yeniden hesaplanır. */
    public static function update(array $a, array $in): void
    {
        $d = self::validate($in);
        Db::tx(static function () use ($a, $d, $in) {
            Db::exec(
                'UPDATE assets SET hostname = ?, ip = ?, os = ?, asset_type = ?, environment = ?, criticality = ?, exposure = ?,
                        department_id = ?, owner_id = ?, notes = ?, is_active = ? WHERE id = ?',
                [$d['hostname'], $d['ip'], $d['os'], $d['asset_type'], $d['environment'], $d['criticality'], $d['exposure'],
                 $d['department_id'], $d['owner_id'], $d['notes'], ($in['is_active'] ?? '0') === '1' ? 1 : 0, $a['id']]
            );
            if ($d['exposure'] !== $a['exposure']) {
                Findings::recomputeDue((int) $a['id']);
            }
        });
        Audit::log('asset.update', 'asset', $a['code'], $d);
    }

    private static function validate(array $in): array
    {
        $ip = trim((string) ($in['ip'] ?? ''));
        if ($ip !== '' && !filter_var($ip, FILTER_VALIDATE_IP)) {
            throw new \DomainException("Geçersiz IP adresi: $ip");
        }
        $host = mb_strtolower(trim((string) ($in['hostname'] ?? '')));
        if ($host !== '' && !preg_match('/^[a-z0-9][a-z0-9._-]{0,253}$/', $host)) {
            throw new \DomainException('Ad yalnızca harf, rakam, nokta, tire ve alt çizgi içerebilir.');
        }
        if ($ip === '' && $host === '') {
            throw new \DomainException('IP adresi ya da ad girin.');
        }
        $req = static function (string $k, array $map, string $label) use ($in): string {
            $v = (string) ($in[$k] ?? '');
            if (!isset($map[$v])) {
                throw new \DomainException("$label seçin.");
            }
            return $v;
        };
        $crit = (int) ($in['criticality'] ?? 3);
        if ($crit < 1 || $crit > 5) {
            throw new \DomainException('Kritiklik 1–5 arasında olmalı.');
        }
        return [
            'hostname'      => $host ?: null,
            'ip'            => $ip ?: null,
            'os'            => str_or_null($in['os'] ?? null, 200),
            'asset_type'    => $req('asset_type', Gedik::ASSET_TYPES, 'Varlık türü'),
            'environment'   => $req('environment', Gedik::ENVIRONMENTS, 'Ortam'),
            'criticality'   => $crit,
            'exposure'      => $req('exposure', Gedik::EXPOSURES, 'Açıklık'),
            'department_id' => id_or_null($in['department_id'] ?? null),
            'owner_id'      => id_or_null($in['owner_id'] ?? null),
            'notes'         => str_or_null($in['notes'] ?? null, 4000),
        ];
    }

    public static function ports(int $assetId, bool $openOnly = false): array
    {
        return Db::all(
            'SELECT * FROM asset_ports WHERE asset_id = ?' . ($openOnly ? " AND state = 'open'" : '') . ' ORDER BY state DESC, protocol, port',
            [$assetId]
        );
    }

    public static function label(array $a): string
    {
        return trim(($a['hostname'] ?? '') . ($a['hostname'] && $a['ip'] ? ' · ' : '') . ($a['ip'] ?? ''));
    }
}
