<?php
declare(strict_types=1);

namespace Gedik;

/**
 * Risk kabulü ve yanlış pozitif. Akış: istek (pending) → onay / ret.
 * Onaylanan istisna bitiş tarihinde düşer ve bulgular yeniden açılır.
 */
final class Exceptions
{
    public static function get(string $code): ?array
    {
        return Db::one(
            'SELECT x.*, r.name AS requested_by_name, d.name AS decided_by_name
               FROM exceptions x JOIN users r ON r.id = x.requested_by LEFT JOIN users d ON d.id = x.decided_by
              WHERE x.code = ?', [$code]);
    }

    public static function list(string $status = 'open'): array
    {
        $where = match ($status) {
            'open'  => "x.status IN ('pending','approved')",
            'all'   => '1 = 1',
            default => isset(Gedik::EXCEPTION_STATUSES[$status]) ? 'x.status = ' . Db::pdo()->quote($status) : '1 = 1',
        };
        return Db::all(
            "SELECT x.*, r.name AS requested_by_name, d.name AS decided_by_name,
                    (SELECT COUNT(*) FROM exception_findings ef WHERE ef.exception_id = x.id) AS finding_n,
                    (SELECT GROUP_CONCAT(DISTINCT v.title ORDER BY v.title SEPARATOR ' · ') FROM exception_findings ef
                       JOIN findings f ON f.id = ef.finding_id JOIN vulns v ON v.id = f.vuln_id WHERE ef.exception_id = x.id) AS titles
               FROM exceptions x JOIN users r ON r.id = x.requested_by LEFT JOIN users d ON d.id = x.decided_by
              WHERE $where ORDER BY FIELD(x.status, 'pending', 'approved') DESC, x.expires_on IS NULL, x.expires_on, x.id DESC");
    }

    public static function findings(int $exceptionId): array
    {
        $ids = Db::all('SELECT finding_id FROM exception_findings WHERE exception_id = ?', [$exceptionId]);
        return array_values(array_filter(array_map(static fn ($r) => Findings::get((int) $r['finding_id']), $ids)));
    }

    /** @param int[] $findingIds */
    public static function request(string $kind, array $findingIds, string $reason, ?string $compensating, ?string $expiresOn): string
    {
        if (!isset(Gedik::EXCEPTION_KINDS[$kind])) {
            throw new \DomainException('İstisna türünü seçin.');
        }
        $findingIds = array_values(array_unique(array_filter(array_map('intval', $findingIds))));
        if (!$findingIds) {
            throw new \DomainException('En az bir bulgu seçin.');
        }
        $expiresOn = date_or_null($expiresOn, 'Bitiş tarihi');
        if ($kind === 'risk_acceptance' && $expiresOn === null) {
            throw new \DomainException('Risk kabulü için bitiş tarihi zorunlu.');
        }
        foreach ($findingIds as $id) {
            $f = Findings::get($id) ?? throw new \DomainException("Bulgu bulunamadı: $id");
            if (!$f['active']) {
                throw new \DomainException("#$id numaralı bulgu açık değil (" . Gedik::STATUSES[$f['status']] . ').');
            }
            $pending = Db::value(
                "SELECT x.code FROM exceptions x JOIN exception_findings ef ON ef.exception_id = x.id WHERE ef.finding_id = ? AND x.status = 'pending'", [$id]);
            if ($pending) {
                throw new \DomainException("#$id numaralı bulgu için onay bekleyen istisna var: $pending");
            }
        }
        $code = Db::tx(static function () use ($kind, $findingIds, $reason, $compensating, $expiresOn) {
            $code = Seq::next('IST');
            $xid = Db::insert(
                'INSERT INTO exceptions (code, kind, reason, compensating, expires_on, requested_by) VALUES (?, ?, ?, ?, ?, ?)',
                [$code, $kind, trim($reason), str_or_null($compensating, 4000), $expiresOn, Auth::id() ?? throw new \DomainException('Oturum yok.')]
            );
            foreach ($findingIds as $id) {
                Db::exec('INSERT INTO exception_findings (exception_id, finding_id) VALUES (?, ?)', [$xid, $id]);
                Findings::event($id, 'exception', Gedik::EXCEPTION_KINDS[$kind] . " istendi: $code");
            }
            return $code;
        });
        Audit::log('exception.request', 'exception', $code, ['kind' => $kind, 'findings' => $findingIds, 'expires_on' => $expiresOn]);
        return $code;
    }

    public static function approve(array $x, string $note = ''): void
    {
        self::decide($x, 'approved', $note);
    }

    public static function reject(array $x, string $note): void
    {
        self::decide($x, 'rejected', $note);
    }

    private static function decide(array $x, string $status, string $note): void
    {
        if ($x['status'] !== 'pending') {
            throw new \DomainException('Bu istisna için karar verilmiş.');
        }
        Db::tx(static function () use ($x, $status, $note) {
            Db::exec('UPDATE exceptions SET status = ?, decided_by = ?, decided_at = NOW(), decision_note = ? WHERE id = ?',
                [$status, Auth::id(), str_or_null($note, 4000), $x['id']]);
            $target = $x['kind'] === 'risk_acceptance' ? 'risk_accepted' : 'false_positive';
            foreach (Db::all('SELECT f.id, f.status FROM exception_findings ef JOIN findings f ON f.id = ef.finding_id WHERE ef.exception_id = ?', [$x['id']]) as $f) {
                if ($status === 'approved' && in_array($f['status'], Gedik::ACTIVE, true)) {
                    Db::exec('UPDATE findings SET status = ? WHERE id = ?', [$target, $f['id']]);
                    Findings::event((int) $f['id'], 'exception', "{$x['code']} onaylandı → " . Gedik::STATUSES[$target]
                        . ($x['expires_on'] ? ' (' . fmt_date($x['expires_on']) . ' tarihine kadar)' : ''));
                } else {
                    Findings::event((int) $f['id'], 'exception', "{$x['code']} " . ($status === 'approved' ? 'onaylandı' : 'reddedildi') . ($note !== '' ? ": $note" : ''));
                }
            }
        });
        Audit::log('exception.' . ($status === 'approved' ? 'approve' : 'reject'), 'exception', $x['code'], ['note' => $note]);
    }

    /** Onaylı istisnayı geri alır; bulgular yeniden açılır. */
    public static function revoke(array $x, string $note): void
    {
        if ($x['status'] !== 'approved') {
            throw new \DomainException('Yalnızca onaylanmış istisna geri alınabilir.');
        }
        if (trim($note) === '') {
            throw new \DomainException('Geri alma gerekçesini yazın.');
        }
        self::close($x, 'revoked', $note);
        Audit::log('exception.revoke', 'exception', $x['code'], ['note' => $note]);
    }

    /** Süresi dolan onaylı istisnaları kapatır. Panel ve günlük görev çağırır. */
    public static function expireDue(): int
    {
        $rows = Db::all("SELECT * FROM exceptions WHERE status = 'approved' AND expires_on IS NOT NULL AND expires_on < CURDATE()");
        foreach ($rows as $x) {
            self::close($x, 'expired', 'Bitiş tarihi geçti.');
            Audit::log('exception.expire', 'exception', $x['code']);
        }
        return count($rows);
    }

    private static function close(array $x, string $status, string $note): void
    {
        Db::tx(static function () use ($x, $status, $note) {
            Db::exec('UPDATE exceptions SET status = ?, closed_at = NOW() WHERE id = ?', [$status, $x['id']]);
            $from = $x['kind'] === 'risk_acceptance' ? 'risk_accepted' : 'false_positive';
            foreach (Db::all('SELECT f.id, f.status, f.due_date FROM exception_findings ef JOIN findings f ON f.id = ef.finding_id WHERE ef.exception_id = ?', [$x['id']]) as $f) {
                if ($f['status'] === $from) {
                    Db::exec("UPDATE findings SET status = 'open' WHERE id = ?", [$f['id']]);
                    Findings::event((int) $f['id'], 'exception', "{$x['code']} " . Gedik::EXCEPTION_STATUSES[$status] . " → Açık. $note");
                }
            }
        });
    }

    /** Bitişine warn_days kadar kalan onaylı istisnalar. */
    public static function expiringSoon(): array
    {
        return Db::all("SELECT * FROM exceptions WHERE status = 'approved' AND expires_on BETWEEN CURDATE() AND CURDATE() + INTERVAL ? DAY ORDER BY expires_on",
            [(int) setting('warn_days', '7')]);
    }
}
