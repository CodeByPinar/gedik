<?php
declare(strict_types=1);

namespace Gedik;

final class Findings
{
    /** Bulgu satırlarının ortak SELECT'i: varlık, zafiyet, KEV ve EPSS. */
    private const SELECT = "
        SELECT f.*, v.title, v.severity, v.cvss3, v.cvss_vector, v.scanner, v.plugin_id,
               a.code AS asset_code, a.hostname, a.ip, a.exposure, a.criticality, a.department_id, a.environment,
               d.name AS department_name, u.name AS assignee_name,
               EXISTS (SELECT 1 FROM vuln_cves vc JOIN kev k ON k.cve = vc.cve WHERE vc.vuln_id = v.id) AS kev,
               (SELECT MAX(e.score) FROM vuln_cves vc JOIN epss e ON e.cve = vc.cve WHERE vc.vuln_id = v.id) AS epss,
               (SELECT GROUP_CONCAT(vc.cve ORDER BY vc.cve SEPARATOR ', ') FROM vuln_cves vc WHERE vc.vuln_id = v.id) AS cves
          FROM findings f
          JOIN vulns v ON v.id = f.vuln_id
          JOIN assets a ON a.id = f.asset_id
     LEFT JOIN departments d ON d.id = a.department_id
     LEFT JOIN users u ON u.id = f.assignee_id";

    public const SORTS = ['priority' => 'Öncelik', 'due' => 'Son tarih', 'cvss' => 'CVSS', 'first_seen' => 'İlk görülme'];

    public static function get(int $id): ?array
    {
        $f = Db::one(self::SELECT . ' WHERE f.id = ?', [$id]);
        return $f ? self::decorate($f) : null;
    }

    /**
     * Süzgeçler: status (active|all|<durum>), severity, asset (kod), vuln (id), kev, overdue,
     * department_id, assignee (id|me), q, tier, sort. Öncelik PHP'de hesaplanır.
     */
    public static function list(array $f = [], int $limit = 2000): array
    {
        $where = [];
        $p = [];
        $status = $f['status'] ?? 'active';
        if ($status === 'active') {
            $where[] = "f.status IN ('open','in_progress')";
        } elseif (isset(Gedik::STATUSES[$status])) {
            $where[] = 'f.status = ?';
            $p[] = $status;
        }
        if (isset(Gedik::SEVERITIES[$f['severity'] ?? ''])) {
            $where[] = 'v.severity = ?';
            $p[] = $f['severity'];
        }
        if (($f['asset'] ?? '') !== '') {
            $where[] = 'a.code = ?';
            $p[] = $f['asset'];
        }
        if (id_or_null($f['vuln'] ?? null)) {
            $where[] = 'v.id = ?';
            $p[] = (int) $f['vuln'];
        }
        if (id_or_null($f['department_id'] ?? null)) {
            $where[] = 'a.department_id = ?';
            $p[] = (int) $f['department_id'];
        }
        if (($f['exposure'] ?? '') !== '' && isset(Gedik::EXPOSURES[$f['exposure']])) {
            $where[] = 'a.exposure = ?';
            $p[] = $f['exposure'];
        }
        if (id_or_null($f['assignee'] ?? null)) {
            $where[] = 'f.assignee_id = ?';
            $p[] = (int) $f['assignee'];
        } elseif (($f['assignee'] ?? '') === 'none') {
            $where[] = 'f.assignee_id IS NULL';
        }
        if (($f['overdue'] ?? '') === '1') {
            $where[] = "f.status IN ('open','in_progress') AND f.due_date < CURDATE()";
        }
        if (($f['kev'] ?? '') === '1') {
            $where[] = 'EXISTS (SELECT 1 FROM vuln_cves vc JOIN kev k ON k.cve = vc.cve WHERE vc.vuln_id = v.id)';
        }
        if (($f['q'] ?? '') !== '') {
            $q = '%' . $f['q'] . '%';
            $where[] = '(v.title LIKE ? OR a.hostname LIKE ? OR a.ip LIKE ? OR a.code LIKE ? OR f.ticket_ref LIKE ?
                         OR EXISTS (SELECT 1 FROM vuln_cves vc WHERE vc.vuln_id = v.id AND vc.cve LIKE ?))';
            array_push($p, $q, $q, $q, $q, $q, $q);
        }
        $sql = self::SELECT . ($where ? ' WHERE ' . implode(' AND ', $where) : '') . ' ORDER BY f.id DESC LIMIT ' . (int) $limit;
        $rows = array_map([self::class, 'decorate'], Db::all($sql, $p));
        if (in_array($f['tier'] ?? '', ['P1', 'P2', 'P3', 'P4'], true)) {
            $rows = array_values(array_filter($rows, static fn ($r) => $r['tier'] === $f['tier']));
        }
        $sort = $f['sort'] ?? 'priority';
        usort($rows, match ($sort) {
            'due'        => static fn ($a, $b) => [$a['due_date'] ?? '9999', -$a['priority']] <=> [$b['due_date'] ?? '9999', -$b['priority']],
            'cvss'       => static fn ($a, $b) => [(float) $b['cvss3'], $b['priority']] <=> [(float) $a['cvss3'], $a['priority']],
            'first_seen' => static fn ($a, $b) => $b['first_seen'] <=> $a['first_seen'],
            default      => static fn ($a, $b) => [$b['priority'], $a['due_date'] ?? '9999'] <=> [$a['priority'], $b['due_date'] ?? '9999'],
        });
        return $rows;
    }

    /** Öncelik, kademe ve kalan gün ekler. */
    public static function decorate(array $f): array
    {
        $f['kev'] = (int) $f['kev'] === 1;
        $f['epss'] = $f['epss'] !== null ? (float) $f['epss'] : null;
        $f['priority'] = Gedik::priority($f['cvss3'] !== null ? (float) $f['cvss3'] : null, $f['severity'], $f['kev'], $f['epss'], $f['exposure'], (int) $f['criticality']);
        $f['tier'] = Gedik::tier($f['priority']);
        $f['active'] = in_array($f['status'], Gedik::ACTIVE, true);
        $f['days_left'] = $f['active'] ? days_until($f['due_date']) : null;
        return $f;
    }

    public static function events(int $id): array
    {
        return Db::all(
            'SELECT e.*, u.name AS user_name, s.code AS scan_code FROM finding_events e
          LEFT JOIN users u ON u.id = e.user_id LEFT JOIN scans s ON s.id = e.scan_id
              WHERE e.finding_id = ? ORDER BY e.at, e.id', [$id]);
    }

    public static function event(int $id, string $kind, ?string $detail = null, ?int $scanId = null, ?string $at = null): void
    {
        Db::exec('INSERT INTO finding_events (finding_id, at, user_id, scan_id, kind, detail) VALUES (?, ?, ?, ?, ?, ?)',
            [$id, $at ?? date('Y-m-d H:i:s'), Auth::id(), $scanId, $kind, $detail !== null ? mb_substr($detail, 0, 1000) : null]);
    }

    /** Elle yalnızca "açık" ↔ "çalışılıyor" geçişi yapılır. Diğerleri tarama ya da istisnayla. */
    public static function setStatus(array $f, string $status, string $note = ''): void
    {
        if (!in_array($status, Gedik::ACTIVE, true)) {
            throw new \DomainException('Bu durum elle verilemez. Giderildi kararını tarama, risk kabulünü istisna verir.');
        }
        if (!$f['active']) {
            throw new \DomainException('Yalnızca açık ya da çalışılan bulgunun durumu değiştirilebilir.');
        }
        if ($f['status'] === $status) {
            return;
        }
        Db::tx(static function () use ($f, $status, $note) {
            Db::exec('UPDATE findings SET status = ? WHERE id = ?', [$status, $f['id']]);
            self::event((int) $f['id'], 'status', Gedik::STATUSES[$f['status']] . ' → ' . Gedik::STATUSES[$status] . ($note !== '' ? ": $note" : ''));
        });
        Audit::log('finding.status', 'finding', (string) $f['id'], ['status' => $status]);
    }

    public static function assign(array $f, ?int $userId, ?string $ticket): void
    {
        $ticket = str_or_null($ticket, 100);
        if ($userId !== null && !Db::value('SELECT 1 FROM users WHERE id = ? AND is_active = 1', [$userId])) {
            throw new \DomainException('Seçilen kullanıcı etkin değil.');
        }
        if ((int) $f['assignee_id'] === (int) $userId && $f['ticket_ref'] === $ticket) {
            return;
        }
        Db::tx(static function () use ($f, $userId, $ticket) {
            Db::exec('UPDATE findings SET assignee_id = ?, ticket_ref = ? WHERE id = ?', [$userId, $ticket, $f['id']]);
            $name = $userId ? Db::value('SELECT name FROM users WHERE id = ?', [$userId]) : 'kimse';
            self::event((int) $f['id'], 'assign', "Sorumlu: $name" . ($ticket ? " · iş kaydı $ticket" : ''));
        });
        Audit::log('finding.assign', 'finding', (string) $f['id'], ['assignee' => $userId, 'ticket' => $ticket]);
    }

    public static function note(array $f, string $text): void
    {
        $text = trim($text);
        if ($text === '') {
            throw new \DomainException('Not boş olamaz.');
        }
        self::event((int) $f['id'], 'note', $text);
    }

    /**
     * Açık bulguların son tarihini güncel SLA kurallarıyla yeniden hesaplar
     * (açıklık, KEV ya da SLA ayarı değişince). Değişen her bulguya olay yazılır.
     */
    public static function recomputeDue(?int $assetId = null): int
    {
        $rows = Db::all(
            "SELECT f.id, f.opened_at, f.due_date, v.severity, a.exposure,
                    EXISTS (SELECT 1 FROM vuln_cves vc JOIN kev k ON k.cve = vc.cve WHERE vc.vuln_id = v.id) AS kev
               FROM findings f JOIN vulns v ON v.id = f.vuln_id JOIN assets a ON a.id = f.asset_id
              WHERE f.status IN ('open','in_progress')" . ($assetId ? ' AND f.asset_id = ' . (int) $assetId : '')
        );
        $n = 0;
        foreach ($rows as $r) {
            $due = Gedik::dueDate($r['opened_at'], $r['severity'], $r['exposure'], (int) $r['kev'] === 1);
            if ($due !== $r['due_date']) {
                Db::exec('UPDATE findings SET due_date = ? WHERE id = ?', [$due, $r['id']]);
                self::event((int) $r['id'], 'due', 'Son tarih ' . fmt_date($r['due_date']) . ' → ' . fmt_date($due) . ((int) $r['kev'] ? ' (KEV)' : ''));
                $n++;
            }
        }
        return $n;
    }

    /** Zafiyet tanımı ve CVE'leri (KEV / EPSS ile). */
    public static function vuln(int $id): ?array
    {
        return Db::one('SELECT * FROM vulns WHERE id = ?', [$id]);
    }

    public static function cves(int $vulnId): array
    {
        return Db::all(
            'SELECT vc.cve, k.name AS kev_name, k.date_added AS kev_added, k.due_date AS kev_due, k.ransomware, e.score AS epss, e.percentile
               FROM vuln_cves vc LEFT JOIN kev k ON k.cve = vc.cve LEFT JOIN epss e ON e.cve = vc.cve
              WHERE vc.vuln_id = ? ORDER BY (k.cve IS NULL), e.score DESC, vc.cve', [$vulnId]);
    }

    /** Bulgunun bağlı olduğu istisnalar. */
    public static function exceptions(int $id): array
    {
        return Db::all(
            'SELECT x.* FROM exceptions x JOIN exception_findings ef ON ef.exception_id = x.id WHERE ef.finding_id = ? ORDER BY x.id DESC', [$id]);
    }
}
