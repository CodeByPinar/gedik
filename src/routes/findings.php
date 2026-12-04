<?php
declare(strict_types=1);

use Gedik\Auth;
use Gedik\Csv;
use Gedik\Db;
use Gedik\Exceptions;
use Gedik\Findings;
use Gedik\Gedik;
use Gedik\HttpError;
use Gedik\View;

$I = '(?<id>\d+)';
$X = '(?<code>IST-\d{4}-\d{4,})';

$filters = static fn (): array => [
    'status'        => query('status', 'active'),
    'severity'      => query('severity'),
    'asset'         => query('asset'),
    'vuln'          => query('vuln'),
    'department_id' => query('department_id'),
    'exposure'      => query('exposure'),
    'assignee'      => query('assignee') === 'me' ? (string) Auth::id() : query('assignee'),
    'overdue'       => query('overdue'),
    'kev'           => query('kev'),
    'tier'          => query('tier'),
    'q'             => query('q'),
    'sort'          => query('sort', 'priority'),
];

$finding = static fn (string $id): array => Findings::get((int) $id) ?? throw new HttpError(404, 'Bulgu bulunamadı.');
$exception = static fn (string $code): array => Exceptions::get($code) ?? throw new HttpError(404, 'İstisna bulunamadı.');

return [
    // ---------------------------------------------------------------- Bulgular
    ['GET', '/findings', static function () use ($filters) {
        Auth::require('view');
        $f = $filters();
        $rows = Findings::list($f);
        return View::render('findings', [
            'title' => 'Bulgular', 'rows' => $rows, 'f' => $f,
            'depts' => Db::all('SELECT id, name FROM departments WHERE is_active = 1 ORDER BY name'),
        ]);
    }],

    ['GET', '/findings.csv', static function () use ($filters) {
        Auth::require('view');
        $rows = Findings::list($filters(), 100000);
        \Gedik\Audit::log('finding.export', 'finding', null, ['rows' => count($rows), 'query' => $_GET]);
        Csv::send('gedik-bulgular-' . date('Ymd') . '.csv',
            ['No', 'Öncelik', 'Puan', 'Önem', 'CVSS', 'Zafiyet', 'CVE', 'KEV', 'EPSS', 'Varlık', 'Ad', 'IP', 'Port', 'Açıklık', 'Birim',
             'Durum', 'İlk görülme', 'Son görülme', 'Son tarih', 'Kalan gün', 'Sorumlu', 'İş kaydı', 'Giderildi'],
            array_map(static fn ($r) => [$r['id'], $r['tier'], $r['priority'], Gedik::SEVERITIES[$r['severity']], $r['cvss3'], $r['title'], $r['cves'],
                $r['kev'] ? 'evet' : '', $r['epss'] !== null ? number_format($r['epss'], 3, ',', '') : '', $r['asset_code'], $r['hostname'], $r['ip'],
                $r['port'] ? $r['port'] . '/' . $r['protocol'] : '', Gedik::EXPOSURES[$r['exposure']], $r['department_name'],
                Gedik::STATUSES[$r['status']], fmt_date($r['first_seen']), fmt_date($r['last_seen']), fmt_date($r['due_date']),
                $r['days_left'], $r['assignee_name'], $r['ticket_ref'], fmt_date($r['fixed_at'])], $rows));
    }],

    ['GET', "/findings/$I", static function (string $id) use ($finding) {
        Auth::require('view');
        $f = $finding($id);
        $others = Db::all(
            "SELECT f.id, f.status, f.port, f.protocol, a.code, a.hostname, a.ip FROM findings f JOIN assets a ON a.id = f.asset_id
              WHERE f.vuln_id = ? AND f.id <> ? ORDER BY f.status IN ('open','in_progress') DESC, a.code LIMIT 50", [$f['vuln_id'], $f['id']]);
        return View::render('finding', [
            'title'  => '#' . $f['id'] . ' ' . $f['title'],
            'f'      => $f,
            'v'      => Findings::vuln((int) $f['vuln_id']),
            'cves'   => Findings::cves((int) $f['vuln_id']),
            'events' => Findings::events((int) $f['id']),
            'exs'    => Findings::exceptions((int) $f['id']),
            'others' => $others,
        ]);
    }],

    ['POST', "/findings/$I/status", static function (string $id) use ($finding) {
        Auth::require('edit');
        guard(static fn () => Findings::setStatus($finding($id), post('status'), post('note')), "/findings/$id");
    }],

    ['POST', "/findings/$I/assign", static function (string $id) use ($finding) {
        Auth::require('edit');
        guard(static fn () => Findings::assign($finding($id), id_or_null(post('assignee_id')), post('ticket_ref')), "/findings/$id");
    }],

    ['POST', "/findings/$I/note", static function (string $id) use ($finding) {
        Auth::require('edit');
        guard(static fn () => Findings::note($finding($id), post('note')), "/findings/$id");
    }],

    // Listeden toplu işlem: atama, "çalışılıyor" ya da istisna formuna geçiş.
    ['POST', '/findings/bulk', static function () {
        Auth::require('edit');
        $ids = id_list($_POST['ids'] ?? []);
        $back = '/findings' . (str_starts_with(post('back'), '?') ? post('back') : '');
        if (!$ids) {
            flash('error', 'Önce bulgu seçin.');
            redirect($back);
        }
        if (in_array(post('action'), ['risk_acceptance', 'false_positive'], true)) {
            redirect('/exceptions/new?kind=' . post('action') . '&ids=' . implode(',', $ids));
        }
        guard(static function () use ($ids) {
            $n = 0;
            Db::tx(static function () use ($ids, &$n) {
                foreach ($ids as $id) {
                    $f = Findings::get($id);
                    if (!$f || !$f['active']) {
                        continue;
                    }
                    match (post('action')) {
                        'assign'      => Findings::assign($f, id_or_null(post('assignee_id')), post('ticket_ref') !== '' ? post('ticket_ref') : $f['ticket_ref']),
                        'in_progress' => Findings::setStatus($f, 'in_progress'),
                        'open'        => Findings::setStatus($f, 'open'),
                        default       => throw new \DomainException('İşlem seçin.'),
                    };
                    $n++;
                }
            });
            flash('ok', "$n bulgu güncellendi.");
        }, $back);
    }],

    ['GET', '/vulns/(?<id>\d+)', static function (string $id) {
        Auth::require('view');
        $v = Findings::vuln((int) $id) ?? throw new HttpError(404, 'Zafiyet bulunamadı.');
        return View::render('vuln', [
            'title' => $v['title'], 'v' => $v, 'cves' => Findings::cves((int) $v['id']),
            'rows'  => Findings::list(['status' => 'all', 'vuln' => $v['id']]),
        ]);
    }],

    // ---------------------------------------------------------------- İstisnalar
    ['GET', '/exceptions', static function () {
        Auth::require('view');
        Exceptions::expireDue();
        $status = query('status', 'open');
        return View::render('exceptions', ['title' => 'İstisnalar', 'rows' => Exceptions::list($status), 'status' => $status]);
    }],

    ['GET', '/exceptions/new', static function () {
        Auth::require('edit');
        $ids = id_list(explode(',', query('ids')));
        $rows = array_values(array_filter(array_map(static fn ($i) => Findings::get($i), $ids)));
        if (!$rows) {
            flash('error', 'İstisna için bulgu seçin.');
            redirect('/findings');
        }
        return View::render('exception_form', ['title' => 'İstisna iste', 'rows' => $rows, 'kind' => query('kind', 'risk_acceptance')]);
    }],

    ['POST', '/exceptions', static function () {
        Auth::require('edit');
        $ids = id_list($_POST['ids'] ?? []);
        guard(static function () use ($ids) {
            $code = Exceptions::request(post('kind'), $ids, post('reason'), post('compensating'), post('expires_on'));
            flash('ok', "$code onaya gönderildi.");
            return "/exceptions/$code";
        }, '/exceptions/new?kind=' . urlencode(post('kind')) . '&ids=' . implode(',', $ids));
    }],

    ['GET', "/exceptions/$X", static function (string $code) use ($exception) {
        Auth::require('view');
        $x = $exception($code);
        return View::render('exception', ['title' => $x['code'], 'x' => $x, 'rows' => Exceptions::findings((int) $x['id'])]);
    }],

    ['POST', "/exceptions/$X/approve", static function (string $code) use ($exception) {
        Auth::require('approve');
        guard(static function () use ($exception, $code) {
            Exceptions::approve($exception($code), post('note'));
            flash('ok', "$code onaylandı.");
        }, "/exceptions/$code");
    }],

    ['POST', "/exceptions/$X/reject", static function (string $code) use ($exception) {
        Auth::require('approve');
        guard(static function () use ($exception, $code) {
            Exceptions::reject($exception($code), post('note'));
            flash('ok', "$code reddedildi.");
        }, "/exceptions/$code");
    }],

    ['POST', "/exceptions/$X/revoke", static function (string $code) use ($exception) {
        Auth::require('approve');
        guard(static function () use ($exception, $code) {
            Exceptions::revoke($exception($code), post('note'));
            flash('ok', "$code geri alındı; bulgular yeniden açıldı.");
        }, "/exceptions/$code");
    }],
];

