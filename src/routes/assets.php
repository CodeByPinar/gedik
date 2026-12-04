<?php
declare(strict_types=1);

use Gedik\Assets;
use Gedik\Auth;
use Gedik\Csv;
use Gedik\Db;
use Gedik\Feeds;
use Gedik\Findings;
use Gedik\Gedik;
use Gedik\HttpError;
use Gedik\Scans;
use Gedik\Stats;
use Gedik\View;

$A = '(?<code>VRL-\d{4}-\d{4,})';
$S = '(?<code>TRM-\d{4}-\d{4,})';

$asset = static fn (string $code): array => Assets::get($code) ?? throw new HttpError(404, 'Varlık bulunamadı.');
$depts = static fn (): array => Db::all('SELECT id, name FROM departments WHERE is_active = 1 ORDER BY name');

/** Yüklenen dosyayı denetler; geçici yolu döndürür. */
$upload = static function (string $field, int $maxMb): array {
    $u = $_FILES[$field] ?? null;
    if (!is_array($u) || ($u['error'] ?? UPLOAD_ERR_NO_FILE) === UPLOAD_ERR_NO_FILE) {
        throw new \DomainException('Dosya seçin.');
    }
    if ($u['error'] === UPLOAD_ERR_INI_SIZE || $u['error'] === UPLOAD_ERR_FORM_SIZE || $u['size'] > $maxMb * 1048576) {
        throw new \DomainException("Dosya $maxMb MB'tan büyük olamaz.");
    }
    if ($u['error'] !== UPLOAD_ERR_OK || !is_uploaded_file($u['tmp_name'])) {
        throw new \DomainException('Dosya yüklenemedi.');
    }
    return [$u['tmp_name'], (string) $u['name']];
};

return [
    // ---------------------------------------------------------------- Varlıklar
    ['GET', '/assets', static function () use ($depts) {
        Auth::require('view');
        $f = ['q' => query('q'), 'exposure' => query('exposure'), 'asset_type' => query('asset_type'), 'department_id' => query('department_id'), 'active' => query('active', '1')];
        return View::render('assets', ['title' => 'Varlıklar', 'rows' => Assets::list($f), 'f' => $f, 'depts' => $depts()]);
    }],

    ['GET', '/assets.csv', static function () {
        Auth::require('view');
        Csv::send('gedik-varliklar-' . date('Ymd') . '.csv',
            ['Kod', 'Ad', 'IP', 'İşletim sistemi', 'Tür', 'Ortam', 'Kritiklik', 'Açıklık', 'Birim', 'Kritik', 'Yüksek', 'Orta', 'Düşük', 'Süresi geçen', 'Açık port', 'Son görülme'],
            array_map(static fn ($r) => [$r['code'], $r['hostname'], $r['ip'], $r['os'], Gedik::ASSET_TYPES[$r['asset_type']], Gedik::ENVIRONMENTS[$r['environment']],
                $r['criticality'], Gedik::EXPOSURES[$r['exposure']], $r['department_name'], (int) $r['crit_n'], (int) $r['high_n'], (int) $r['med_n'], (int) $r['low_n'],
                (int) $r['overdue_n'], (int) $r['port_n'], fmt_date($r['last_seen'])], Assets::list(['active' => '0'])));
    }],

    ['GET', '/assets/new', static function () use ($depts) {
        Auth::require('edit');
        return View::render('asset_form', ['title' => 'Yeni varlık', 'a' => null, 'depts' => $depts()]);
    }],

    ['POST', '/assets', static function () {
        Auth::require('edit');
        guard(static function () {
            $code = Assets::create($_POST);
            flash('ok', "$code eklendi.");
            return "/assets/$code";
        }, '/assets/new');
    }],

    ['GET', "/assets/$A", static function (string $code) use ($asset) {
        Auth::require('view');
        $a = $asset($code);
        return View::render('asset', [
            'title'    => $a['code'] . ' ' . Assets::label($a),
            'a'        => $a,
            'findings' => Findings::list(['status' => query('status', 'active'), 'asset' => $a['code']]),
            'status'   => query('status', 'active'),
            'ports'    => Assets::ports((int) $a['id']),
            'scans'    => Db::all('SELECT s.* FROM scans s JOIN scan_hosts sh ON sh.scan_id = s.id WHERE sh.asset_id = ? ORDER BY s.scanned_at DESC LIMIT 20', [$a['id']]),
        ]);
    }],

    ['GET', "/assets/$A/edit", static function (string $code) use ($asset, $depts) {
        Auth::require('edit');
        $a = $asset($code);
        return View::render('asset_form', ['title' => $a['code'] . ' düzenle', 'a' => $a, 'depts' => $depts()]);
    }],

    ['POST', "/assets/$A", static function (string $code) use ($asset) {
        Auth::require('edit');
        guard(static function () use ($asset, $code) {
            Assets::update($asset($code), $_POST);
            flash('ok', 'Varlık güncellendi.');
            return "/assets/$code";
        }, "/assets/$code/edit");
    }],

    // ---------------------------------------------------------------- Taramalar
    ['GET', '/scans', static function () {
        Auth::require('view');
        return View::render('scans', ['title' => 'Taramalar', 'rows' => Scans::list()]);
    }],

    ['GET', '/scans/new', static function () {
        Auth::require('edit');
        return View::render('scan_form', ['title' => 'Tarama içe aktar']);
    }],

    ['POST', '/scans', static function () use ($upload) {
        Auth::require('edit');
        guard(static function () use ($upload) {
            [$tmp, $name] = $upload('file', 50);
            $code = Scans::import($tmp, $name, $_POST, post('scanner', 'auto'));
            $s = Scans::get($code);
            flash('ok', "$code içe aktarıldı: {$s['host_n']} varlık, {$s['new_n']} yeni, {$s['reopened_n']} yeniden açılan, {$s['fixed_n']} giderilen bulgu.");
            return "/scans/$code";
        }, '/scans/new');
    }],

    // Adım adım içe aktarma: dosya yüklenir, kaydetmeden denenir, kullanıcı sonucu görüp onaylar.
    ['POST', '/scans/check', static function () use ($upload) {
        Auth::require('edit');
        guard(static function () use ($upload) {
            [$tmp, $name] = $upload('file', 50);
            $opt = ['name' => post('name'), 'scanned_at' => post('scanned_at'), 'notes' => post('notes'), 'close_missing' => post('close_missing')];
            $scanner = post('scanner', 'auto');
            $preview = Scans::preview($tmp, $name, $opt, $scanner);
            $token = bin2hex(random_bytes(16));
            if (!move_uploaded_file($tmp, Scans::pendingDir() . "/$token.upload")) {
                throw new \DomainException('Dosya geçici olarak saklanamadı.');
            }
            $_SESSION['scan_pending'] = array_slice($_SESSION['scan_pending'] ?? [], -4, null, true);
            $_SESSION['scan_pending'][$token] = ['name' => $name, 'opt' => $opt, 'scanner' => $preview['scanner'], 'preview' => $preview, 'user' => Auth::id()];
            return "/scans/check/$token";
        }, '/scans/new');
    }],

    ['GET', '/scans/check/(?<token>[a-f0-9]{32})', static function (string $token) {
        Auth::require('edit');
        $p = $_SESSION['scan_pending'][$token] ?? null;
        if (!$p || !is_file(Scans::pendingDir() . "/$token.upload")) {
            flash('error', 'Bu yükleme artık yok. Dosyayı yeniden seçin.');
            redirect('/scans/new');
        }
        return View::render('scan_confirm', ['title' => 'Taramayı kontrol et', 'p' => $p['preview'], 'token' => $token]);
    }],

    ['POST', '/scans/check/(?<token>[a-f0-9]{32})', static function (string $token) {
        Auth::require('edit');
        $p = $_SESSION['scan_pending'][$token] ?? null;
        $file = Scans::pendingDir() . "/$token.upload";
        if (post('action') === 'cancel' || !$p || !is_file($file)) {
            @unlink($file);
            unset($_SESSION['scan_pending'][$token]);
            flash($p ? 'ok' : 'error', $p ? 'İçe aktarma iptal edildi; hiçbir şey kaydedilmedi.' : 'Bu yükleme artık yok.');
            redirect('/scans/new');
        }
        guard(static function () use ($p, $file, $token) {
            $code = Scans::import($file, $p['name'], $p['opt'], $p['scanner']);
            @unlink($file);
            unset($_SESSION['scan_pending'][$token]);
            $s = Scans::get($code);
            flash('ok', "$code kaydedildi: {$s['host_n']} varlık, {$s['new_n']} yeni, {$s['reopened_n']} yeniden açılan, {$s['fixed_n']} giderilen bulgu.");
            return "/scans/$code";
        }, "/scans/check/$token");
    }],

    ['GET', "/scans/$S", static function (string $code) {
        Auth::require('view');
        $s = Scans::get($code) ?? throw new HttpError(404, 'Tarama bulunamadı.');
        $byScan = static fn (string $col) => array_map([Findings::class, 'decorate'], Db::all(
            "SELECT f.*, v.title, v.severity, v.cvss3, a.code AS asset_code, a.hostname, a.ip, a.exposure, a.criticality,
                    EXISTS (SELECT 1 FROM vuln_cves vc JOIN kev k ON k.cve = vc.cve WHERE vc.vuln_id = v.id) AS kev,
                    (SELECT MAX(e.score) FROM vuln_cves vc JOIN epss e ON e.cve = vc.cve WHERE vc.vuln_id = v.id) AS epss
               FROM findings f JOIN vulns v ON v.id = f.vuln_id JOIN assets a ON a.id = f.asset_id
              WHERE f.$col = ? ORDER BY FIELD(v.severity, 'critical', 'high', 'medium', 'low'), a.code LIMIT 500", [$s['id']]));
        $reopened = array_map([Findings::class, 'decorate'], Db::all(
            "SELECT f.*, v.title, v.severity, v.cvss3, a.code AS asset_code, a.hostname, a.ip, a.exposure, a.criticality, 0 AS kev, NULL AS epss
               FROM finding_events e JOIN findings f ON f.id = e.finding_id JOIN vulns v ON v.id = f.vuln_id JOIN assets a ON a.id = f.asset_id
              WHERE e.scan_id = ? AND e.kind = 'reopened' ORDER BY a.code", [$s['id']]));
        return View::render('scan', [
            'title' => $s['code'] . ' ' . $s['name'], 's' => $s, 'hosts' => Scans::hosts((int) $s['id']),
            'new' => $byScan('first_scan_id'), 'fixed' => $byScan('fixed_scan_id'), 'reopened' => $reopened,
            'stored' => Scans::storedFile($s) !== null,
        ]);
    }],

    ['GET', "/scans/$S/file", static function (string $code) {
        Auth::require('edit');
        $s = Scans::get($code) ?? throw new HttpError(404);
        $f = Scans::storedFile($s) ?? throw new HttpError(404, 'Ham dosya saklanmamış.');
        \Gedik\Audit::log('scan.download', 'scan', $code);
        header('Content-Type: application/gzip');
        header('Content-Disposition: attachment; filename="' . preg_replace('/[^A-Za-z0-9._-]/', '_', $s['file_name']) . '.gz"');
        header('Content-Length: ' . filesize($f));
        readfile($f);
        exit;
    }],

    // ---------------------------------------------------------------- KEV / EPSS
    ['GET', '/feeds', static function () {
        Auth::require('view');
        return View::render('feeds', [
            'title' => 'Tehdit bilgisi', 'latest' => Feeds::latest(),
            'kev_n' => (int) Db::value('SELECT COUNT(*) FROM kev'), 'epss_n' => (int) Db::value('SELECT COUNT(*) FROM epss'),
            'matched' => Db::all(
                "SELECT k.*, COUNT(DISTINCT f.id) AS finding_n FROM kev k JOIN vuln_cves vc ON vc.cve = k.cve
                   JOIN findings f ON f.vuln_id = vc.vuln_id AND f.status IN ('open','in_progress')
               GROUP BY k.cve ORDER BY k.date_added DESC LIMIT 50"),
        ]);
    }],

    ['POST', '/feeds/(?<feed>kev|epss)', static function (string $feed) use ($upload) {
        Auth::require('edit');
        guard(static function () use ($upload, $feed) {
            [$tmp] = $upload('file', 50);
            $n = $feed === 'kev' ? Feeds::importKev($tmp) : Feeds::importEpss($tmp);
            flash('ok', ($feed === 'kev' ? 'KEV kataloğu' : 'EPSS puanları') . " içe aktarıldı: $n kayıt.");
        }, '/feeds');
    }],

    // ---------------------------------------------------------------- Raporlar
    ['GET', '/reports', static function () {
        Auth::require('view');
        return View::render('reports', ['title' => 'Raporlar', 'depts' => Db::all('SELECT id, name FROM departments WHERE is_active = 1 ORDER BY name')]);
    }],

    ['GET', '/reports/summary', static function () {
        Auth::require('view');
        \Gedik\Exceptions::expireDue();
        return View::render('report_summary', [
            'title' => 'Zafiyet yönetimi özet raporu', 'back' => '/reports', 's' => Stats::summary(), 'trend' => Stats::trend(),
            'top' => Stats::topAssets(10), 'vulns' => Stats::topVulns(10), 'depts' => Stats::byDepartment(),
            'urgent' => array_slice(Findings::list(['status' => 'active']), 0, 15),
            'exs' => \Gedik\Exceptions::list('approved'),
        ], 'layout_print');
    }],

    ['GET', "/reports/asset/$A", static function (string $code) use ($asset) {
        Auth::require('view');
        $a = $asset($code);
        return View::render('report_asset', [
            'title' => $a['code'] . ' zafiyet raporu', 'a' => $a, 'back' => '/assets/' . $a['code'],
            'rows' => Findings::list(['status' => 'active', 'asset' => $a['code']]), 'ports' => Assets::ports((int) $a['id'], true),
        ], 'layout_print');
    }],
];
