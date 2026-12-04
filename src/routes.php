<?php
declare(strict_types=1);

use Gedik\Audit;
use Gedik\Auth;
use Gedik\Exceptions;
use Gedik\Stats;
use Gedik\Db;
use Gedik\HttpError;
use Gedik\Totp;
use Gedik\View;

$I = '(?<id>\d+)';

/** SLA ayarları: anahtar → [etiket, en az, en çok]. */
const SLA_FIELDS = [
    'sla_critical'       => ['Kritik (gün)', 1, 90],
    'sla_high'           => ['Yüksek (gün)', 1, 180],
    'sla_medium'         => ['Orta (gün)', 1, 365],
    'sla_low'            => ['Düşük (gün)', 1, 730],
    'sla_kev'            => ['Saldırıda kullanılan açık için en fazla (gün)', 1, 90],
    'exception_max_days' => ['Risk kabulü en uzun süre (gün)', 30, 730],
    'warn_days'          => ['Son tarihe kala uyarı (gün)', 0, 30],
];

/** Hazır giderme süreleri (gün): kritik, yüksek, orta, düşük. */
const SLA_PRESETS = [
    'standard' => ['label' => 'Standart', 'days' => [15, 30, 90, 180], 'hint' => 'Çoğu kurum için uygun. Yaygın kullanılan süreler.'],
    'strict'   => ['label' => 'Sıkı', 'days' => [7, 15, 30, 90], 'hint' => 'Bankacılık, sağlık gibi denetimi yoğun sektörler.'],
    'relaxed'  => ['label' => 'Esnek', 'days' => [30, 60, 120, 365], 'hint' => 'Küçük ekipler için başlangıç. Sonra sıkılaştırılabilir.'],
];

return [
    // ---------------------------------------------------------------- Oturum
    ['GET', '/login', static function () {
        if (Auth::user()) {
            redirect('/');
        }
        return View::render('login', ['title' => 'Giriş'], 'layout_bare');
    }],

    ['POST', '/login', static function () {
        $r = Auth::attempt(post('email'), (string) ($_POST['password'] ?? ''));
        if ($r === 'ok') {
            redirect('/');
        }
        if ($r === 'totp') {
            redirect('/login/2fa');
        }
        flash('error', $r === 'locked' ? 'Çok fazla hatalı deneme. Bir süre sonra yeniden deneyin.' : 'E-posta ya da parola hatalı.');
        redirect('/login');
    }],

    ['GET', '/login/2fa', static function () {
        if (!Auth::pendingTotp()) {
            redirect('/login');
        }
        return View::render('login_2fa', ['title' => 'İki aşamalı doğrulama'], 'layout_bare');
    }],

    ['POST', '/login/2fa', static function () {
        if (Auth::attemptTotp(post('code'))) {
            redirect('/');
        }
        flash('error', Auth::pendingTotp() ? 'Kod hatalı. Uygulamadaki güncel kodu girin.' : 'Süre doldu, yeniden giriş yapın.');
        redirect(Auth::pendingTotp() ? '/login/2fa' : '/login');
    }],

    ['POST', '/logout', static function () {
        Audit::log('logout', 'user', (string) Auth::id());
        Auth::logout();
        redirect('/login');
    }],

    // ---------------------------------------------------------------- Panel
    ['GET', '/', static function () {
        Auth::require('view');
        Exceptions::expireDue();
        return View::render('dashboard', [
            'title'   => 'Panel',
            's'       => Stats::summary(),
            'trend'   => Stats::trend(),
            'top'     => Stats::topAssets(),
            'vulns'   => Stats::topVulns(8),
            'depts'   => Stats::byDepartment(),
            'risky'   => Stats::riskyExposed(),
            'urgent'  => array_slice(\Gedik\Findings::list(['status' => 'active', 'sort' => 'priority']), 0, 8),
            'expiring' => Exceptions::expiringSoon(),
        ]);
    }],

    // ---------------------------------------------------------------- Yönetim
    ['GET', '/audit', static function () {
        Auth::require('admin');
        $page = max(1, (int) query('page', '1'));
        $per = 100;
        $rows = Db::all(
            'SELECT a.*, u.name AS user_name FROM audit_log a LEFT JOIN users u ON u.id = a.user_id
           ORDER BY a.id DESC LIMIT ' . $per . ' OFFSET ' . (($page - 1) * $per)
        );
        return View::render('audit', ['title' => 'Denetim izi', 'rows' => $rows, 'page' => $page, 'more' => count($rows) === $per]);
    }],

    ['GET', '/users', static function () {
        Auth::require('admin');
        return View::render('users', [
            'title' => 'Kullanıcılar',
            'users' => Db::all('SELECT id, email, name, role, is_active, last_login_at, totp_enabled FROM users ORDER BY name'),
        ]);
    }],

    ['POST', '/users', static function () {
        Auth::require('admin');
        guard(static function () {
            $email = mb_strtolower(post('email'));
            $name = post('name');
            $role = post('role');
            $pass = (string) ($_POST['password'] ?? '');
            if (!filter_var($email, FILTER_VALIDATE_EMAIL) || $name === '' || !isset(ROLES[$role])) {
                throw new \DomainException('Geçerli e-posta, ad ve rol girin.');
            }
            if (mb_strlen($pass) < 12) {
                throw new \DomainException('Parola en az 12 karakter olmalı.');
            }
            if (Db::value('SELECT 1 FROM users WHERE email = ?', [$email])) {
                throw new \DomainException('Bu e-posta zaten kayıtlı.');
            }
            $id = Db::insert('INSERT INTO users (email, name, role, password_hash) VALUES (?, ?, ?, ?)',
                [$email, mb_substr($name, 0, 120), $role, password_hash($pass, PASSWORD_DEFAULT)]);
            Audit::log('user.create', 'user', (string) $id, ['email' => $email, 'role' => $role]);
            flash('ok', "$name eklendi.");
        }, '/users');
    }],

    ['POST', "/users/$I", static function (string $id) {
        $me = Auth::require('admin');
        guard(static function () use ($id, $me) {
            $target = Db::one('SELECT * FROM users WHERE id = ?', [(int) $id]) ?? throw new HttpError(404);
            $role = post('role');
            $active = post('is_active') === '1' ? 1 : 0;
            if (!isset(ROLES[$role])) {
                throw new \DomainException('Geçersiz rol.');
            }
            if ((int) $target['id'] === (int) $me['id'] && ($role !== 'admin' || !$active)) {
                throw new \DomainException('Kendi yönetici yetkinizi kaldıramazsınız.');
            }
            $pass = (string) ($_POST['password'] ?? '');
            if ($pass !== '' && mb_strlen($pass) < 12) {
                throw new \DomainException('Parola en az 12 karakter olmalı.');
            }
            Db::exec('UPDATE users SET role = ?, is_active = ? WHERE id = ?', [$role, $active, $target['id']]);
            if ($pass !== '') {
                Db::exec('UPDATE users SET password_hash = ? WHERE id = ?', [password_hash($pass, PASSWORD_DEFAULT), $target['id']]);
            }
            Audit::log('user.update', 'user', (string) $target['id'], ['role' => $role, 'active' => $active, 'password_reset' => $pass !== '']);
            flash('ok', "{$target['name']} güncellendi.");
        }, '/users');
    }],

    ['GET', '/settings', static function () {
        Auth::require('admin');
        return View::render('settings', ['title' => 'Ayarlar', 'fields' => SLA_FIELDS]);
    }],

    ['POST', '/settings', static function () {
        Auth::require('admin');
        guard(static function () {
            $vals = ['org_name' => mb_substr(post('org_name'), 0, 200)];
            if ($vals['org_name'] === '') {
                throw new \DomainException('Kurum adı boş olamaz.');
            }
            foreach (SLA_FIELDS as $k => [$label, $min, $max]) {
                $v = post($k);
                if (!ctype_digit($v) || (int) $v < $min || (int) $v > $max) {
                    throw new \DomainException("$label $min–$max arasında olmalı.");
                }
                $vals[$k] = $v;
            }
            $vals['sla_internet_halve'] = post('sla_internet_halve') === '1' ? '1' : '0';
            $vals['require_2fa'] = post('require_2fa') === '1' ? '1' : '0';
            $old = array_map(static fn ($k) => setting($k), array_combine(array_keys($vals), array_keys($vals)));
            Db::tx(static function () use ($vals, $old) {
                foreach ($vals as $k => $v) {
                    Db::exec('REPLACE INTO settings (k, v) VALUES (?, ?)', [$k, $v]);
                }
                settings_reset();
                $slaKeys = ['sla_critical', 'sla_high', 'sla_medium', 'sla_low', 'sla_kev', 'sla_internet_halve'];
                $changed = array_filter($slaKeys, static fn ($k) => $old[$k] !== $vals[$k]);
                $n = $changed ? \Gedik\Findings::recomputeDue() : 0;
                flash('ok', 'Ayarlar kaydedildi.' . ($n ? " $n açık bulgunun son tarihi yeniden hesaplandı." : ''));
            });
            Audit::log('settings.update', 'settings', null, $vals);
        }, '/settings');
    }],

    // ---------------------------------------------------------------- İlk kurulum sihirbazı
    ['GET', '/setup', static function () {
        Auth::require('admin');
        return View::render('setup', [
            'title' => 'İlk kurulum', 'presets' => SLA_PRESETS,
            'depts' => array_column(Db::all('SELECT name FROM departments WHERE is_active = 1 ORDER BY name'), 'name'),
        ]);
    }],

    ['POST', '/setup', static function () {
        Auth::require('admin');
        guard(static function () {
            $org = trim(mb_substr(post('org_name'), 0, 200));
            if ($org === '') {
                throw new \DomainException('Kurum adını yazın.');
            }
            $preset = post('preset', 'standard');
            if ($preset === 'custom') {
                $days = [];
                foreach (['sla_critical', 'sla_high', 'sla_medium', 'sla_low'] as $k) {
                    [$label, $min, $max] = SLA_FIELDS[$k];
                    $v = post($k);
                    if (!ctype_digit($v) || (int) $v < $min || (int) $v > $max) {
                        throw new \DomainException("$label $min–$max arasında olmalı.");
                    }
                    $days[$k] = $v;
                }
            } else {
                $days = array_map('strval', array_combine(['sla_critical', 'sla_high', 'sla_medium', 'sla_low'],
                    (SLA_PRESETS[$preset] ?? throw new \DomainException('Süre seçin.'))['days']));
            }
            $names = array_values(array_unique(array_filter(array_map(static fn ($l) => trim(mb_substr($l, 0, 120)), preg_split('/\r?\n/', post('departments'))))));
            Db::tx(static function () use ($org, $days, $names) {
                $vals = ['org_name' => $org, 'require_2fa' => post('require_2fa') === '1' ? '1' : '0', 'setup_done' => '1'] + $days;
                foreach ($vals as $k => $v) {
                    Db::exec('REPLACE INTO settings (k, v) VALUES (?, ?)', [$k, $v]);
                }
                foreach ($names as $n) {
                    if (!Db::value('SELECT 1 FROM departments WHERE name = ?', [$n])) {
                        Db::insert('INSERT INTO departments (name) VALUES (?)', [$n]);
                    } else {
                        Db::exec('UPDATE departments SET is_active = 1 WHERE name = ?', [$n]);
                    }
                }
                settings_reset();
                \Gedik\Findings::recomputeDue();
                Audit::log('settings.setup', 'settings', null, $vals + ['departments' => $names]);
            });
            flash('ok', 'Kurulum tamamlandı. Şimdi ilk tarama dosyanızı yükleyin.');
            return '/scans/new';
        }, '/setup');
    }],

    ['GET', '/departments', static function () {
        Auth::require('view');
        return View::render('departments', ['title' => 'Birimler', 'rows' => Db::all(
            "SELECT d.*, COUNT(a.id) AS asset_n FROM departments d LEFT JOIN assets a ON a.department_id = d.id AND a.is_active = 1 GROUP BY d.id ORDER BY d.is_active DESC, d.name")]);
    }],

    ['POST', '/departments', static function () {
        Auth::require('admin');
        guard(static function () {
            $name = str_or_null(post('name'), 120) ?? throw new \DomainException('Birim adını yazın.');
            Db::insert('INSERT INTO departments (name) VALUES (?)', [$name]);
            Audit::log('department.create', 'department', null, ['name' => $name]);
            flash('ok', "$name eklendi.");
        }, '/departments');
    }],

    ['POST', "/departments/$I/toggle", static function (string $id) {
        Auth::require('admin');
        guard(static function () use ($id) {
            Db::exec('UPDATE departments SET is_active = 1 - is_active WHERE id = ?', [(int) $id]);
            Audit::log('department.toggle', 'department', $id);
        }, '/departments');
    }],

    // ---------------------------------------------------------------- Hesap
    ['GET', '/me/security', static function () {
        $u = Auth::requireLogin();
        $row = Db::one('SELECT totp_enabled FROM users WHERE id = ?', [$u['id']]);
        if (!(int) $row['totp_enabled'] && empty($_SESSION['totp_setup'])) {
            $_SESSION['totp_setup'] = Totp::newSecret();
        }
        return View::render('me_security', [
            'title'   => 'Güvenlik',
            'enabled' => (int) $row['totp_enabled'] === 1,
            'secret'  => $_SESSION['totp_setup'] ?? null,
            'uri'     => isset($_SESSION['totp_setup']) ? Totp::uri($_SESSION['totp_setup'], $u['email']) : null,
        ]);
    }],

    ['POST', '/me/password', static function () {
        $u = Auth::requireLogin();
        guard(static function () use ($u) {
            $row = Db::one('SELECT password_hash FROM users WHERE id = ?', [$u['id']]);
            if (!password_verify((string) ($_POST['current'] ?? ''), $row['password_hash'])) {
                throw new \DomainException('Mevcut parola hatalı.');
            }
            $new = (string) ($_POST['new'] ?? '');
            if (mb_strlen($new) < 12) {
                throw new \DomainException('Yeni parola en az 12 karakter olmalı.');
            }
            if ($new !== (string) ($_POST['confirm'] ?? '')) {
                throw new \DomainException('Yeni parolalar eşleşmiyor.');
            }
            Db::exec('UPDATE users SET password_hash = ? WHERE id = ?', [password_hash($new, PASSWORD_DEFAULT), $u['id']]);
            session_regenerate_id(true);
            Audit::log('user.password_change', 'user', (string) $u['id']);
            flash('ok', 'Parola değiştirildi.');
        }, '/me/security');
    }],

    ['POST', '/me/2fa/enable', static function () {
        $u = Auth::requireLogin();
        guard(static function () use ($u) {
            $secret = $_SESSION['totp_setup'] ?? throw new \DomainException('Kurulum süresi doldu, sayfayı yenileyin.');
            $step = Totp::verify($secret, post('code'));
            if ($step === null) {
                throw new \DomainException('Kod doğrulanamadı. Uygulamadaki güncel 6 haneli kodu girin.');
            }
            Db::exec('UPDATE users SET totp_secret = ?, totp_enabled = 1, totp_last_step = ? WHERE id = ?', [$secret, $step, $u['id']]);
            unset($_SESSION['totp_setup']);
            Audit::log('user.2fa_enable', 'user', (string) $u['id']);
            flash('ok', 'İki aşamalı doğrulama etkin.');
        }, '/me/security');
    }],

    ['POST', '/me/2fa/disable', static function () {
        $u = Auth::requireLogin();
        guard(static function () use ($u) {
            if (setting('require_2fa', '0') === '1' && in_array($u['role'], ['admin', 'approver'], true)) {
                throw new \DomainException('Kurum politikası gereği rolünüz için 2FA kapatılamaz.');
            }
            $row = Db::one('SELECT password_hash FROM users WHERE id = ?', [$u['id']]);
            if (!password_verify((string) ($_POST['current'] ?? ''), $row['password_hash'])) {
                throw new \DomainException('Parola hatalı.');
            }
            Db::exec('UPDATE users SET totp_secret = NULL, totp_enabled = 0, totp_last_step = NULL WHERE id = ?', [$u['id']]);
            Audit::log('user.2fa_disable', 'user', (string) $u['id']);
            flash('ok', 'İki aşamalı doğrulama kapatıldı.');
        }, '/me/security');
    }],
];
