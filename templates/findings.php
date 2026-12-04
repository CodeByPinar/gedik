<?php
use Gedik\Auth;
use Gedik\Findings;
use Gedik\Gedik;
$tabs = ['active' => 'Açık', 'risk_accepted' => 'Risk kabul', 'false_positive' => 'Hatalı tespit', 'fixed' => 'Giderildi', 'all' => 'Tümü'];
$qs = static function (array $over) use ($f): string {
    $q = array_filter(array_merge($f, $over), static fn ($v) => $v !== '' && $v !== null);
    if (($q['status'] ?? '') === 'active') {
        unset($q['status']);
    }
    if (($q['sort'] ?? '') === 'priority') {
        unset($q['sort']);
    }
    return $q ? '?' . http_build_query($q) : '';
};
$canEdit = Auth::can('edit');
$sev = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0];
foreach ($rows as $r) {
    $sev[$r['severity']]++;
}
?>
<div class="page-head">
  <div>
    <h1>Bulgular</h1>
    <p class="muted">Taramalarda bulunan güvenlik açıkları. Liste önceliğe göre sıralıdır: açığın ciddiyeti, saldırıda kullanılıp kullanılmadığı, sistemin internetten erişilebilir olması ve iş için önemi birlikte değerlendirilir. Her açığın önemine göre bir son tarihi vardır.</p>
  </div>
  <div class="actions"><a class="btn" href="/findings.csv<?= e($qs([])) ?>">CSV</a></div>
</div>

<nav class="tabs">
  <?php foreach ($tabs as $k => $l): ?><a href="/findings<?= e($qs(['status' => $k])) ?>"<?= $f['status'] === $k ? ' class="on"' : '' ?>><?= e($l) ?></a><?php endforeach; ?>
</nav>

<form class="filters" method="get" action="/findings">
  <input type="hidden" name="status" value="<?= e($f['status']) ?>">
  <input type="search" name="q" value="<?= e($f['q']) ?>" placeholder="CVE, zafiyet, IP, ad, iş kaydı">
  <select name="severity"><?= options(Gedik::SEVERITIES, $f['severity'], 'Tüm önem dereceleri') ?></select>
  <select name="tier"><?= options(['P1' => 'P1', 'P2' => 'P2', 'P3' => 'P3', 'P4' => 'P4'], $f['tier'], 'Tüm öncelikler') ?></select>
  <select name="exposure"><?= options(Gedik::EXPOSURES, $f['exposure'], 'Tüm ağlar') ?></select>
  <select name="department_id"><?= options(id_map($depts), $f['department_id'], 'Tüm birimler') ?></select>
  <select name="assignee"><?= user_options(id_or_null($f['assignee']), true, 'Tüm sorumlular') ?><option value="none"<?= $f['assignee'] === 'none' ? ' selected' : '' ?>>Sorumlusu yok</option></select>
  <label class="check"><input type="checkbox" name="kev" value="1"<?= $f['kev'] === '1' ? ' checked' : '' ?>> Saldırıda kullanılanlar</label>
  <label class="check"><input type="checkbox" name="overdue" value="1"<?= $f['overdue'] === '1' ? ' checked' : '' ?>> Süresi geçen</label>
  <select name="sort"><?= options(Findings::SORTS, $f['sort']) ?></select>
  <?php if ($f['asset'] !== ''): ?><input type="hidden" name="asset" value="<?= e($f['asset']) ?>"><?php endif; ?>
  <button class="btn">Süz</button>
  <?php if ($qs(['status' => 'active', 'sort' => 'priority']) !== ''): ?><a class="btn btn-ghost" href="/findings">Temizle</a><?php endif; ?>
</form>

<?php if (!$rows): ?>
  <section class="card empty"><p class="muted">Bu süzgeçle bulgu yok.</p></section>
<?php else: ?>
<p class="muted small list-summary"><?= count($rows) ?> bulgu · <?= sev_bar($sev) ?>
  <?php foreach ($sev as $k => $n): if ($n): ?><span><?= sev_badge($k) ?> <?= $n ?></span><?php endif; endforeach; ?></p>

<?php if ($canEdit): ?>
<form id="bulk" method="post" action="/findings/bulk" class="bulk-bar">
  <?= csrf_field() ?>
  <input type="hidden" name="back" value="<?= e($qs([])) ?>">
  <span class="muted small">Seçilenler:</span>
  <select name="action" required>
    <option value="">İşlem seçin</option>
    <option value="assign">Sorumlu ata</option>
    <option value="in_progress">Çalışılıyor yap</option>
    <option value="open">Açık yap</option>
    <option value="risk_acceptance">Risk kabulü iste</option>
    <option value="false_positive">Hatalı tespit bildir</option>
  </select>
  <select name="assignee_id"><?= user_options(null, true, 'Sorumlu (atama için)') ?></select>
  <input name="ticket_ref" maxlength="100" placeholder="İş kaydı no (isteğe bağlı)">
  <button class="btn">Uygula</button>
</form>
<?php endif; ?>

<div class="table-wrap">
  <table class="list">
    <thead><tr><?= $canEdit ? '<th class="sel"><span class="sr">Seç</span></th>' : '' ?><th>Öncelik</th><th>Zafiyet</th><th>Varlık</th><th>Port</th><th>İlk görülme</th><th>Son tarih</th><th>Sorumlu</th><th>Durum</th></tr></thead>
    <tbody>
    <?php foreach (array_slice($rows, 0, 500) as $r): ?>
      <tr class="<?= $r['days_left'] !== null && $r['days_left'] < 0 ? 'row-crit' : '' ?>">
        <?php if ($canEdit): ?><td class="sel"><?php if ($r['active']): ?><input type="checkbox" name="ids[]" value="<?= (int) $r['id'] ?>" form="bulk" aria-label="#<?= (int) $r['id'] ?> seç"><?php endif; ?></td><?php endif; ?>
        <td class="nowrap"><?= tier_badge($r['tier'], $r['priority']) ?> <?= sev_badge($r['severity'], $r['cvss3']) ?></td>
        <td><a href="/findings/<?= (int) $r['id'] ?>"><?= e($r['title']) ?></a>
          <div class="small muted"><?= $r['kev'] ? '<span class="chip chip-kev" title="Saldırganların şu anda kullandığı bilinen açık (CISA KEV listesi)">Saldırıda kullanılıyor</span> ' : '' ?><?= $r['epss'] !== null && $r['epss'] >= 0.1 ? '<span class="chip" title="30 gün içinde saldırıda kullanılma olasılığı (EPSS)">olasılık %' . e(number_format($r['epss'] * 100, 0)) . '</span> ' : '' ?><?= e(mb_strimwidth((string) $r['cves'], 0, 60, '…')) ?></div></td>
        <td class="small"><a class="code" href="/assets/<?= e($r['asset_code']) ?>"><?= e($r['hostname'] ?: $r['ip']) ?></a>
          <div class="muted"><?= e($r['hostname'] ? $r['ip'] : '') ?><?= $r['exposure'] !== 'internal' ? ' <span class="chip">' . e(Gedik::EXPOSURES[$r['exposure']]) . '</span>' : '' ?></div></td>
        <td class="small nowrap"><?= $r['port'] ? (int) $r['port'] . '/' . e($r['protocol']) : '—' ?></td>
        <td class="small nowrap"><?= e(fmt_date($r['first_seen'])) ?><?= (int) $r['reopened_n'] ? '<div class="warn-text">' . (int) $r['reopened_n'] . '× yeniden açıldı</div>' : '' ?></td>
        <td class="small nowrap"><?= $r['active'] ? due_cell($r['due_date'], $r['days_left']) : ($r['status'] === 'fixed' ? '<span class="ok-text">' . e(fmt_date($r['fixed_at'])) . '</span>' : '—') ?></td>
        <td class="small"><?= e($r['assignee_name'] ?? '—') ?><?= $r['ticket_ref'] ? '<div class="muted code">' . e($r['ticket_ref']) . '</div>' : '' ?></td>
        <td><?= status_badge('finding', $r['status']) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</div>
<?php if (count($rows) > 500): ?><p class="muted small">İlk 500 bulgu gösteriliyor. Tamamı için süzgeç daraltın ya da CSV alın.</p><?php endif; ?>
<?php endif; ?>
