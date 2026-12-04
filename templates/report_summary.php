<?php
use Gedik\Gedik;
?>
<article class="doc">
  <header class="doc-head">
    <div>
      <p class="doc-org"><?= e(setting('org_name')) ?></p>
      <h1>Zafiyet Yönetimi Özet Raporu</h1>
      <p class="doc-sub"><?= (int) $s['assets_n'] ?> varlık · <?= (int) $s['internet_n'] ?> internete açık<?= $s['last_scan'] ? ' · son tarama ' . e(fmt_date($s['last_scan']['scanned_at'])) : '' ?></p>
    </div>
    <table class="doc-meta">
      <tr><th>Tarih</th><td><?= e(date('d.m.Y H:i')) ?></td></tr>
      <tr><th>Açık bulgu</th><td><?= (int) $s['active_n'] ?></td></tr>
      <tr><th>Zamanında giderme</th><td><?= $s['sla_pct'] === null ? '—' : '%' . (int) $s['sla_pct'] ?></td></tr>
    </table>
  </header>

  <h2>Özet</h2>
  <table class="grid kpi-grid">
    <tr><th>Kritik</th><th>Yüksek</th><th>Orta</th><th>Düşük</th><th>Süresi geçen</th><th>Saldırıda kullanılan</th><th>30 günde giderilen</th><th>30 günde yeni</th><th>Risk kabulü</th></tr>
    <tr><td class="num bad"><?= (int) $s['critical_n'] ?></td><td class="num"><?= (int) $s['high_n'] ?></td><td class="num"><?= (int) $s['medium_n'] ?></td><td class="num"><?= (int) $s['low_n'] ?></td>
      <td class="num<?= $s['overdue_n'] ? ' bad' : '' ?>"><?= (int) $s['overdue_n'] ?></td><td class="num"><?= (int) $s['kev_n'] ?></td>
      <td class="num ok"><?= (int) $s['fixed30_n'] ?></td><td class="num"><?= (int) $s['new30_n'] ?></td><td class="num"><?= (int) $s['accepted_n'] ?></td></tr>
  </table>

  <h2>Açık bulgular, son 12 hafta</h2>
  <?= trend_svg($trend) ?>
  <p class="small legend-print"><?php foreach (Gedik::SEVERITIES as $k => $l): ?><span><i class="s-<?= $k ?>"></i><?= e($l) ?></span> <?php endforeach; ?></p>

  <h2>Zamanında giderme (son 90 gün)</h2>
  <table class="grid">
    <thead><tr><th>Önem</th><th>Verilen süre</th><th class="num">Giderilen</th><th class="num">Süresinde</th><th class="num">Ortalama süre</th></tr></thead>
    <tbody>
    <?php foreach (Gedik::SEVERITIES as $k => $l): $b = $s['sla_by'][$k] ?? null; ?>
      <tr><td><?= e($l) ?></td><td><?= (int) setting('sla_' . $k) ?> gün</td><td class="num"><?= $b['n'] ?? 0 ?></td><td class="num"><?= $b ? '%' . $b['ontime_pct'] : '—' ?></td><td class="num"><?= $b ? $b['mttr'] . ' gün' : '—' ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>

  <h2>Öncelikli açık bulgular</h2>
  <table class="grid">
    <thead><tr><th>Öncelik</th><th>Zafiyet</th><th>Varlık</th><th>Son tarih</th><th>Sorumlu</th></tr></thead>
    <tbody>
    <?php foreach ($urgent as $f): ?>
      <tr><td class="code"><?= e($f['tier']) ?> · <?= (int) $f['priority'] ?></td>
        <td><?= e($f['title']) ?> <span class="small">(<?= e(Gedik::SEVERITIES[$f['severity']]) ?><?= $f['kev'] ? ', saldırıda kullanılıyor' : '' ?>)</span></td>
        <td><?= e($f['hostname'] ?: $f['ip']) ?><?= $f['port'] ? ':' . (int) $f['port'] : '' ?></td>
        <td class="<?= $f['days_left'] !== null && $f['days_left'] < 0 ? 'bad' : '' ?>"><?= e(fmt_date($f['due_date'])) ?></td>
        <td><?= e($f['assignee_name'] ?? '—') ?></td></tr>
    <?php endforeach; ?>
    <?php if (!$urgent): ?><tr><td colspan="5">Açık bulgu yok.</td></tr><?php endif; ?>
    </tbody>
  </table>

  <h2>En riskli varlıklar</h2>
  <table class="grid">
    <thead><tr><th>Varlık</th><th class="num">Açık bulgu</th><th class="num">P1</th><th class="num">Puan toplamı</th></tr></thead>
    <tbody>
    <?php foreach ($top as $t): ?>
      <tr><td><?= e($t['label']) ?><?= $t['exposure'] === 'internet' ? ' <span class="small">(internet)</span>' : '' ?></td><td class="num"><?= (int) $t['n'] ?></td><td class="num"><?= (int) $t['p1'] ?></td><td class="num"><?= (int) $t['score'] ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>

  <h2>Birimler</h2>
  <table class="grid">
    <thead><tr><th>Birim</th><th class="num">Açık</th><th class="num">Kritik + yüksek</th><th class="num">Süresi geçen</th></tr></thead>
    <tbody>
    <?php foreach ($depts as $d): ?>
      <tr><td><?= e($d['name']) ?></td><td class="num"><?= (int) $d['n'] ?></td><td class="num"><?= (int) $d['ch_n'] ?></td><td class="num<?= (int) $d['overdue_n'] ? ' bad' : '' ?>"><?= (int) $d['overdue_n'] ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>

  <h2>En yaygın zafiyetler</h2>
  <table class="grid">
    <thead><tr><th>Zafiyet</th><th>Önem</th><th class="num">Varlık</th></tr></thead>
    <tbody>
    <?php foreach ($vulns as $v): ?>
      <tr><td><?= e($v['title']) ?><?= (int) $v['kev'] ? ' <span class="small">(saldırıda kullanılıyor)</span>' : '' ?></td><td><?= e(Gedik::SEVERITIES[$v['severity']]) ?></td><td class="num"><?= (int) $v['asset_n'] ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>

  <h2>Yürürlükteki istisnalar</h2>
  <?php if (!$exs): ?><p>Yürürlükte istisna yok.</p><?php else: ?>
  <table class="grid">
    <thead><tr><th>No</th><th>Tür</th><th>Bulgular</th><th>İsteyen / onaylayan</th><th>Bitiş</th></tr></thead>
    <tbody>
    <?php foreach ($exs as $x): ?>
      <tr><td class="code"><?= e($x['code']) ?></td><td><?= e(Gedik::EXCEPTION_KINDS[$x['kind']]) ?></td>
        <td><?= (int) $x['finding_n'] ?> · <span class="small"><?= e(mb_strimwidth((string) $x['titles'], 0, 120, '…')) ?></span></td>
        <td><?= e($x['requested_by_name']) ?> / <?= e($x['decided_by_name'] ?? '—') ?></td><td><?= $x['expires_on'] ? e(fmt_date($x['expires_on'])) : '—' ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>

  <p class="doc-foot small">Gedik <?= e(GEDIK_VERSION) ?> tarafından üretildi. Öncelik puanı (100 üzerinden): açığın ciddiyeti (CVSS × 5), saldırıda kullanılıyorsa 20, kullanılma olasılığı (EPSS × 15), internetten erişim 10 / DMZ 5, iş önemi en çok 5. Giderme süreleri: kritik <?= (int) setting('sla_critical') ?>, yüksek <?= (int) setting('sla_high') ?>, orta <?= (int) setting('sla_medium') ?>, düşük <?= (int) setting('sla_low') ?> gün<?= setting('sla_internet_halve', '1') === '1' ? '; internetten erişilen sistemde yarısı' : '' ?>; saldırıda kullanılan açıkta en çok <?= (int) setting('sla_kev') ?> gün.</p>
</article>
