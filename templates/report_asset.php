<?php
use Gedik\Assets;
use Gedik\Gedik;
?>
<article class="doc">
  <header class="doc-head">
    <div>
      <p class="doc-org"><?= e(setting('org_name')) ?></p>
      <h1><?= e($a['hostname'] ?: $a['ip']) ?> zafiyet raporu</h1>
      <p class="doc-sub"><?= e($a['code']) ?> · <?= e(Assets::label($a)) ?><?= $a['os'] ? ' · ' . e($a['os']) : '' ?></p>
    </div>
    <table class="doc-meta">
      <tr><th>Tarih</th><td><?= e(date('d.m.Y H:i')) ?></td></tr>
      <tr><th>Erişim</th><td><?= e(Gedik::EXPOSURES[$a['exposure']]) ?></td></tr>
      <tr><th>Birim</th><td><?= e($a['department_name'] ?? '—') ?></td></tr>
      <tr><th>Sahibi</th><td><?= e($a['owner_name'] ?? '—') ?></td></tr>
      <tr><th>Son tarama</th><td><?= e(fmt_date($a['last_seen'])) ?></td></tr>
    </table>
  </header>

  <h2>Açık bulgular (<?= count($rows) ?>)</h2>
  <?php if (!$rows): ?><p class="ok">Açık bulgu yok.</p><?php endif; ?>
  <?php foreach ($rows as $i => $f): $v = \Gedik\Findings::vuln((int) $f['vuln_id']); ?>
    <section class="finding-block">
      <h3><?= $i + 1 ?>. <?= e($f['title']) ?></h3>
      <p class="small"><?= e($f['tier']) ?> · <?= (int) $f['priority'] ?> puan · <?= e(Gedik::SEVERITIES[$f['severity']]) ?><?= $f['cvss3'] !== null ? ' (CVSS ' . e(number_format((float) $f['cvss3'], 1)) . ')' : '' ?>
        <?= $f['port'] ? ' · port ' . (int) $f['port'] . '/' . e($f['protocol']) : '' ?><?= $f['kev'] ? ' · <b class="bad">saldırıda kullanılıyor (CISA KEV)</b>' : '' ?>
        · son tarih <b class="<?= $f['days_left'] !== null && $f['days_left'] < 0 ? 'bad' : '' ?>"><?= e(fmt_date($f['due_date'])) ?></b>
        <?= $f['cves'] ? '<br>' . e($f['cves']) : '' ?></p>
      <?php if ($v['solution']): ?><p class="pre"><b>Çözüm:</b> <?= e($v['solution']) ?></p><?php endif; ?>
    </section>
  <?php endforeach; ?>

  <h2>Açık portlar (<?= count($ports) ?>)</h2>
  <?php if (!$ports): ?><p>Port bilgisi yok.</p><?php else: ?>
  <table class="grid">
    <thead><tr><th>Port</th><th>Servis</th><th>Ürün</th><th>Son görülme</th></tr></thead>
    <tbody>
    <?php foreach ($ports as $p): ?>
      <tr><td class="code"><?= (int) $p['port'] ?>/<?= e($p['protocol']) ?></td><td><?= e($p['service'] ?? '') ?><?= isset(Gedik::RISKY_PORTS[(int) $p['port']]) ? ' <span class="bad">(' . e(Gedik::RISKY_PORTS[(int) $p['port']]) . ')</span>' : '' ?></td>
        <td><?= e($p['product'] ?? '') ?></td><td><?= e(fmt_date($p['last_seen'])) ?></td></tr>
    <?php endforeach; ?>
    </tbody>
  </table>
  <?php endif; ?>

  <p class="doc-foot small">Gedik <?= e(GEDIK_VERSION) ?>. Bulgu, açığı kapattıktan sonraki taramada görünmezse kendiliğinden "Giderildi" olur.</p>
</article>
