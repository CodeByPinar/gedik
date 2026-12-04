<?php
use Gedik\Gedik;
$active = array_filter($rows, static fn ($r) => $r['active']);
?>
<p class="crumbs"><a href="/findings">Bulgular</a> / Zafiyet</p>
<div class="page-head">
  <div>
    <h1><?= e($v['title']) ?></h1>
    <p class="muted"><?= e(Gedik::SCANNERS[$v['scanner']] ?? $v['scanner']) ?> <?= e($v['plugin_id']) ?> · <?= count($active) ?> açık, <?= count($rows) ?> toplam bulgu</p>
  </div>
  <div class="head-badges"><?= sev_badge($v['severity'], $v['cvss3']) ?></div>
</div>

<div class="grid-2 wide-left">
  <section class="card">
    <h2>Açıklama</h2>
    <dl class="kv">
      <dt>CVSS v3</dt><dd><?= $v['cvss3'] !== null ? '<b>' . e(number_format((float) $v['cvss3'], 1)) . '</b>' : '—' ?> <span class="muted small code"><?= e($v['cvss_vector'] ?? '') ?></span></dd>
      <?php if ($v['description']): ?><dt>Açıklama</dt><dd class="pre"><?= e(mb_strimwidth($v['description'], 0, 3000, '…')) ?></dd><?php endif; ?>
      <?php if ($v['solution']): ?><dt>Çözüm</dt><dd class="pre"><?= e($v['solution']) ?></dd><?php endif; ?>
      <?php if ($v['refs']): ?><dt>Kaynaklar</dt><dd class="small pre"><?= e($v['refs']) ?></dd><?php endif; ?>
    </dl>
  </section>
  <section class="card">
    <h2>CVE <small class="muted"><?= count($cves) ?></small></h2>
    <?php if (!$cves): ?><p class="muted">CVE bağlantısı yok.</p><?php else: ?>
    <ul class="plain small">
      <?php foreach (array_slice($cves, 0, 40) as $c): ?>
        <li class="link-row"><span class="code"><?= e($c['cve']) ?></span>
          <span><?= $c['kev_name'] ? '<span class="chip chip-kev" title="Saldırganların şu anda kullandığı bilinen açık (CISA KEV listesi)">Saldırıda kullanılıyor</span> ' : '' ?><?= $c['epss'] !== null ? 'olasılık %' . e(number_format((float) $c['epss'] * 100, 1)) : '' ?></span></li>
      <?php endforeach; ?>
    </ul>
    <?php endif; ?>
  </section>
</div>

<section class="card">
  <h2>Etkilenen varlıklar</h2>
  <div class="table-wrap">
    <table class="list compact">
      <thead><tr><th>Varlık</th><th>Port</th><th>Öncelik</th><th>İlk görülme</th><th>Son tarih</th><th>Sorumlu</th><th>Durum</th></tr></thead>
      <tbody>
      <?php foreach ($rows as $r): ?>
        <tr class="<?= $r['days_left'] !== null && $r['days_left'] < 0 ? 'row-crit' : '' ?>">
          <td><a href="/findings/<?= (int) $r['id'] ?>"><?= e($r['hostname'] ?: $r['ip']) ?></a> <span class="muted small"><?= e($r['hostname'] ? $r['ip'] : '') ?></span>
            <?= $r['exposure'] !== 'internal' ? ' <span class="chip">' . e(Gedik::EXPOSURES[$r['exposure']]) . '</span>' : '' ?></td>
          <td class="small nowrap"><?= $r['port'] ? (int) $r['port'] . '/' . e($r['protocol']) : '—' ?></td>
          <td><?= tier_badge($r['tier'], $r['priority']) ?></td>
          <td class="small nowrap"><?= e(fmt_date($r['first_seen'])) ?></td>
          <td class="small nowrap"><?= $r['active'] ? due_cell($r['due_date'], $r['days_left']) : '—' ?></td>
          <td class="small"><?= e($r['assignee_name'] ?? '—') ?></td>
          <td><?= status_badge('finding', $r['status']) ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  </div>
</section>
