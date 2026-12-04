<?php
use Gedik\Auth;
use Gedik\Gedik;
$list = static function (array $rows, string $empty): void {
    if (!$rows) {
        echo '<p class="muted small">' . e($empty) . '</p>';
        return;
    }
    echo '<table class="list compact"><tbody>';
    foreach (array_slice($rows, 0, 100) as $r) {
        echo '<tr><td class="nowrap">' . sev_badge($r['severity'], $r['cvss3']) . '</td>'
            . '<td><a href="/findings/' . (int) $r['id'] . '">' . e($r['title']) . '</a>' . ($r['kev'] ? ' <span class="chip chip-kev" title="Saldırganların şu anda kullandığı bilinen açık (CISA KEV listesi)">Saldırıda kullanılıyor</span>' : '') . '</td>'
            . '<td class="small"><a class="code" href="/assets/' . e($r['asset_code']) . '">' . e($r['hostname'] ?: $r['ip']) . '</a>' . ($r['port'] ? ' :' . (int) $r['port'] : '') . '</td>'
            . '<td>' . status_badge('finding', $r['status']) . '</td></tr>';
    }
    echo '</tbody></table>';
    if (count($rows) > 100) {
        echo '<p class="muted small">İlk 100 gösteriliyor.</p>';
    }
};
?>
<p class="crumbs"><a href="/scans">Taramalar</a> / <?= e($s['code']) ?></p>
<div class="page-head">
  <div>
    <h1><span class="code"><?= e($s['code']) ?></span> <?= e($s['name']) ?></h1>
    <p class="muted"><?= e(Gedik::SCANNERS[$s['scanner']]) ?> · <?= e(fmt_date($s['scanned_at'], true)) ?> · <?= e($s['file_name']) ?> (<?= e(number_format($s['file_size'] / 1024, 0, ',', '.')) ?> KB)</p>
  </div>
  <?php if ($stored && Auth::can('edit')): ?><div class="actions"><a class="btn" href="/scans/<?= e($s['code']) ?>/file">Ham dosya</a></div><?php endif; ?>
</div>

<section class="kpis five">
  <div class="kpi"><span class="kpi-label">Varlık</span><span class="kpi-value"><?= (int) $s['host_n'] ?></span><span class="kpi-note"><?= (int) $s['port_new_n'] ?> yeni açık port</span></div>
  <div class="kpi"><span class="kpi-label">Bulgu</span><span class="kpi-value"><?= (int) $s['finding_n'] ?></span><span class="kpi-note"><?= (int) $s['info_n'] ?> bilgi düzeyi atlandı</span></div>
  <div class="kpi <?= $s['new_n'] ? 'kpi-warn' : '' ?>"><span class="kpi-label">Yeni</span><span class="kpi-value"><?= (int) $s['new_n'] ?></span><span class="kpi-note">ilk kez görülen</span></div>
  <div class="kpi <?= $s['reopened_n'] ? 'kpi-crit' : '' ?>"><span class="kpi-label">Yeniden açılan</span><span class="kpi-value"><?= (int) $s['reopened_n'] ?></span><span class="kpi-note">giderilmişti, yine görüldü</span></div>
  <div class="kpi"><span class="kpi-label">Giderilen</span><span class="kpi-value"><?= (int) $s['fixed_n'] ?></span><span class="kpi-note">bu taramada görülmedi</span></div>
</section>

<?php if ($s['scanner'] === 'nmap'): ?><p class="muted small">Nmap taraması bulgu açmaz ve kapatmaz; yalnızca varlık ve port bilgisini günceller.</p><?php endif; ?>
<?php if ($s['notes']): ?><section class="card"><p class="pre"><?= e($s['notes']) ?></p></section><?php endif; ?>

<div class="grid-2">
  <section class="card"><h2>Yeni bulgular</h2><?php $list($new, 'Yeni bulgu yok.'); ?></section>
  <section class="card"><h2>Giderilenler</h2><?php $list($fixed, 'Bu taramayla giderilen bulgu yok.'); ?></section>
</div>
<?php if ($reopened): ?>
<section class="card card-warn"><h2>Yeniden açılanlar</h2><?php $list($reopened, ''); ?></section>
<?php endif; ?>

<section class="card">
  <h2>Varlıklar</h2>
  <div class="table-wrap">
    <table class="list compact">
      <thead><tr><th>Varlık</th><th>Erişim</th><th class="num">Açık bulgu</th><th class="num">Bu taramada yeni</th><th class="num">Bu taramada giderilen</th></tr></thead>
      <tbody>
      <?php foreach ($hosts as $h): ?>
        <tr><td><a href="/assets/<?= e($h['code']) ?>"><?= e($h['hostname'] ?: $h['ip']) ?></a> <span class="small muted"><?= e($h['hostname'] ? $h['ip'] : '') ?></span></td>
          <td class="small"><?= e(Gedik::EXPOSURES[$h['exposure']]) ?></td>
          <td class="num"><?= (int) $h['active_n'] ?></td><td class="num"><?= (int) $h['new_n'] ?: '—' ?></td><td class="num"><?= (int) $h['fixed_n'] ?: '—' ?></td></tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  </div>
  <p class="muted small">SHA-256: <span class="code"><?= e($s['file_sha256']) ?></span> · <?= e($s['imported_by_name'] ?? 'sistem') ?> tarafından <?= e(fmt_date($s['imported_at'], true)) ?> tarihinde aktarıldı.</p>
</section>
