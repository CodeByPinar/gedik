<?php
use Gedik\Auth;
use Gedik\Gedik;
?>
<div class="page-head">
  <div>
    <h1>Taramalar</h1>
    <p class="muted">Her içe aktarma bir kayıttır ve sonradan değiştirilemez. Nessus ve OpenVAS taramasında görünmeyen açık bulgular "Giderildi" olur; tarihi daha eski bir tarama yeni bilginin üzerine yazmaz.</p>
  </div>
  <?php if (Auth::can('edit')): ?><div class="actions"><a class="btn btn-primary" href="/scans/new"><?= icon('upload') ?> Tarama içe aktar</a></div><?php endif; ?>
</div>

<?php if (!$rows): ?>
  <section class="card empty"><p class="muted">Henüz tarama yok.</p></section>
<?php else: ?>
<div class="table-wrap">
  <table class="list">
    <thead><tr><th>No</th><th>Ad</th><th>Tarayıcı</th><th>Tarama zamanı</th><th class="num">Varlık</th><th class="num">Bulgu</th><th class="num">Yeni</th><th class="num">Yeniden açılan</th><th class="num">Giderilen</th><th>Aktaran</th></tr></thead>
    <tbody>
    <?php foreach ($rows as $s): ?>
      <tr>
        <td><a class="code" href="/scans/<?= e($s['code']) ?>"><?= e($s['code']) ?></a></td>
        <td><?= e($s['name']) ?><div class="small muted"><?= e($s['file_name']) ?></div></td>
        <td class="small"><?= e(Gedik::SCANNERS[$s['scanner']]) ?></td>
        <td class="small nowrap"><?= e(fmt_date($s['scanned_at'], true)) ?></td>
        <td class="num"><?= (int) $s['host_n'] ?></td>
        <td class="num"><?= (int) $s['finding_n'] ?></td>
        <td class="num"><?= (int) $s['new_n'] ?: '—' ?></td>
        <td class="num<?= (int) $s['reopened_n'] ? ' penalty' : '' ?>"><?= (int) $s['reopened_n'] ?: '—' ?></td>
        <td class="num ok-text"><?= (int) $s['fixed_n'] ?: '—' ?></td>
        <td class="small"><?= e($s['imported_by_name'] ?? 'sistem') ?><div class="muted"><?= e(fmt_date($s['imported_at'])) ?></div></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</div>
<?php endif; ?>
