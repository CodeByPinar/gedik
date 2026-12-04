<?php
use Gedik\Gedik;
$tabs = ['open' => 'Bekleyen ve geçerli', 'pending' => 'Onay bekleyen', 'approved' => 'Onaylı', 'expired' => 'Süresi dolan', 'rejected' => 'Reddedilen', 'revoked' => 'Geri alınan', 'all' => 'Tümü'];
?>
<div class="page-head">
  <div>
    <h1>İstisnalar</h1>
    <p class="muted">Kapatılamayan açıklar için risk kabulü, tarama aracının yanıldığı durumlar için hatalı tespit kaydı. İsteği açan kişi kendi isteğini onaylayamaz. Risk kabulü süreli verilir; süre dolunca açık yeniden takibe girer.</p>
  </div>
</div>

<nav class="tabs">
  <?php foreach ($tabs as $k => $l): ?><a href="/exceptions<?= $k === 'open' ? '' : '?status=' . $k ?>"<?= $status === $k ? ' class="on"' : '' ?>><?= e($l) ?></a><?php endforeach; ?>
</nav>

<?php if (!$rows): ?>
  <section class="card empty"><p class="muted">Kayıt yok. İstisna, bulgu sayfasından ya da bulgu listesinde toplu seçimle istenir.</p></section>
<?php else: ?>
<div class="table-wrap">
  <table class="list">
    <thead><tr><th>No</th><th>Tür</th><th>Bulgular</th><th>İsteyen</th><th>Karar</th><th>Bitiş</th><th>Durum</th></tr></thead>
    <tbody>
    <?php foreach ($rows as $x): $left = $x['status'] === 'approved' ? days_until($x['expires_on']) : null; ?>
      <tr>
        <td><a class="code" href="/exceptions/<?= e($x['code']) ?>"><?= e($x['code']) ?></a></td>
        <td class="small"><?= e(Gedik::EXCEPTION_KINDS[$x['kind']]) ?></td>
        <td class="small"><b><?= (int) $x['finding_n'] ?></b> · <?= e(mb_strimwidth((string) $x['titles'], 0, 90, '…')) ?></td>
        <td class="small"><?= e($x['requested_by_name']) ?><div class="muted"><?= e(fmt_date($x['requested_at'])) ?></div></td>
        <td class="small"><?= e($x['decided_by_name'] ?? '—') ?><?= $x['decided_at'] ? '<div class="muted">' . e(fmt_date($x['decided_at'])) . '</div>' : '' ?></td>
        <td class="small nowrap"><?= $x['expires_on'] ? e(fmt_date($x['expires_on'])) : '—' ?>
          <?= $left !== null && $left <= (int) setting('warn_days', '7') ? '<div class="warn-text">' . $left . ' gün kaldı</div>' : '' ?></td>
        <td><?= status_badge('exception', $x['status']) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</div>
<?php endif; ?>
