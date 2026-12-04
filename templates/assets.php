<?php
use Gedik\Auth;
use Gedik\Gedik;
?>
<div class="page-head">
  <div>
    <h1>Varlıklar</h1>
    <p class="muted">Taranan her sistem (sunucu, bilgisayar, ağ cihazı, web sitesi) burada bir varlıktır ve taramadan sonra kendiliğinden eklenir. İnternetten erişilebilen ve iş için önemli sistemlerdeki açıklar listede üste çıkar.</p>
  </div>
  <div class="actions">
    <a class="btn" href="/assets.csv">CSV</a>
    <?php if (Auth::can('edit')): ?><a class="btn btn-primary" href="/assets/new"><?= icon('plus') ?> Yeni varlık</a><?php endif; ?>
  </div>
</div>

<form class="filters" method="get" action="/assets">
  <input type="search" name="q" value="<?= e($f['q']) ?>" placeholder="Kod, ad, IP, işletim sistemi">
  <select name="exposure"><?= options(Gedik::EXPOSURES, $f['exposure'], 'Tüm ağlar') ?></select>
  <select name="asset_type"><?= options(Gedik::ASSET_TYPES, $f['asset_type'], 'Tüm türler') ?></select>
  <select name="department_id"><?= options(id_map($depts), $f['department_id'], 'Tüm birimler') ?></select>
  <label class="check"><input type="checkbox" name="active" value="0"<?= $f['active'] === '0' ? ' checked' : '' ?>> Pasifler dahil</label>
  <button class="btn">Süz</button>
</form>

<?php if (!$rows): ?>
  <section class="card empty"><p class="muted">Varlık yok. Bir tarama içe aktarın ya da elle ekleyin.</p></section>
<?php else: ?>
<div class="table-wrap">
  <table class="list">
    <thead><tr><th>Varlık</th><th>Tür</th><th>Erişim</th><th class="num">İş önemi</th><th>Birim</th><th>Açık bulgular</th><th class="num">Süresi geçen</th><th class="num">Port</th><th>Son görülme</th></tr></thead>
    <tbody>
    <?php foreach ($rows as $a): $stale = $a['last_seen'] && strtotime($a['last_seen']) < strtotime('-30 days'); ?>
      <tr class="<?= $a['is_active'] ? '' : 'muted' ?>">
        <td><a href="/assets/<?= e($a['code']) ?>"><?= e($a['hostname'] ?: $a['ip']) ?></a>
          <div class="small muted"><span class="code"><?= e($a['code']) ?></span> <?= e($a['hostname'] ? $a['ip'] : '') ?> <?= e(mb_strimwidth((string) $a['os'], 0, 40, '…')) ?></div></td>
        <td class="small"><?= e(Gedik::ASSET_TYPES[$a['asset_type']]) ?><div class="muted"><?= e(Gedik::ENVIRONMENTS[$a['environment']]) ?></div></td>
        <td><?= $a['exposure'] === 'internal' ? '<span class="small muted">' . e(Gedik::EXPOSURES['internal']) . '</span>' : '<span class="chip">' . e(Gedik::EXPOSURES[$a['exposure']]) . '</span>' ?></td>
        <td class="num"><?= (int) $a['criticality'] ?></td>
        <td class="small"><?= e($a['department_name'] ?? '—') ?></td>
        <td class="nowrap"><?= sev_bar(['critical' => (int) $a['crit_n'], 'high' => (int) $a['high_n'], 'medium' => (int) $a['med_n'], 'low' => (int) $a['low_n']]) ?>
          <span class="small"><?= (int) $a['crit_n'] ? '<b class="penalty">' . (int) $a['crit_n'] . ' K</b> ' : '' ?><?= (int) $a['high_n'] ?> Y · <?= (int) $a['med_n'] ?> O · <?= (int) $a['low_n'] ?> D</span></td>
        <td class="num<?= (int) $a['overdue_n'] ? ' penalty' : '' ?>"><?= (int) $a['overdue_n'] ?></td>
        <td class="num"><?= (int) $a['port_n'] ?></td>
        <td class="small nowrap<?= $stale ? ' warn-text' : '' ?>"><?= e(fmt_date($a['last_seen'])) ?></td>
      </tr>
    <?php endforeach; ?>
    </tbody>
  </table>
</div>
<p class="muted small">K: kritik, Y: yüksek, O: orta, D: düşük. Turuncu tarih: 30 günden uzun süredir taramada görülmedi.</p>
<?php endif; ?>
