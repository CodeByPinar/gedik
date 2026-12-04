<?php
use Gedik\Auth;
use Gedik\Feeds;
?>
<div class="page-head">
  <div>
    <h1>Tehdit bilgisi</h1>
    <p class="muted">Öncelik hesabında kullanılan iki dış kaynak. Sunucunun internete çıkması gerekmez: dosyayı indirip buradan yükleyin. Her yükleme önceki veriyi değiştirir ve açık bulguların son tarihini yeniden hesaplar.</p>
  </div>
</div>

<div class="grid-2">
  <?php foreach (Feeds::SOURCES as $k => [$name, $url, $file]): $l = $latest[$k]; ?>
  <section class="card stack">
    <h2><?= e($name) ?></h2>
    <dl class="kv small">
      <dt>Kayıt</dt><dd><b><?= number_format($k === 'kev' ? $kev_n : $epss_n, 0, ',', '.') ?></b></dd>
      <dt>Son yükleme</dt><dd><?= $l ? e(fmt_date($l['imported_at'], true)) . ' · ' . e($l['user_name'] ?? 'sistem') . ($l['version'] ? ' · sürüm ' . e($l['version']) : '') : '<span class="warn-text">Hiç yüklenmedi</span>' ?></dd>
      <dt>Kaynak</dt><dd><span class="code"><?= e($url) ?></span></dd>
      <dt>Dosya</dt><dd><span class="code"><?= e($file) ?></span></dd>
    </dl>
    <p class="muted small"><?= $k === 'kev'
        ? 'CISA\'nın gerçek saldırılarda istismar edildiğini doğruladığı açıklar. Bu listedeki açıklar üste çıkar ve en fazla ' . (int) setting('sla_kev') . ' gün süre verilir.'
        : 'Bir açığın önümüzdeki 30 günde saldırıda kullanılma olasılığı. Olasılığı yüksek açıklar listede üste çıkar. Dosya her gün yayımlanır; haftada bir yüklemek yeterli.' ?></p>
    <?php if (Auth::can('edit')): ?>
    <form method="post" action="/feeds/<?= $k ?>" enctype="multipart/form-data" class="inline-form">
      <?= csrf_field() ?>
      <input type="file" name="file" required accept="<?= $k === 'kev' ? '.json' : '.csv,.gz' ?>">
      <button class="btn"><?= icon('upload') ?> Yükle</button>
    </form>
    <?php endif; ?>
  </section>
  <?php endforeach; ?>
</div>

<section class="card">
  <h2>Saldırılarda kullanılan ve sizde de bulunan açıklar <small class="muted"><?= count($matched) ?></small></h2>
  <?php if (!$matched): ?><p class="muted">Açık bulgularınızda saldırılarda kullanıldığı bilinen bir açık yok.</p><?php else: ?>
  <div class="table-wrap">
    <table class="list compact">
      <thead><tr><th>CVE</th><th>Ürün</th><th>Açık</th><th>Eklenme</th><th>CISA son tarihi</th><th class="num">Bulgu</th></tr></thead>
      <tbody>
      <?php foreach ($matched as $k): ?>
        <tr><td class="code"><a href="/findings?q=<?= e(urlencode($k['cve'])) ?>"><?= e($k['cve']) ?></a></td>
          <td class="small"><?= e($k['vendor']) ?> <?= e($k['product']) ?></td>
          <td class="small"><?= e($k['name']) ?><?= (int) $k['ransomware'] ? ' <span class="chip chip-kev">fidye yazılımı</span>' : '' ?></td>
          <td class="small nowrap"><?= e(fmt_date($k['date_added'])) ?></td>
          <td class="small nowrap"><?= e(fmt_date($k['due_date'])) ?></td>
          <td class="num"><?= (int) $k['finding_n'] ?></td></tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  </div>
  <?php endif; ?>
</section>
