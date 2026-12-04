<?php
use Gedik\Gedik;
$sevTotal = array_sum($p['sev']);
?>
<p class="crumbs"><a href="/scans">Taramalar</a> / Yeni</p>
<div class="page-head"><div><h1>Tarama sonucu yükle</h1>
  <p class="muted">Dosya okundu ama henüz kaydedilmedi. Aşağıdaki özeti kontrol edip onaylayın.</p></div></div>

<?= stepper_nav(['Dosya', 'Ayrıntılar', 'Kontrol ve onay'], 2) ?>

<section class="step">
  <h2>3. Kaydedilirse ne olacak?</h2>
  <p class="step-help"><b><?= e($p['file_name']) ?></b> · <?= e(Gedik::SCANNERS[$p['scanner']]) ?> · tarama zamanı <?= e(fmt_date($p['scanned_at'], true)) ?> · "<?= e($p['name']) ?>"</p>

  <?php if ($p['older']): ?>
    <div class="help-box"><p><b>Bu dosya daha eski.</b> Aynı araçla <?= e(fmt_date($p['latest'], true)) ?> tarihli bir tarama zaten var. Eski dosya yeni bilgilerin üzerine yazmaz; yalnızca o güne ait kayıt olarak eklenir.</p></div>
  <?php endif; ?>

  <div class="preview-stats">
    <div><b><?= (int) $p['host_n'] ?></b><span>cihaz taranmış<?= $p['asset_new_n'] ? ', ' . (int) $p['asset_new_n'] . ' tanesi yeni' : '' ?></span></div>
    <div><b><?= (int) $p['new_n'] ?></b><span>yeni açık kaydı açılacak</span></div>
    <div><b class="<?= $p['reopened_n'] ? 'penalty' : '' ?>"><?= (int) $p['reopened_n'] ?></b><span>giderilmiş açık geri gelmiş</span></div>
    <div><b class="<?= $p['fixed_n'] ? 'ok-text' : '' ?>"><?= (int) $p['fixed_n'] ?></b><span>açık giderildi olarak kapanacak</span></div>
    <div><b><?= (int) $p['port_new_n'] ?></b><span>yeni açık port</span></div>
  </div>

  <?php if ($sevTotal): ?>
    <p class="small list-summary">Dosyadaki <?= $sevTotal ?> açık: <?= sev_bar($p['sev']) ?>
      <?php foreach ($p['sev'] as $k => $n): if ($n): ?><span><?= sev_badge($k) ?> <?= (int) $n ?></span><?php endif; endforeach; ?>
      <?= $p['info_n'] ? '<span class="muted">· ' . (int) $p['info_n'] . ' bilgi amaçlı kayıt atlandı</span>' : '' ?></p>
  <?php elseif ($p['scanner'] === 'nmap'): ?>
    <p class="muted small">Nmap dosyası açık kaydı açmaz; yalnızca cihazları ve açık portları günceller.</p>
  <?php endif; ?>

  <?php if (!$p['close_missing'] && $p['scanner'] === 'csv'): ?>
    <p class="muted small">Excel / CSV dosyası olduğu için dosyada olmayan açıklar kapatılmayacak.</p>
  <?php endif; ?>

  <details>
    <summary>Dosyadaki cihazlar (<?= (int) $p['host_n'] ?>)</summary>
    <ul class="plain small">
      <?php foreach ($p['hosts'] as $h): ?><li><?= e($h['hostname'] ?? '') ?> <span class="muted"><?= e($h['ip'] ?? '') ?> <?= e($h['os'] ?? '') ?></span></li><?php endforeach; ?>
    </ul>
  </details>
</section>

<div class="stepper-actions">
  <form method="post" action="/scans/check/<?= e($token) ?>"><?= csrf_field() ?><input type="hidden" name="action" value="cancel"><button class="btn btn-ghost">Vazgeç</button></form>
  <span class="stepper-count muted small">3 / 3</span>
  <form method="post" action="/scans/check/<?= e($token) ?>"><?= csrf_field() ?><input type="hidden" name="action" value="import"><button class="btn btn-primary">Onayla ve kaydet</button></form>
</div>
