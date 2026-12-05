<?php
$cur = setting('org_name');
?>
<div class="page-head"><div><h1>Hoş geldiniz</h1>
  <p class="muted">Yama'yı kurumunuza göre ayarlamak için dört kısa adım. Hepsi sonradan Ayarlar sayfasından değiştirilebilir.</p></div></div>

<form method="post" action="/setup" data-stepper data-extra-steps="İlk tarama">
  <?= csrf_field() ?>
  <fieldset class="step" data-title="Kurum">
    <legend>1. Kurumunuzun adı</legend>
    <label>Kurum adı <input name="org_name" value="<?= e($cur === 'Kurum adı' ? '' : $cur) ?>" maxlength="200" required placeholder="Ör. Örnek Belediyesi"></label>
    <p class="step-help">Raporların başında ve giriş ekranında görünür.</p>
  </fieldset>

  <fieldset class="step" data-title="Süreler">
    <legend>2. Açıklar ne kadar sürede kapatılmalı?</legend>
    <p class="step-help">Her açığa önemine göre bir son tarih verilir. Bu tarih geçerse panelde "süresi geçen" olarak görünür.</p>
    <div class="choice-cards">
      <?php foreach ($presets as $k => $pr): ?>
        <label><input type="radio" name="preset" value="<?= e($k) ?>" data-group-label="Süreler"<?= $k === 'standard' ? ' checked' : '' ?>>
          <b><?= e($pr['label']) ?></b>
          <small>Kritik <?= $pr['days'][0] ?>, yüksek <?= $pr['days'][1] ?>, orta <?= $pr['days'][2] ?>, düşük <?= $pr['days'][3] ?> gün. <?= e($pr['hint']) ?></small></label>
      <?php endforeach; ?>
      <label><input type="radio" name="preset" value="custom" data-group-label="Süreler"><b>Kendim belirleyeceğim</b><small>Kurum politikanızda yazan süreleri girin.</small></label>
    </div>
    <div class="row" data-show-when="preset=custom">
      <label>Kritik (gün) <input type="number" name="sla_critical" min="1" max="90" value="<?= e(setting('sla_critical')) ?>" required></label>
      <label>Yüksek (gün) <input type="number" name="sla_high" min="1" max="180" value="<?= e(setting('sla_high')) ?>" required></label>
      <label>Orta (gün) <input type="number" name="sla_medium" min="1" max="365" value="<?= e(setting('sla_medium')) ?>" required></label>
      <label>Düşük (gün) <input type="number" name="sla_low" min="1" max="730" value="<?= e(setting('sla_low')) ?>" required></label>
    </div>
    <div class="help-box"><p>İnternetten erişilen sistemlerde süre yarıya iner. Saldırganların şu anda kullandığı bilinen açıklarda (CISA KEV listesi) en fazla <?= (int) setting('sla_kev') ?> gün verilir.</p></div>
  </fieldset>

  <fieldset class="step" data-title="Birimler">
    <legend>3. Sistemlerden sorumlu birimler</legend>
    <label>Her satıra bir birim <textarea name="departments" rows="6" data-label="Birimler" placeholder="Bilgi İşlem&#10;Altyapı&#10;Yazılım"><?= e(implode("\n", $depts)) ?></textarea></label>
    <p class="step-help">Panelde açıklar birimlere göre gösterilir. Listede olmayan birim eklenir; mevcut birimler silinmez.</p>
  </fieldset>

  <fieldset class="step" data-title="Güvenlik">
    <legend>4. Giriş güvenliği</legend>
    <label class="check"><input type="checkbox" name="require_2fa" value="1" data-label="İki aşamalı doğrulama" data-on="Zorunlu" data-off="İsteğe bağlı"<?= setting('require_2fa') === '1' ? ' checked' : '' ?>>
      Yönetici ve onaylayıcılar telefon uygulamasıyla ikinci bir kod girsin (önerilir)</label>
    <p class="step-help">Google Authenticator, Microsoft Authenticator gibi uygulamalar kullanılabilir. Her kullanıcı kendi hesabından açar.</p>
  </fieldset>

  <fieldset class="step step-review" data-title="Özet">
    <legend>Kontrol edin</legend>
    <dl data-review></dl>
    <p class="step-help">Kaydettikten sonra ilk tarama dosyanızı yükleme sayfasına geçersiniz.</p>
  </fieldset>

  <div class="btn-row"><button class="btn btn-primary" data-step-submit>Kaydet ve devam et</button></div>
</form>
