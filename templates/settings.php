<div class="page-head"><div><h1>Ayarlar</h1>
  <p class="muted">Giderme süreleri bulgu ilk görüldüğünde (ya da yeniden açıldığında) son tarihi belirler. Süreler değişince açık bulguların son tarihi yeniden hesaplanır ve bulgunun zaman çizelgesine yazılır.</p></div></div>

<form method="post" action="/settings" class="stack">
  <?= csrf_field() ?>
  <section class="card stack">
    <h2>Kurum</h2>
    <label>Kurum adı <input name="org_name" value="<?= e(setting('org_name')) ?>" maxlength="200" required></label>
  </section>

  <section class="card stack">
    <h2>Açıklar ne kadar sürede kapatılmalı?</h2>
    <div class="row">
      <?php foreach (['sla_critical', 'sla_high', 'sla_medium', 'sla_low'] as $k): [$label, $min, $max] = $fields[$k]; ?>
        <label><?= e($label) ?> <input type="number" name="<?= e($k) ?>" min="<?= $min ?>" max="<?= $max ?>" value="<?= e(setting($k)) ?>" required></label>
      <?php endforeach; ?>
    </div>
    <div class="row">
      <?php [$label, $min, $max] = $fields['sla_kev']; ?>
      <label><?= e($label) ?> <input type="number" name="sla_kev" min="<?= $min ?>" max="<?= $max ?>" value="<?= e(setting('sla_kev')) ?>" required></label>
      <?php [$label, $min, $max] = $fields['warn_days']; ?>
      <label><?= e($label) ?> <input type="number" name="warn_days" min="<?= $min ?>" max="<?= $max ?>" value="<?= e(setting('warn_days')) ?>" required></label>
    </div>
    <label class="check"><input type="checkbox" name="sla_internet_halve" value="1"<?= setting('sla_internet_halve', '1') === '1' ? ' checked' : '' ?>>
      İnternete açık varlıkta süre yarıya insin</label>
    <p class="muted small">Örnek: yüksek önemli bir açık iç ağda <?= (int) setting('sla_high') ?> gün, internete açık varlıkta <?= max(1, intdiv((int) setting('sla_high') + 1, 2)) ?> gün içinde giderilmeli. Açık CISA KEV listesindeyse en fazla <?= (int) setting('sla_kev') ?> gün verilir.</p>
  </section>

  <section class="card stack">
    <h2>İstisnalar</h2>
    <?php [$label, $min, $max] = $fields['exception_max_days']; ?>
    <div class="row"><label><?= e($label) ?> <input type="number" name="exception_max_days" min="<?= $min ?>" max="<?= $max ?>" value="<?= e(setting('exception_max_days')) ?>" required></label></div>
    <p class="muted small">Risk kabulü bu süreden uzun verilemez (veritabanı kuralı). Süresi dolan kabulün bulguları yeniden açılır.</p>
  </section>

  <section class="card stack">
    <h2>Güvenlik</h2>
    <label class="check"><input type="checkbox" name="require_2fa" value="1"<?= setting('require_2fa', '0') === '1' ? ' checked' : '' ?>>
      Yönetici ve onaylayıcılar için iki aşamalı doğrulama zorunlu</label>
  </section>

  <div><button class="btn btn-primary">Kaydet</button></div>
</form>
