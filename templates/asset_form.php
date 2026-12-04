<?php
use Gedik\Gedik;
$v = static fn (string $k, string $d = '') => (string) ($a[$k] ?? $d);
$action = $a ? '/assets/' . $a['code'] : '/assets';
$exposures = [
    'internet' => ['İnternetten erişilebilir', 'Web sitesi, VPN, e-posta sunucusu gibi dışarıdan ulaşılan sistemler. Açıklar için verilen süre yarıya iner.'],
    'dmz'      => ['DMZ', 'Dış dünyayla iç ağ arasındaki ayrı bölge (ör. ters vekil sunucu).'],
    'internal' => ['Yalnızca iç ağ', 'Kurum içinden erişilen sunucu, bilgisayar ve cihazlar.'],
];
?>
<p class="crumbs"><a href="/assets">Varlıklar</a> / <?= $a ? e($a['code']) : 'Yeni' ?></p>
<div class="page-head"><div><h1><?= $a ? e(($a['hostname'] ?: $a['ip']) . ' bilgilerini düzenle') : 'Yeni varlık' ?></h1>
  <p class="muted">Varlık; sunucu, bilgisayar, ağ cihazı ya da web sitesi gibi taranan her sistemdir. Taramada görülenler kendiliğinden eklenir; burada kime ait olduğunu ve ne kadar önemli olduğunu belirtin.</p></div></div>

<form method="post" action="<?= e($action) ?>" data-stepper>
  <?= csrf_field() ?>
  <fieldset class="step" data-title="Cihaz">
    <legend>1. Hangi sistem?</legend>
    <p class="step-help">Ad ya da IP adresinden en az birini yazın. Taramalar bu bilgiyle eşleştirilir.</p>
    <div class="row">
      <label>Ad <input name="hostname" value="<?= e($v('hostname')) ?>" maxlength="254" placeholder="web01.kurum.local"></label>
      <label>IP adresi <input name="ip" value="<?= e($v('ip')) ?>" maxlength="45" placeholder="10.0.0.10"></label>
    </div>
    <div class="row">
      <label>Türü <select name="asset_type" required><?= options(Gedik::ASSET_TYPES, $v('asset_type', 'server')) ?></select></label>
      <label>İşletim sistemi <input name="os" value="<?= e($v('os')) ?>" maxlength="200" placeholder="Ör. Windows Server 2019"></label>
    </div>
  </fieldset>

  <fieldset class="step" data-title="Erişim ve önem">
    <legend>2. Nereden erişiliyor, ne kadar önemli?</legend>
    <div class="choice-cards">
      <?php foreach ($exposures as $k => [$label, $hint]): ?>
        <label><input type="radio" name="exposure" value="<?= $k ?>" data-group-label="Erişim" required<?= $v('exposure', 'internal') === $k ? ' checked' : '' ?>><b><?= e($label) ?></b><small><?= e($hint) ?></small></label>
      <?php endforeach; ?>
    </div>
    <div class="row">
      <label>İş için önemi <select name="criticality" required><?= options(Gedik::CRITICALITY, $v('criticality', '3')) ?></select></label>
      <label>Ortam <select name="environment" required><?= options(Gedik::ENVIRONMENTS, $v('environment', 'prod')) ?></select></label>
    </div>
    <p class="step-help">Önem: bu sistem durursa ya da verisi sızarsa kurum ne kadar etkilenir? Muhasebe veya müşteri verisi tutan sistemler genelde 4–5, bir test sunucusu 1–2'dir. Önem, açıkların sıralamasını etkiler.</p>
  </fieldset>

  <fieldset class="step" data-title="Sorumlu">
    <legend>3. Kimden sorulur?</legend>
    <div class="row">
      <label>Birim <select name="department_id"><?= options(id_map($depts), $v('department_id'), '—') ?></select></label>
      <label>Sorumlu kişi <select name="owner_id"><?= user_options(id_or_null($v('owner_id'))) ?></select></label>
    </div>
    <label>Not <textarea name="notes" rows="3" maxlength="4000" placeholder="Ör. 2027'de kapatılacak eski sunucu"><?= e($v('notes')) ?></textarea></label>
    <?php if ($a): ?>
      <label class="check"><input type="checkbox" name="is_active" value="1" data-on="Kullanımda" data-off="Kullanım dışı"<?= $a['is_active'] ? ' checked' : '' ?>> Kullanımda (kapatılan sistemleri işaretsiz bırakın; listelerde gizlenir)</label>
    <?php else: ?>
      <input type="hidden" name="is_active" value="1">
    <?php endif; ?>
  </fieldset>

  <fieldset class="step step-review" data-title="Özet">
    <legend>4. Kontrol edin</legend>
    <dl data-review></dl>
  </fieldset>

  <div class="btn-row"><button class="btn btn-primary" data-step-submit>Kaydet</button> <a class="btn btn-ghost" href="<?= $a ? '/assets/' . e($a['code']) : '/assets' ?>">Vazgeç</a></div>
</form>
