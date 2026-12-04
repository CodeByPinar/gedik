<?php
use Gedik\Gedik;
$kinds = [
    'auto'    => ['Bilmiyorum, siz anlayın', 'Dosyanın içine bakılarak türü bulunur. Çoğu durumda bunu seçin.'],
    'nessus'  => ['Nessus', 'Tenable Nessus\'tan "Export → Nessus" ile alınan .nessus dosyası.'],
    'openvas' => ['OpenVAS / Greenbone', 'Greenbone rapor sayfasından XML olarak indirilen dosya.'],
    'nmap'    => ['Nmap', '"nmap -sV -oX dosya.xml" çıktısı. Yalnızca cihazları ve açık portları günceller, açık kaydı açmaz.'],
    'csv'     => ['Excel / CSV', 'Sızma testi raporu ya da başka bir araçtan gelen tablo. Sütunlar aşağıda.'],
];
?>
<p class="crumbs"><a href="/scans">Taramalar</a> / Yeni</p>
<div class="page-head"><div><h1>Tarama sonucu yükle</h1>
  <p class="muted">Tarama aracının ürettiği dosyayı yükleyin. Kaydetmeden önce ne değişeceğini gösteririz; onaylamadan hiçbir şey kaydedilmez.</p></div></div>

<form method="post" action="/scans/check" enctype="multipart/form-data" data-stepper data-extra-steps="Kontrol ve onay" class="stepper-form">
  <?= csrf_field() ?>
  <fieldset class="step" data-title="Dosya">
    <legend>1. Dosyayı seçin</legend>
    <label>Tarama dosyası <input type="file" name="file" required accept=".nessus,.xml,.csv,.txt"></label>
    <p class="step-help">En fazla 50 MB. Sıkıştırılmış (.zip, .gz) dosyayı önce açın.</p>
    <div class="choice-cards" role="radiogroup" aria-label="Dosya türü">
      <?php foreach ($kinds as $k => [$label, $hint]): ?>
        <label><input type="radio" name="scanner" value="<?= $k ?>" data-group-label="Dosya türü"<?= $k === 'auto' ? ' checked' : '' ?>><b><?= e($label) ?></b><small><?= e($hint) ?></small></label>
      <?php endforeach; ?>
    </div>
  </fieldset>

  <fieldset class="step" data-title="Ayrıntılar">
    <legend>2. Tarama hakkında</legend>
    <p class="step-help">Hepsi isteğe bağlı. Boş bırakırsanız tarih dosyadan, ad tarama türünden alınır.</p>
    <label>Bu taramaya bir ad verin <input name="name" maxlength="200" placeholder="Ör. Kasım ayı iç ağ taraması"></label>
    <label>Tarama ne zaman yapıldı? <input type="datetime-local" name="scanned_at"></label>
    <label class="check"><input type="checkbox" name="close_missing" value="1" data-on="Evet" data-off="Hayır"> Excel / CSV dosyası tüm sistemleri kapsıyor: dosyada olmayan açıkları "giderildi" say</label>
    <label>Not <textarea name="notes" rows="2" maxlength="2000" placeholder="Ör. Tarama dış firma tarafından yapıldı"></textarea></label>
    <div class="help-box">
      <p><b>Giderildi nasıl anlaşılır?</b> Nessus ve OpenVAS'ta, bir önceki taramada görülen açık bu taramada aynı cihazda yoksa giderilmiş sayılır. Bu yüzden aynı aracı aynı ayarlarla düzenli çalıştırmak önemlidir.</p>
    </div>
  </fieldset>

  <div class="btn-row"><button class="btn btn-primary" data-step-submit>Kontrol et →</button></div>
</form>

<details class="card">
  <summary>Excel / CSV dosyası nasıl olmalı?</summary>
  <p class="small">İlk satır başlık olmalı. Türkçe ya da İngilizce başlıklar tanınır; ayraç virgül ya da noktalı virgül olabilir.</p>
  <table class="list compact">
    <thead><tr><th>Bilgi</th><th>Kabul edilen başlıklar</th><th></th></tr></thead>
    <tbody>
      <tr><td>Cihaz</td><td><code>IP adresi</code>, <code>ip</code>, <code>Sunucu</code>, <code>host</code></td><td>Zorunlu (biri)</td></tr>
      <tr><td>Açığın adı</td><td><code>Zafiyet</code>, <code>Başlık</code>, <code>title</code>, <code>name</code></td><td>Zorunlu</td></tr>
      <tr><td>Önem</td><td><code>Önem</code> (Kritik / Yüksek / Orta / Düşük) ya da <code>CVSS</code> puanı</td><td>Zorunlu (biri)</td></tr>
      <tr><td>Diğer</td><td><code>Port</code>, <code>Protokol</code>, <code>CVE</code>, <code>Kimlik</code>, <code>Açıklama</code>, <code>Çözüm</code></td><td>İsteğe bağlı</td></tr>
    </tbody>
  </table>
</details>
