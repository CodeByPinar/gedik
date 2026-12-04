<?php
$max = (int) setting('exception_max_days', '365');
$default = date('Y-m-d', strtotime('+90 days'));
?>
<p class="crumbs"><a href="/exceptions">İstisnalar</a> / Yeni</p>
<div class="page-head">
  <div>
    <h1>İstisna iste</h1>
    <p class="muted">Bir açığı şimdilik kapatamıyorsanız ya da tarama aracı yanlış tespit yaptıysa buradan bildirin. İstek, sizden farklı bir onaylayıcıya gider.</p>
  </div>
</div>

<form method="post" action="/exceptions" data-stepper>
  <?= csrf_field() ?>

  <fieldset class="step" data-title="Açıklar" data-need-checked="input[name='ids[]']" data-need-message="En az bir açık seçin.">
    <legend>1. Hangi açıklar için?</legend>
    <p class="step-help"><b data-count-of="ids[]"><?= count($rows) ?></b> açık seçili. Aynı gerekçe hepsi için geçerli olmalı.</p>
    <table class="list compact">
      <thead><tr><th class="sel"><span class="sr">Seç</span></th><th>Öncelik</th><th>Açık</th><th>Cihaz</th><th>Durum</th></tr></thead>
      <tbody>
      <?php foreach ($rows as $r): ?>
        <tr>
          <td class="sel"><input type="checkbox" name="ids[]" value="<?= (int) $r['id'] ?>" data-group-label="Seçilen açık"<?= $r['active'] ? ' checked' : ' disabled' ?> aria-label="#<?= (int) $r['id'] ?>"></td>
          <td class="nowrap"><?= tier_badge($r['tier'], $r['priority']) ?> <?= sev_badge($r['severity'], $r['cvss3']) ?></td>
          <td><a href="/findings/<?= (int) $r['id'] ?>"><?= e($r['title']) ?></a></td>
          <td class="small"><?= e($r['hostname'] ?: $r['ip']) ?><?= $r['port'] ? ' :' . (int) $r['port'] : '' ?></td>
          <td><?= status_badge('finding', $r['status']) ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  </fieldset>

  <fieldset class="step" data-title="Tür">
    <legend>2. Ne istiyorsunuz?</legend>
    <div class="choice-cards">
      <label><input type="radio" name="kind" value="risk_acceptance" data-group-label="Tür"<?= $kind !== 'false_positive' ? ' checked' : '' ?>><b>Risk kabulü</b>
        <small>Açık gerçek, ama belli bir tarihe kadar kapatılamıyor. Süre dolunca kayıt yeniden açılır.</small></label>
      <label><input type="radio" name="kind" value="false_positive" data-group-label="Tür"<?= $kind === 'false_positive' ? ' checked' : '' ?>><b>Hatalı tespit</b>
        <small>Tarama aracı yanılmış; bu açık bu cihazda yok (yanlış pozitif). Süre gerekmez.</small></label>
    </div>
  </fieldset>

  <fieldset class="step" data-title="Gerekçe">
    <legend>3. Neden?</legend>
    <label>Gerekçe <textarea name="reason" rows="4" minlength="20" maxlength="4000" required
      placeholder="Ör. Uygulama üreticisi yeni sürümü Mart'ta yayımlayacak; o zamana kadar güncelleme yapılamıyor."></textarea></label>
    <label>Aldığınız önlemler <textarea name="compensating" rows="3" maxlength="4000"
      placeholder="Ör. Port yalnızca yönetim ağına açık, güvenlik duvarında kural var."></textarea></label>
    <div data-show-when="kind=risk_acceptance">
      <label>Ne zamana kadar? <input type="date" name="expires_on" value="<?= e($default) ?>" required
        min="<?= e(date('Y-m-d', strtotime('+1 day'))) ?>" max="<?= e(date('Y-m-d', strtotime("+$max days"))) ?>"></label>
      <p class="step-help">En fazla <?= $max ?> gün. Bu tarihte kabul kendiliğinden biter ve açık yeniden takibe girer.</p>
    </div>
  </fieldset>

  <fieldset class="step step-review" data-title="Özet">
    <legend>4. Kontrol edin</legend>
    <dl data-review></dl>
    <p class="step-help">Gönderdikten sonra istek değiştirilemez. Onaylayıcı kabul eder ya da gerekçesiyle reddeder.</p>
  </fieldset>

  <div class="btn-row"><button class="btn btn-primary" data-step-submit>Onaya gönder</button> <a class="btn btn-ghost" href="/findings">Vazgeç</a></div>
</form>
