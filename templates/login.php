<div class="auth">
  <aside class="auth-hero">
    <div class="brand-line"><span class="brand-mark">G</span> Gedik</div>
    <div>
      <h2>Zafiyet yönetimi</h2>
      <p>Tarama sonuçlarını tek yerde toplar; hangi açığın önce kapatılacağını ve kimin sorumlu olduğunu gösterir.</p>
    </div>
    <ul class="auth-points">
      <li><?= icon('radar') ?><span><b>Tarama içe aktarma</b>Nessus, OpenVAS / Greenbone, Nmap ve CSV. Giderilen bulgu sonraki taramayla doğrulanır.</span></li>
      <li><?= icon('flag') ?><span><b>Önce hangisi?</b>Açığın ciddiyeti, saldırılarda kullanılıp kullanılmadığı ve sistemin önemi birlikte değerlendirilir.</span></li>
      <li><?= icon('clock') ?><span><b>Son tarih ve onay</b>Her açığa önemine göre son tarih verilir. Risk kabulü süreli ve ikinci bir kişinin onayıyla.</span></li>
    </ul>
    <p class="auth-foot"><?= e(setting('org_name')) ?> · Gedik <?= e(GEDIK_VERSION) ?></p>
  </aside>
  <div class="login-card">
    <div class="login-head">
      <div>
        <h1>Giriş yap</h1>
        <p class="muted">Kurum hesabınızla devam edin.</p>
      </div>
    </div>
    <form method="post" action="/login" class="stack">
      <?= csrf_field() ?>
      <label>E-posta <input type="email" name="email" required autocomplete="username" autofocus placeholder="ad.soyad@kurum.com.tr"></label>
      <label>Parola <input type="password" name="password" required autocomplete="current-password"></label>
      <button class="btn btn-primary">Giriş yap</button>
    </form>
  </div>
</div>
