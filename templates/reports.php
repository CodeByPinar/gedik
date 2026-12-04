<div class="page-head"><div><h1>Raporlar</h1>
  <p class="muted">Yazdırılabilir raporlar tarayıcıdan PDF olarak kaydedilebilir. CSV dışa aktarımları süzgeçle birlikte alınır.</p></div></div>

<div class="grid-2">
  <section class="card stack">
    <h2>Yönetim özeti</h2>
    <p class="muted small">Açık bulgu dağılımı, zamanında giderme oranı, 12 haftalık eğilim, en riskli varlıklar, birim tablosu, öncelikli 15 bulgu ve yürürlükteki risk kabulleri. Aylık güvenlik toplantısı ve denetim için.</p>
    <div><a class="btn btn-primary" href="/reports/summary">Raporu aç</a></div>
  </section>

  <section class="card stack">
    <h2>Varlık raporu</h2>
    <p class="muted small">Bir varlığın açık bulguları, çözüm adımları ve açık portları. Sistem sahibine ya da yamayı yapacak ekibe verilir. Varlık sayfasındaki "Rapor" düğmesiyle açılır.</p>
    <div><a class="btn" href="/assets">Varlıklara git</a></div>
  </section>

  <section class="card stack">
    <h2>CSV</h2>
    <ul class="plain small">
      <li class="link-row"><a href="/findings.csv">Açık bulgular</a> <span class="muted">öncelik, son tarih, sorumlu</span></li>
      <li class="link-row"><a href="/findings.csv?status=all">Tüm bulgular</a> <span class="muted">giderilenler dahil</span></li>
      <li class="link-row"><a href="/findings.csv?overdue=1">Süresi geçen</a> <span class="muted">süresi geçmiş açık bulgular</span></li>
      <li class="link-row"><a href="/assets.csv">Varlıklar</a> <span class="muted">açık bulgu sayılarıyla</span></li>
    </ul>
  </section>

  <section class="card stack">
    <h2>Birime göre açık bulgular</h2>
    <ul class="plain small">
      <?php foreach ($depts as $d): ?>
        <li class="link-row"><a href="/findings?department_id=<?= (int) $d['id'] ?>"><?= e($d['name']) ?></a> <a class="muted" href="/findings.csv?department_id=<?= (int) $d['id'] ?>">CSV</a></li>
      <?php endforeach; ?>
    </ul>
  </section>
</div>
