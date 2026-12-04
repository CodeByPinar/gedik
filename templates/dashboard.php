<?php
use Gedik\Auth;
use Gedik\Gedik;
$sevCounts = ['critical' => $s['critical_n'], 'high' => $s['high_n'], 'medium' => $s['medium_n'], 'low' => $s['low_n']];
$maxDept = max(1, ...array_map(static fn ($d) => (int) $d['n'], $depts ?: [['n' => 1]]));
?>
<div class="page-head">
  <div>
    <h1>Panel</h1>
    <p class="muted"><?= e(setting('org_name')) ?> · <?= (int) $s['assets_n'] ?> varlık<?= $s['last_scan'] ? ' · son tarama ' . e(fmt_date($s['last_scan']['scanned_at'], true)) : ' · henüz tarama yok' ?></p>
  </div>
  <?php if (Auth::can('edit')): ?>
  <div class="actions">
    <a class="btn" href="/findings.csv">CSV</a>
    <a class="btn btn-primary" href="/scans/new"><?= icon('upload') ?> Tarama içe aktar</a>
  </div>
  <?php endif; ?>
</div>

<?php if (Auth::can('admin') && setting('setup_done', '1') !== '1'): ?>
<section class="card setup-banner">
  <div><h2>Kurulumu tamamlayın</h2><p class="muted small">Kurum adı, açıkların kapatılma süreleri ve birimler. Dört adım, iki dakika.</p></div>
  <a class="btn btn-primary" href="/setup">Başla →</a>
</section>
<?php endif; ?>

<?php if (!$s['last_scan']): ?>
<section class="card">
  <h2>Nasıl başlanır?</h2>
  <ol class="start-steps">
    <li><b>Tarama yapın.</b> Nessus, OpenVAS ya da Nmap ile sistemlerinizi tarayın; sonucu dosya olarak indirin.</li>
    <li><b>Dosyayı yükleyin.</b> <a href="/scans/new">Tarama sonucu yükle</a> sayfasında dosyayı seçin. Kaydetmeden önce ne değişeceğini görürsünüz.</li>
    <li><b>Sorumlu atayın.</b> Açıklar önceliğe göre sıralanır. En üsttekilerden başlayıp her birine bir sorumlu atayın.</li>
    <li><b>Tekrar tarayın.</b> Düzeltilen açıklar bir sonraki taramada görünmezse kendiliğinden "giderildi" olur.</li>
  </ol>
</section>
<?php endif; ?>

<section class="kpis five">
  <a class="kpi <?= $s['critical_n'] ? 'kpi-crit' : '' ?>" href="/findings?severity=critical"><span class="kpi-label">Kritik</span><span class="kpi-value"><?= (int) $s['critical_n'] ?></span>
    <span class="kpi-note"><?= (int) $s['high_n'] ?> yüksek · <?= (int) $s['active_n'] ?> açık bulgu</span></a>
  <a class="kpi <?= $s['overdue_n'] ? 'kpi-crit' : ($s['soon_n'] ? 'kpi-warn' : '') ?>" href="/findings?overdue=1"><span class="kpi-label">Süresi geçen</span><span class="kpi-value"><?= (int) $s['overdue_n'] ?></span>
    <span class="kpi-note"><?= (int) $s['soon_n'] ?> bulgunun süresi <?= (int) setting('warn_days', '7') ?> gün içinde doluyor</span></a>
  <a class="kpi <?= $s['kev_n'] ? 'kpi-warn' : '' ?>" href="/findings?kev=1"><span class="kpi-label">Saldırıda kullanılan açıklar</span><span class="kpi-value"><?= (int) $s['kev_n'] ?></span>
    <span class="kpi-note">Saldırganların şu anda kullandığı açıklar (CISA)</span></a>
  <a class="kpi" href="/findings?status=fixed"><span class="kpi-label">Son 30 günde giderilen</span><span class="kpi-value"><?= (int) $s['fixed30_n'] ?></span>
    <span class="kpi-note"><?= (int) $s['new30_n'] ?> yeni açık bulgu</span></a>
  <a class="kpi <?= $s['pending_ex_n'] ? 'kpi-warn' : '' ?>" href="/exceptions"><span class="kpi-label">Risk kabulü</span><span class="kpi-value"><?= (int) $s['accepted_n'] ?></span>
    <span class="kpi-note"><?= (int) $s['pending_ex_n'] ?> istisna onay bekliyor</span></a>
</section>

<div class="grid-2 wide-left">
  <section class="card">
    <div class="section-head"><h2>Açık bulgular <small class="muted">son 12 hafta, hafta sonu itibarıyla</small></h2></div>
    <?= trend_svg($trend) ?>
    <div class="legend sev-legend">
      <?php foreach (Gedik::SEVERITIES as $k => $l): ?><span><i class="s-<?= $k ?>"></i><?= e($l) ?> <b><?= (int) $sevCounts[$k] ?></b></span><?php endforeach; ?>
    </div>
  </section>

  <section class="card">
    <div class="section-head"><h2>Zamanında giderme <small class="muted">son 90 gün</small></h2></div>
    <div class="score">
      <?= gauge_svg($s['sla_pct'] ?? 0, $s['sla_pct'] === null ? 'veri yok' : '% süresinde') ?>
      <div class="score-parts">
        <p class="muted small"><?= (int) $s['sla_n'] ?> bulgu giderildi. Ortalama giderme süresi:</p>
        <?php foreach (Gedik::SEVERITIES as $k => $l): $b = $s['sla_by'][$k] ?? null; ?>
          <div class="score-part">
            <span><?= sev_badge($k) ?></span>
            <?= pct_bar($b['ontime_pct'] ?? 0) ?>
            <span class="num"><?= $b ? $b['mttr'] . ' gün' : '—' ?></span>
          </div>
        <?php endforeach; ?>
      </div>
    </div>
    <p class="muted small">Çubuk: süresinde giderilenlerin oranı. Süre bulgunun açıldığı (ya da yeniden açıldığı) günden, giderildiğini doğrulayan taramaya kadar sayılır.</p>
  </section>
</div>

<section class="card">
  <div class="section-head"><h2>Önce bunlar <small class="muted">en yüksek öncelikli açık bulgular</small></h2><a class="small" href="/findings">Tümü →</a></div>
  <?php if (!$urgent): ?>
    <p class="ok-note">Açık bulgu yok.</p>
  <?php else: ?>
  <div class="table-wrap">
    <table class="list compact">
      <thead><tr><th>Öncelik</th><th>Zafiyet</th><th>Varlık</th><th>Son tarih</th><th>Sorumlu</th></tr></thead>
      <tbody>
      <?php foreach ($urgent as $f): ?>
        <tr class="<?= $f['days_left'] !== null && $f['days_left'] < 0 ? 'row-crit' : '' ?>">
          <td class="nowrap"><?= tier_badge($f['tier'], $f['priority']) ?> <?= sev_badge($f['severity'], $f['cvss3']) ?></td>
          <td><a href="/findings/<?= (int) $f['id'] ?>"><?= e($f['title']) ?></a>
            <?= $f['kev'] ? ' <span class="chip chip-kev" title="Saldırganların şu anda kullandığı bilinen açık (CISA KEV listesi)">Saldırıda kullanılıyor</span>' : '' ?></td>
          <td class="small"><a class="code" href="/assets/<?= e($f['asset_code']) ?>"><?= e($f['hostname'] ?: $f['ip']) ?></a>
            <?= $f['exposure'] === 'internet' ? ' <span class="chip">internet</span>' : '' ?></td>
          <td class="small nowrap"><?= due_cell($f['due_date'], $f['days_left']) ?></td>
          <td class="small"><?= e($f['assignee_name'] ?? '—') ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  </div>
  <?php endif; ?>
</section>

<div class="grid-2">
  <section class="card">
    <div class="section-head"><h2>En riskli varlıklar</h2><a class="small" href="/assets">Tümü →</a></div>
    <?php if (!$top): ?><p class="muted">Açık bulgusu olan varlık yok.</p><?php else: $maxTop = max(1, $top[0]['score']); ?>
    <div class="mini-bars">
      <?php foreach ($top as $t): ?>
        <div><span><a href="/assets/<?= e($t['code']) ?>"><?= e($t['label']) ?></a><?= $t['exposure'] === 'internet' ? ' <span class="chip">internet</span>' : '' ?></span>
          <?= pct_bar((int) round(100 * $t['score'] / $maxTop)) ?><span class="num" title="<?= (int) $t['p1'] ?> P1"><?= (int) $t['n'] ?></span></div>
      <?php endforeach; ?>
    </div>
    <p class="muted small">Çubuk: açık bulguların öncelik puanı toplamı. Sayı: açık bulgu.</p>
    <?php endif; ?>
  </section>

  <section class="card">
    <div class="section-head"><h2>En yaygın zafiyetler</h2></div>
    <?php if (!$vulns): ?><p class="muted">Açık bulgu yok.</p><?php else: ?>
    <ul class="plain">
      <?php foreach ($vulns as $v): ?>
        <li class="link-row"><a href="/vulns/<?= (int) $v['id'] ?>"><?= sev_badge($v['severity']) ?> <?= e($v['title']) ?><?= (int) $v['kev'] ? ' <span class="chip chip-kev" title="Saldırganların şu anda kullandığı bilinen açık (CISA KEV listesi)">Saldırıda kullanılıyor</span>' : '' ?></a>
          <b><?= (int) $v['asset_n'] ?> varlık</b></li>
      <?php endforeach; ?>
    </ul>
    <?php endif; ?>
  </section>
</div>

<div class="grid-2">
  <section class="card">
    <h2>Birimlere göre açık bulgular</h2>
    <?php if (!$depts): ?><p class="muted">Açık bulgu yok.</p><?php else: ?>
    <table class="list compact">
      <thead><tr><th>Birim</th><th class="num">Açık</th><th class="num">Kritik + yüksek</th><th class="num">Süresi geçen</th></tr></thead>
      <tbody>
      <?php foreach ($depts as $d): ?>
        <tr><td><?= e($d['name']) ?></td><td class="num"><?= (int) $d['n'] ?></td><td class="num"><?= (int) $d['ch_n'] ?></td>
          <td class="num<?= (int) $d['overdue_n'] ? ' penalty' : '' ?>"><?= (int) $d['overdue_n'] ?></td></tr>
      <?php endforeach; ?>
      </tbody>
    </table>
    <?php endif; ?>
  </section>

  <section class="card <?= $risky || $expiring || $s['stale_n'] ? 'card-warn' : '' ?>">
    <h2>Dikkat</h2>
    <ul class="issue-list small">
      <?php foreach ($risky as $r): ?>
        <li><span class="badge t-crit"><?= e(Gedik::EXPOSURES[$r['exposure']]) ?></span>
          <span><a href="/assets/<?= e($r['code']) ?>"><?= e($r['hostname'] ?: $r['ip']) ?></a> üzerinde <?= e(Gedik::RISKY_PORTS[(int) $r['port']]) ?> açık (<?= (int) $r['port'] ?>/<?= e($r['protocol']) ?>)</span></li>
      <?php endforeach; ?>
      <?php foreach ($expiring as $x): ?>
        <li><span class="badge t-part">İstisna</span> <span><a href="/exceptions/<?= e($x['code']) ?>"><?= e($x['code']) ?></a> <?= e(fmt_date($x['expires_on'])) ?> tarihinde bitiyor; bulgular yeniden açılacak.</span></li>
      <?php endforeach; ?>
      <?php if ($s['stale_n']): ?>
        <li><span class="badge t-low">Kapsam</span> <span><a href="/assets"><?= (int) $s['stale_n'] ?> varlık</a> 30 günden uzun süredir hiçbir taramada görülmedi.</span></li>
      <?php endif; ?>
      <?php if ($s['unassigned_n']): ?>
        <li><span class="badge t-low">Atama</span> <span><a href="/findings?assignee=none"><?= (int) $s['unassigned_n'] ?> açık bulgunun</a> sorumlusu yok.</span></li>
      <?php endif; ?>
    </ul>
    <?php if (!$risky && !$expiring && !$s['stale_n'] && !$s['unassigned_n']): ?><p class="ok-note">Dikkat gerektiren bir şey yok.</p><?php endif; ?>
  </section>
</div>
