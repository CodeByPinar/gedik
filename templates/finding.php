<?php
use Gedik\Auth;
use Gedik\Gedik;
$canEdit = Auth::can('edit') && $f['active'];
?>
<p class="crumbs"><a href="/findings">Bulgular</a> / <a href="/assets/<?= e($f['asset_code']) ?>"><?= e($f['hostname'] ?: $f['ip']) ?></a></p>
<div class="page-head">
  <div>
    <h1><span class="code">#<?= (int) $f['id'] ?></span> <?= e($f['title']) ?></h1>
    <p class="muted"><?= e(Gedik::SCANNERS[$f['scanner']] ?? $f['scanner']) ?> <?= e($f['plugin_id']) ?> · <?= e($f['hostname'] ?: '') ?> <?= e($f['ip'] ?? '') ?><?= $f['port'] ? ' · ' . (int) $f['port'] . '/' . e($f['protocol']) . ($f['service'] ? ' (' . e($f['service']) . ')' : '') : '' ?></p>
  </div>
  <div class="head-badges">
    <?= tier_badge($f['tier'], $f['priority']) ?> <?= sev_badge($f['severity'], $f['cvss3']) ?> <?= status_badge('finding', $f['status']) ?>
    <?= $f['kev'] ? '<span class="chip chip-kev" title="Saldırganların şu anda kullandığı bilinen açık (CISA KEV listesi)">Saldırıda kullanılıyor</span>' : '' ?>
  </div>
</div>

<div class="grid-2 wide-left">
  <div class="stack-gap">
    <section class="card">
      <h2>Zafiyet</h2>
      <dl class="kv">
        <dt>CVSS v3</dt><dd><?= $f['cvss3'] !== null ? '<b>' . e(number_format((float) $f['cvss3'], 1)) . '</b>' : '—' ?> <span class="muted small code"><?= e($v['cvss_vector'] ?? '') ?></span></dd>
        <?php if ($v['description']): ?><dt>Açıklama</dt><dd class="pre"><?= e(mb_strimwidth($v['description'], 0, 3000, '…')) ?></dd><?php endif; ?>
        <?php if ($v['solution']): ?><dt>Çözüm</dt><dd class="pre"><?= e($v['solution']) ?></dd><?php endif; ?>
        <?php if ($v['refs']): ?><dt>Kaynaklar</dt><dd class="small pre"><?= e($v['refs']) ?></dd><?php endif; ?>
      </dl>
      <p class="small"><a href="/vulns/<?= (int) $f['vuln_id'] ?>">Bu zafiyetin tüm varlıklardaki bulguları →</a></p>
    </section>

    <?php if ($cves): ?>
    <section class="card">
      <h2>CVE <small class="muted"><?= count($cves) ?></small></h2>
      <table class="list compact">
        <thead><tr><th>CVE</th><th>Saldırıda kullanılıyor mu?</th><th class="num">Kullanılma olasılığı</th><th class="num">Yüzdelik</th></tr></thead>
        <tbody>
        <?php foreach (array_slice($cves, 0, 40) as $c): ?>
          <tr><td class="code"><?= e($c['cve']) ?></td>
            <td class="small"><?php if ($c['kev_name']): ?><span class="chip chip-kev" title="Saldırganların şu anda kullandığı bilinen açık (CISA KEV listesi)">Saldırıda kullanılıyor</span> <?= e(fmt_date($c['kev_added'])) ?> tarihinde eklendi<?= (int) $c['ransomware'] ? ' · <b>fidye yazılımında kullanıldı</b>' : '' ?><?php else: ?><span class="muted">—</span><?php endif; ?></td>
            <td class="num"><?= $c['epss'] !== null ? e(number_format((float) $c['epss'] * 100, 1)) . '%' : '—' ?></td>
            <td class="num"><?= $c['percentile'] !== null ? e(number_format((float) $c['percentile'] * 100, 0)) . '.' : '—' ?></td></tr>
        <?php endforeach; ?>
        </tbody>
      </table>
      <p class="muted small">Saldırıda kullanılıyor: ABD siber güvenlik ajansı CISA'nın gerçek saldırılarda kullanıldığını doğruladığı açıklar (KEV listesi). Olasılık: açığın önümüzdeki 30 günde saldırıda kullanılma ihtimali (EPSS).</p>
    </section>
    <?php endif; ?>

    <?php if ($f['evidence']): ?>
    <section class="card">
      <h2>Tarayıcı çıktısı</h2>
      <pre class="evidence"><?= e(mb_strimwidth($f['evidence'], 0, 6000, '…')) ?></pre>
    </section>
    <?php endif; ?>

    <section class="card">
      <h2>Zaman çizelgesi</h2>
      <ol class="timeline">
        <?php foreach ($events as $ev): ?>
          <li><span class="muted small"><?= e(fmt_date($ev['at'], true)) ?></span>
            <b><?= e(Gedik::EVENT_KINDS[$ev['kind']]) ?></b>
            <?= $ev['detail'] ? '<span>' . e($ev['detail']) . '</span>' : '' ?>
            <span class="muted small"><?= $ev['scan_code'] ? '<a href="/scans/' . e($ev['scan_code']) . '">' . e($ev['scan_code']) . '</a>' : e($ev['user_name'] ?? '') ?></span></li>
        <?php endforeach; ?>
      </ol>
      <?php if (Auth::can('edit')): ?>
      <form method="post" action="/findings/<?= (int) $f['id'] ?>/note" class="inline-form">
        <?= csrf_field() ?>
        <input name="note" required maxlength="1000" placeholder="Not ekle (ör. yama değişiklik penceresinde uygulanacak)">
        <button class="btn">Ekle</button>
      </form>
      <?php endif; ?>
    </section>
  </div>

  <div class="stack-gap">
    <section class="card <?= $f['days_left'] !== null && $f['days_left'] < 0 ? 'card-warn' : '' ?>">
      <h2>Durum</h2>
      <dl class="kv">
        <dt>Son tarih</dt><dd><?= $f['active'] ? due_cell($f['due_date'], $f['days_left']) : '—' ?></dd>
        <dt>Öncelik</dt><dd><?= tier_badge($f['tier']) ?> <?= (int) $f['priority'] ?>/100</dd>
        <dt>İlk görülme</dt><dd><?= e(fmt_date($f['first_seen'], true)) ?></dd>
        <dt>Son görülme</dt><dd><?= e(fmt_date($f['last_seen'], true)) ?></dd>
        <?php if ($f['fixed_at']): ?><dt>Giderildi</dt><dd class="ok-text"><?= e(fmt_date($f['fixed_at'], true)) ?></dd><?php endif; ?>
        <?php if ((int) $f['reopened_n']): ?><dt>Yeniden açılma</dt><dd class="warn-text"><?= (int) $f['reopened_n'] ?> kez</dd><?php endif; ?>
        <dt>Varlık</dt><dd><a href="/assets/<?= e($f['asset_code']) ?>"><?= e($f['asset_code']) ?></a> · <?= e(Gedik::EXPOSURES[$f['exposure']]) ?> · iş önemi <?= (int) $f['criticality'] ?>/5
          <?= $f['department_name'] ? '<div class="muted small">' . e($f['department_name']) . '</div>' : '' ?></dd>
        <dt>Sorumlu</dt><dd><?= e($f['assignee_name'] ?? '—') ?><?= $f['ticket_ref'] ? ' · <span class="code">' . e($f['ticket_ref']) . '</span>' : '' ?></dd>
      </dl>
      <p class="muted small">Öncelik 100 üzerinden: açığın ciddiyeti (CVSS, en çok 50), saldırıda kullanılıyorsa 20, kullanılma olasılığı en çok 15, internetten erişiliyorsa 10 (DMZ 5), sistemin iş önemi en çok 5. P1: 70 ve üstü.</p>
    </section>

    <?php if ($canEdit): ?>
    <section class="card stack">
      <h2>İşlemler</h2>
      <form method="post" action="/findings/<?= (int) $f['id'] ?>/assign" class="stack">
        <?= csrf_field() ?>
        <div class="row">
          <label>Sorumlu <select name="assignee_id"><?= user_options($f['assignee_id'] !== null ? (int) $f['assignee_id'] : null) ?></select></label>
          <label>İş kaydı <input name="ticket_ref" value="<?= e($f['ticket_ref']) ?>" maxlength="100" placeholder="ITSM-1234"></label>
        </div>
        <button class="btn">Kaydet</button>
      </form>
      <form method="post" action="/findings/<?= (int) $f['id'] ?>/status" class="inline-form">
        <?= csrf_field() ?>
        <?php if ($f['status'] === 'open'): ?>
          <input type="hidden" name="status" value="in_progress"><input name="note" maxlength="500" placeholder="Not (isteğe bağlı)"><button class="btn">Çalışılıyor yap</button>
        <?php else: ?>
          <input type="hidden" name="status" value="open"><input name="note" maxlength="500" placeholder="Not (isteğe bağlı)"><button class="btn">Açık yap</button>
        <?php endif; ?>
      </form>
      <div class="btn-row">
        <a class="btn" href="/exceptions/new?kind=risk_acceptance&amp;ids=<?= (int) $f['id'] ?>">Risk kabulü iste</a>
        <a class="btn" href="/exceptions/new?kind=false_positive&amp;ids=<?= (int) $f['id'] ?>">Hatalı tespit bildir</a>
      </div>
      <p class="muted small">"Giderildi" elle verilmez: açığı kapattıktan sonra varlığı yeniden tarayın; bulgu taramada görünmezse kendiliğinden kapanır.</p>
    </section>
    <?php endif; ?>

    <?php if ($exs): ?>
    <section class="card">
      <h2>İstisnalar</h2>
      <ul class="plain">
        <?php foreach ($exs as $x): ?>
          <li class="link-row"><a href="/exceptions/<?= e($x['code']) ?>"><span class="code"><?= e($x['code']) ?></span> <?= e(Gedik::EXCEPTION_KINDS[$x['kind']]) ?></a> <?= status_badge('exception', $x['status']) ?></li>
        <?php endforeach; ?>
      </ul>
    </section>
    <?php endif; ?>

    <?php if ($others): ?>
    <section class="card">
      <h2>Aynı zafiyet başka varlıklarda <small class="muted"><?= count($others) ?></small></h2>
      <ul class="plain small">
        <?php foreach (array_slice($others, 0, 12) as $o): ?>
          <li class="link-row"><a href="/findings/<?= (int) $o['id'] ?>"><?= e($o['hostname'] ?: $o['ip']) ?><?= $o['port'] ? ' :' . (int) $o['port'] : '' ?></a> <?= status_badge('finding', $o['status']) ?></li>
        <?php endforeach; ?>
      </ul>
    </section>
    <?php endif; ?>
  </div>
</div>
