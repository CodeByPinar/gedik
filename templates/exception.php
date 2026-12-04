<?php
use Gedik\Auth;
use Gedik\Gedik;
$own = (int) $x['requested_by'] === Auth::id();
?>
<p class="crumbs"><a href="/exceptions">İstisnalar</a> / <?= e($x['code']) ?></p>
<div class="page-head">
  <div>
    <h1><span class="code"><?= e($x['code']) ?></span> <?= e(Gedik::EXCEPTION_KINDS[$x['kind']]) ?></h1>
    <p class="muted"><?= e($x['requested_by_name']) ?> · <?= e(fmt_date($x['requested_at'], true)) ?> · <?= count($rows) ?> bulgu</p>
  </div>
  <div class="head-badges"><?= status_badge('exception', $x['status']) ?></div>
</div>

<div class="grid-2 wide-left">
  <section class="card">
    <h2>Gerekçe</h2>
    <p class="pre"><?= e($x['reason']) ?></p>
    <?php if ($x['compensating']): ?><h3>Telafi edici önlemler</h3><p class="pre"><?= e($x['compensating']) ?></p><?php endif; ?>
  </section>

  <div class="stack-gap">
    <section class="card">
      <h2>Karar</h2>
      <dl class="kv">
        <dt>Bitiş</dt><dd><?= $x['expires_on'] ? e(fmt_date($x['expires_on'])) : 'Süresiz (hatalı tespit)' ?></dd>
        <dt>Karar veren</dt><dd><?= e($x['decided_by_name'] ?? '—') ?><?= $x['decided_at'] ? ' · ' . e(fmt_date($x['decided_at'], true)) : '' ?></dd>
        <?php if ($x['decision_note']): ?><dt>Not</dt><dd class="pre"><?= e($x['decision_note']) ?></dd><?php endif; ?>
        <?php if ($x['closed_at']): ?><dt>Kapandı</dt><dd><?= e(fmt_date($x['closed_at'], true)) ?></dd><?php endif; ?>
      </dl>
    </section>

    <?php if (Auth::can('approve') && $x['status'] === 'pending'): ?>
    <section class="card stack">
      <h2>Onay</h2>
      <?php if ($own): ?>
        <p class="muted small">Bu isteği siz açtınız. Başka bir onaylayıcı karar vermeli.</p>
      <?php else: ?>
      <form method="post" action="/exceptions/<?= e($x['code']) ?>/approve" class="stack">
        <?= csrf_field() ?>
        <label>Not <textarea name="note" rows="2" maxlength="4000"></textarea></label>
        <button class="btn btn-primary">Onayla</button>
      </form>
      <form method="post" action="/exceptions/<?= e($x['code']) ?>/reject" class="stack">
        <?= csrf_field() ?>
        <label>Ret gerekçesi <textarea name="note" rows="2" maxlength="4000" required></textarea></label>
        <button class="btn btn-danger">Reddet</button>
      </form>
      <?php endif; ?>
    </section>
    <?php endif; ?>

    <?php if (Auth::can('approve') && $x['status'] === 'approved'): ?>
    <section class="card stack">
      <h2>Geri al</h2>
      <form method="post" action="/exceptions/<?= e($x['code']) ?>/revoke" class="stack">
        <?= csrf_field() ?>
        <label>Gerekçe <textarea name="note" rows="2" maxlength="4000" required></textarea></label>
        <button class="btn btn-danger">Geri al ve bulguları aç</button>
      </form>
    </section>
    <?php endif; ?>
  </div>
</div>

<section class="card">
  <h2>Bulgular</h2>
  <div class="table-wrap">
    <table class="list compact">
      <thead><tr><th>Öncelik</th><th>Zafiyet</th><th>Varlık</th><th>Port</th><th>Durum</th></tr></thead>
      <tbody>
      <?php foreach ($rows as $r): ?>
        <tr>
          <td class="nowrap"><?= tier_badge($r['tier'], $r['priority']) ?> <?= sev_badge($r['severity'], $r['cvss3']) ?></td>
          <td><a href="/findings/<?= (int) $r['id'] ?>"><?= e($r['title']) ?></a><?= $r['kev'] ? ' <span class="chip chip-kev" title="Saldırganların şu anda kullandığı bilinen açık (CISA KEV listesi)">Saldırıda kullanılıyor</span>' : '' ?></td>
          <td class="small"><a class="code" href="/assets/<?= e($r['asset_code']) ?>"><?= e($r['hostname'] ?: $r['ip']) ?></a></td>
          <td class="small nowrap"><?= $r['port'] ? (int) $r['port'] . '/' . e($r['protocol']) : '—' ?></td>
          <td><?= status_badge('finding', $r['status']) ?></td>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  </div>
</section>
