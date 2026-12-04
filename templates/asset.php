<?php
use Gedik\Assets;
use Gedik\Auth;
use Gedik\Gedik;
$tabs = ['active' => 'Açık', 'fixed' => 'Giderildi', 'all' => 'Tümü'];
$open = array_filter($ports, static fn ($p) => $p['state'] === 'open');
?>
<p class="crumbs"><a href="/assets">Varlıklar</a> / <?= e($a['code']) ?></p>
<div class="page-head">
  <div>
    <h1><?= e($a['hostname'] ?: $a['ip']) ?> <?= $a['is_active'] ? '' : '<span class="badge t-low">pasif</span>' ?></h1>
    <p class="muted"><span class="code"><?= e($a['code']) ?></span> · <?= e(Assets::label($a)) ?><?= $a['os'] ? ' · ' . e($a['os']) : '' ?></p>
  </div>
  <div class="actions">
    <a class="btn" href="/reports/asset/<?= e($a['code']) ?>">Rapor</a>
    <?php if (Auth::can('edit')): ?><a class="btn" href="/assets/<?= e($a['code']) ?>/edit">Düzenle</a><?php endif; ?>
  </div>
</div>

<div class="grid-2 wide-left">
  <section class="card">
    <nav class="tabs">
      <?php foreach ($tabs as $k => $l): ?><a href="/assets/<?= e($a['code']) ?><?= $k === 'active' ? '' : '?status=' . $k ?>"<?= $status === $k ? ' class="on"' : '' ?>><?= e($l) ?></a><?php endforeach; ?>
    </nav>
    <?php if (!$findings): ?><p class="muted">Bulgu yok.</p><?php else: ?>
    <div class="table-wrap">
      <table class="list compact">
        <thead><tr><th>Öncelik</th><th>Zafiyet</th><th>Port</th><th>Son tarih</th><th>Durum</th></tr></thead>
        <tbody>
        <?php foreach ($findings as $r): ?>
          <tr class="<?= $r['days_left'] !== null && $r['days_left'] < 0 ? 'row-crit' : '' ?>">
            <td class="nowrap"><?= tier_badge($r['tier'], $r['priority']) ?> <?= sev_badge($r['severity'], $r['cvss3']) ?></td>
            <td><a href="/findings/<?= (int) $r['id'] ?>"><?= e($r['title']) ?></a><?= $r['kev'] ? ' <span class="chip chip-kev" title="Saldırganların şu anda kullandığı bilinen açık (CISA KEV listesi)">Saldırıda kullanılıyor</span>' : '' ?></td>
            <td class="small nowrap"><?= $r['port'] ? (int) $r['port'] . '/' . e($r['protocol']) : '—' ?></td>
            <td class="small nowrap"><?= $r['active'] ? due_cell($r['due_date'], $r['days_left']) : ($r['fixed_at'] ? '<span class="ok-text">' . e(fmt_date($r['fixed_at'])) . '</span>' : '—') ?></td>
            <td><?= status_badge('finding', $r['status']) ?></td>
          </tr>
        <?php endforeach; ?>
        </tbody>
      </table>
    </div>
    <?php endif; ?>
  </section>

  <div class="stack-gap">
    <section class="card">
      <h2>Bilgiler</h2>
      <dl class="kv">
        <dt>Tür</dt><dd><?= e(Gedik::ASSET_TYPES[$a['asset_type']]) ?> · <?= e(Gedik::ENVIRONMENTS[$a['environment']]) ?></dd>
        <dt>Erişim</dt><dd><?= e(Gedik::EXPOSURES[$a['exposure']]) ?></dd>
        <dt>İş için önemi</dt><dd><?= e(Gedik::CRITICALITY[(int) $a['criticality']]) ?></dd>
        <dt>Birim</dt><dd><?= e($a['department_name'] ?? '—') ?></dd>
        <dt>Sahibi</dt><dd><?= e($a['owner_name'] ?? '—') ?></dd>
        <dt>İlk görülme</dt><dd><?= e(fmt_date($a['first_seen'], true)) ?></dd>
        <dt>Son görülme</dt><dd><?= e(fmt_date($a['last_seen'], true)) ?></dd>
        <?php if ($a['notes']): ?><dt>Not</dt><dd class="pre"><?= e($a['notes']) ?></dd><?php endif; ?>
      </dl>
    </section>

    <section class="card">
      <h2>Açık portlar <small class="muted"><?= count($open) ?></small></h2>
      <?php if (!$ports): ?><p class="muted small">Port bilgisi yok. Nmap ya da Nessus taraması içe aktarıldığında dolar.</p><?php else: ?>
      <table class="list compact">
        <thead><tr><th>Port</th><th>Servis</th><th>Son görülme</th></tr></thead>
        <tbody>
        <?php foreach ($ports as $p): $risky = $p['state'] === 'open' && isset(Gedik::RISKY_PORTS[(int) $p['port']]); ?>
          <tr class="<?= $p['state'] === 'closed' ? 'muted' : ($risky && $a['exposure'] !== 'internal' ? 'row-crit' : '') ?>">
            <td class="nowrap"><?= (int) $p['port'] ?>/<?= e($p['protocol']) ?><?= $p['state'] === 'closed' ? ' <span class="small">kapandı</span>' : '' ?></td>
            <td class="small"><?= e($p['service'] ?? '') ?> <span class="muted"><?= e(mb_strimwidth((string) $p['product'], 0, 40, '…')) ?></span>
              <?= $risky ? ' <span class="chip">' . e(Gedik::RISKY_PORTS[(int) $p['port']]) . '</span>' : '' ?></td>
            <td class="small nowrap"><?= e(fmt_date($p['last_seen'])) ?></td>
          </tr>
        <?php endforeach; ?>
        </tbody>
      </table>
      <?php endif; ?>
    </section>

    <section class="card">
      <h2>Taramalar</h2>
      <?php if (!$scans): ?><p class="muted small">Bu varlık hiçbir taramada görülmedi.</p><?php else: ?>
      <ul class="plain small">
        <?php foreach ($scans as $s): ?>
          <li class="link-row"><a href="/scans/<?= e($s['code']) ?>"><span class="code"><?= e($s['code']) ?></span> <?= e($s['name']) ?></a> <span class="muted"><?= e(fmt_date($s['scanned_at'])) ?></span></li>
        <?php endforeach; ?>
      </ul>
      <?php endif; ?>
    </section>
  </div>
</div>
