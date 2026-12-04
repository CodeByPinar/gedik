<?php
use Gedik\Auth;
?>
<div class="page-head"><div><h1>Birimler</h1>
  <p class="muted">Varlıklar birime bağlanır; panel ve raporlar açık bulguları birime göre gösterir.</p></div></div>

<div class="grid-2 wide-left">
  <section class="card">
    <table class="list compact">
      <thead><tr><th>Birim</th><th class="num">Varlık</th><th>Durum</th><?= Auth::can('admin') ? '<th></th>' : '' ?></tr></thead>
      <tbody>
      <?php foreach ($rows as $d): ?>
        <tr class="<?= $d['is_active'] ? '' : 'muted' ?>">
          <td><a href="/findings?department_id=<?= (int) $d['id'] ?>"><?= e($d['name']) ?></a></td>
          <td class="num"><a href="/assets?department_id=<?= (int) $d['id'] ?>"><?= (int) $d['asset_n'] ?></a></td>
          <td class="small"><?= $d['is_active'] ? 'Etkin' : 'Pasif' ?></td>
          <?php if (Auth::can('admin')): ?>
          <td><form method="post" action="/departments/<?= (int) $d['id'] ?>/toggle"><?= csrf_field() ?><button class="btn btn-ghost btn-sm"><?= $d['is_active'] ? 'Pasifleştir' : 'Etkinleştir' ?></button></form></td>
          <?php endif; ?>
        </tr>
      <?php endforeach; ?>
      </tbody>
    </table>
  </section>
  <?php if (Auth::can('admin')): ?>
  <form method="post" action="/departments" class="card stack">
    <?= csrf_field() ?>
    <h2>Yeni birim</h2>
    <label>Ad <input name="name" maxlength="120" required></label>
    <div><button class="btn btn-primary">Ekle</button></div>
  </form>
  <?php endif; ?>
</div>
