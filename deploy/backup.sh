#!/usr/bin/env bash
# Gedik gece yedeği: veritabanı dökümü ve ham tarama dosyaları. 14 gün saklanır.
# Geri yükleme: README > Yedekten geri dönüş.
set -euo pipefail

BACKUP_DIR=/var/backups/gedik
KEEP_DAYS=14
STAMP="$(date +%Y%m%d-%H%M%S)"
TARGET="$BACKUP_DIR/$STAMP"

umask 077
mkdir -p "$TARGET"

# --single-transaction: InnoDB için kilitsiz tutarlı döküm. --triggers: koruma kuralları da yedeklensin.
mariadb-dump --single-transaction --routines --triggers --default-character-set=utf8mb4 gedik \
  | gzip -9 > "$TARGET/gedik.sql.gz"

# Ham tarama dosyaları zaten sıkıştırılmış; yalnızca paketlenir.
if [[ -d /var/lib/gedik/scans ]]; then
  tar -C /var/lib/gedik --exclude=scans/pending -cf "$TARGET/scans.tar" scans
fi

( cd "$TARGET" && sha256sum gedik.sql.gz $( [[ -f scans.tar ]] && echo scans.tar ) > SHA256SUMS )

find "$BACKUP_DIR" -mindepth 1 -maxdepth 1 -type d -mtime +"$KEEP_DAYS" -exec rm -rf {} +
echo "Yedek alındı: $TARGET ($(du -sh "$TARGET" | cut -f1))"
