-- install.sh tarafından şablon olarak kullanılır (__..__ alanları doldurulur).
--
-- İKİ AYRI HESAP:
--   yama_migrate : şema ve tetikleyici kurar. Yalnızca bin/migrate.php kullanır.
--   yama_app     : uygulamanın kendisi. Yalnızca veri okur/yazar.
--
-- Tarama kayıtlarını, bulgu zaman çizelgesini, istisna kararlarını ve denetim
-- izini koruyan tetikleyicileri uygulama hesabı silemez ya da değiştiremez;
-- uygulama ele geçirilse bile bu kayıtlar sessizce değiştirilemez.

CREATE DATABASE IF NOT EXISTS __DB_NAME__ CHARACTER SET utf8mb4 COLLATE utf8mb4_turkish_ci;

CREATE USER IF NOT EXISTS 'yama_migrate'@'localhost' IDENTIFIED BY '__MIGRATE_PASS__';
GRANT CREATE, ALTER, DROP, INDEX, REFERENCES, TRIGGER, SELECT, INSERT, UPDATE, DELETE
   ON __DB_NAME__.* TO 'yama_migrate'@'localhost';

CREATE USER IF NOT EXISTS 'yama_app'@'localhost' IDENTIFIED BY '__APP_PASS__';
GRANT SELECT, INSERT, UPDATE, DELETE ON __DB_NAME__.* TO 'yama_app'@'localhost';

FLUSH PRIVILEGES;
