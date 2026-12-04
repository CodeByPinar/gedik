-- Gedik — varlıklar, taramalar, zafiyet tanımları, bulgular, istisnalar, KEV/EPSS.
-- Kurallar 004_gedik_triggers.sql dosyasında.

SET NAMES utf8mb4;

-- Varlıkların sahibi olan birimler.
CREATE TABLE departments (
    id         INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    name       VARCHAR(120) NOT NULL UNIQUE,
    is_active  TINYINT(1)   NOT NULL DEFAULT 1
) ENGINE=InnoDB;

-- Varlık: taramada görülen ya da elle eklenen sunucu, istemci, ağ cihazı.
-- IP ya da ad ile eşlenir; ikisinden biri zorunlu (CHECK).
CREATE TABLE assets (
    id             INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    code           VARCHAR(16)  NOT NULL UNIQUE,
    hostname       VARCHAR(255) NULL,
    ip             VARCHAR(45)  NULL UNIQUE,
    os             VARCHAR(200) NULL,
    asset_type     ENUM('server','workstation','network','web','database','cloud','other') NOT NULL DEFAULT 'server',
    environment    ENUM('prod','test','dev') NOT NULL DEFAULT 'prod',
    criticality    TINYINT UNSIGNED NOT NULL DEFAULT 3,
    exposure       ENUM('internet','dmz','internal') NOT NULL DEFAULT 'internal',
    department_id  INT UNSIGNED NULL,
    owner_id       INT UNSIGNED NULL,
    notes          TEXT NULL,
    is_active      TINYINT(1)   NOT NULL DEFAULT 1,
    first_seen     DATETIME     NULL,
    last_seen      DATETIME     NULL,
    created_at     DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at     DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    KEY idx_asset_host (hostname),
    CONSTRAINT chk_asset_key CHECK (ip IS NOT NULL OR hostname IS NOT NULL),
    CONSTRAINT chk_asset_crit CHECK (criticality BETWEEN 1 AND 5),
    CONSTRAINT fk_asset_dept FOREIGN KEY (department_id) REFERENCES departments(id),
    CONSTRAINT fk_asset_owner FOREIGN KEY (owner_id) REFERENCES users(id)
) ENGINE=InnoDB;

-- İçe aktarılan tarama dosyası. Aynı dosya (SHA-256) iki kez yüklenemez.
CREATE TABLE scans (
    id             INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    code           VARCHAR(16)  NOT NULL UNIQUE,
    scanner        ENUM('nessus','openvas','nmap','csv') NOT NULL,
    name           VARCHAR(200) NOT NULL,
    file_name      VARCHAR(255) NOT NULL,
    file_sha256    CHAR(64)     NOT NULL UNIQUE,
    file_size      INT UNSIGNED NOT NULL,
    scanned_at     DATETIME     NOT NULL,
    status         ENUM('importing','done') NOT NULL DEFAULT 'importing',
    host_n         INT UNSIGNED NOT NULL DEFAULT 0,
    finding_n      INT UNSIGNED NOT NULL DEFAULT 0,
    info_n         INT UNSIGNED NOT NULL DEFAULT 0,
    new_n          INT UNSIGNED NOT NULL DEFAULT 0,
    reopened_n     INT UNSIGNED NOT NULL DEFAULT 0,
    fixed_n        INT UNSIGNED NOT NULL DEFAULT 0,
    port_new_n     INT UNSIGNED NOT NULL DEFAULT 0,
    notes          TEXT NULL,
    imported_by    INT UNSIGNED NULL,
    imported_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_scan_time (scanned_at),
    CONSTRAINT fk_scan_user FOREIGN KEY (imported_by) REFERENCES users(id)
) ENGINE=InnoDB;

-- Bir taramanın kapsadığı varlıklar. "Giderildi" kararı yalnızca kapsanan
-- varlıklar için verilir: taranmayan varlıktaki bulgu kapanmaz.
CREATE TABLE scan_hosts (
    scan_id   INT UNSIGNED NOT NULL,
    asset_id  INT UNSIGNED NOT NULL,
    PRIMARY KEY (scan_id, asset_id),
    KEY idx_sh_asset (asset_id),
    CONSTRAINT fk_sh_scan FOREIGN KEY (scan_id) REFERENCES scans(id),
    CONSTRAINT fk_sh_asset FOREIGN KEY (asset_id) REFERENCES assets(id)
) ENGINE=InnoDB;

-- Zafiyet tanımı: tarayıcının eklenti / NVT kimliği başına bir satır.
CREATE TABLE vulns (
    id           INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    scanner      ENUM('nessus','openvas','csv') NOT NULL,
    plugin_id    VARCHAR(100) NOT NULL,
    title        VARCHAR(400) NOT NULL,
    severity     ENUM('critical','high','medium','low') NOT NULL,
    cvss3        DECIMAL(3,1) NULL,
    cvss_vector  VARCHAR(200) NULL,
    description  TEXT NULL,
    solution     TEXT NULL,
    refs         TEXT NULL,
    updated_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_vuln (scanner, plugin_id),
    CONSTRAINT chk_cvss CHECK (cvss3 IS NULL OR cvss3 BETWEEN 0 AND 10)
) ENGINE=InnoDB;

CREATE TABLE vuln_cves (
    vuln_id  INT UNSIGNED NOT NULL,
    cve      VARCHAR(20)  NOT NULL,
    PRIMARY KEY (vuln_id, cve),
    KEY idx_vc_cve (cve),
    CONSTRAINT fk_vc_vuln FOREIGN KEY (vuln_id) REFERENCES vulns(id),
    CONSTRAINT chk_cve CHECK (cve REGEXP '^CVE-[0-9]{4}-[0-9]{4,7}$')
) ENGINE=InnoDB;

-- CISA Known Exploited Vulnerabilities kataloğu (dosyadan içe aktarılır).
CREATE TABLE kev (
    cve          VARCHAR(20)  NOT NULL PRIMARY KEY,
    vendor       VARCHAR(200) NOT NULL,
    product      VARCHAR(200) NOT NULL,
    name         VARCHAR(400) NOT NULL,
    date_added   DATE         NOT NULL,
    due_date     DATE         NULL,
    ransomware   TINYINT(1)   NOT NULL DEFAULT 0
) ENGINE=InnoDB;

-- FIRST EPSS: 30 gün içinde istismar olasılığı (0–1).
CREATE TABLE epss (
    cve         VARCHAR(20)  NOT NULL PRIMARY KEY,
    score       DECIMAL(6,5) NOT NULL,
    percentile  DECIMAL(6,5) NOT NULL,
    CONSTRAINT chk_epss CHECK (score BETWEEN 0 AND 1 AND percentile BETWEEN 0 AND 1)
) ENGINE=InnoDB;

CREATE TABLE feed_imports (
    id           INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    feed         ENUM('kev','epss') NOT NULL,
    version      VARCHAR(60)  NULL,
    file_sha256  CHAR(64)     NOT NULL,
    row_n        INT UNSIGNED NOT NULL,
    imported_by  INT UNSIGNED NULL,
    imported_at  DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT fk_feed_user FOREIGN KEY (imported_by) REFERENCES users(id)
) ENGINE=InnoDB;

-- Bulgu: varlık × zafiyet × port. Silinmez; giderilir, yeniden açılır.
CREATE TABLE findings (
    id              INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    asset_id        INT UNSIGNED NOT NULL,
    vuln_id         INT UNSIGNED NOT NULL,
    port            SMALLINT UNSIGNED NOT NULL DEFAULT 0,
    protocol        ENUM('tcp','udp','icmp','other') NOT NULL DEFAULT 'tcp',
    service         VARCHAR(60)  NULL,
    evidence        TEXT NULL,
    status          ENUM('open','in_progress','risk_accepted','false_positive','fixed') NOT NULL DEFAULT 'open',
    first_seen      DATETIME     NOT NULL,
    last_seen       DATETIME     NOT NULL,
    opened_at       DATETIME     NOT NULL,
    first_scan_id   INT UNSIGNED NULL,
    last_scan_id    INT UNSIGNED NULL,
    fixed_at        DATETIME     NULL,
    fixed_scan_id   INT UNSIGNED NULL,
    reopened_n      INT UNSIGNED NOT NULL DEFAULT 0,
    due_date        DATE         NULL,
    assignee_id     INT UNSIGNED NULL,
    ticket_ref      VARCHAR(100) NULL,
    updated_at      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_finding (asset_id, vuln_id, port, protocol),
    KEY idx_f_status (status, due_date),
    KEY idx_f_vuln (vuln_id),
    CONSTRAINT fk_f_asset FOREIGN KEY (asset_id) REFERENCES assets(id),
    CONSTRAINT fk_f_vuln FOREIGN KEY (vuln_id) REFERENCES vulns(id),
    CONSTRAINT fk_f_first FOREIGN KEY (first_scan_id) REFERENCES scans(id),
    CONSTRAINT fk_f_last FOREIGN KEY (last_scan_id) REFERENCES scans(id),
    CONSTRAINT fk_f_fixed FOREIGN KEY (fixed_scan_id) REFERENCES scans(id),
    CONSTRAINT fk_f_assignee FOREIGN KEY (assignee_id) REFERENCES users(id),
    CONSTRAINT chk_f_seen CHECK (last_seen >= first_seen),
    CONSTRAINT chk_f_fixed CHECK ((status = 'fixed') = (fixed_at IS NOT NULL))
) ENGINE=InnoDB;

-- Bulgu zaman çizelgesi (yalnızca eklenebilir).
CREATE TABLE finding_events (
    id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    finding_id  INT UNSIGNED NOT NULL,
    at          DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    user_id     INT UNSIGNED NULL,
    scan_id     INT UNSIGNED NULL,
    kind        ENUM('opened','reopened','fixed','status','assign','note','exception','due') NOT NULL,
    detail      VARCHAR(1000) NULL,
    KEY idx_fe_finding (finding_id, at),
    CONSTRAINT fk_fe_finding FOREIGN KEY (finding_id) REFERENCES findings(id),
    CONSTRAINT fk_fe_user FOREIGN KEY (user_id) REFERENCES users(id),
    CONSTRAINT fk_fe_scan FOREIGN KEY (scan_id) REFERENCES scans(id)
) ENGINE=InnoDB;

-- İstisna: risk kabulü ya da yanlış pozitif. İsteyen ve onaylayan ayrı kişi.
CREATE TABLE exceptions (
    id             INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    code           VARCHAR(16)  NOT NULL UNIQUE,
    kind           ENUM('risk_acceptance','false_positive') NOT NULL,
    reason         TEXT         NOT NULL,
    compensating   TEXT         NULL,
    expires_on     DATE         NULL,
    status         ENUM('pending','approved','rejected','revoked','expired') NOT NULL DEFAULT 'pending',
    requested_by   INT UNSIGNED NOT NULL,
    requested_at   DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
    decided_by     INT UNSIGNED NULL,
    decided_at     DATETIME     NULL,
    decision_note  TEXT         NULL,
    closed_at      DATETIME     NULL,
    KEY idx_ex_status (status, expires_on),
    CONSTRAINT fk_ex_req FOREIGN KEY (requested_by) REFERENCES users(id),
    CONSTRAINT fk_ex_dec FOREIGN KEY (decided_by) REFERENCES users(id),
    CONSTRAINT chk_ex_ra CHECK (kind <> 'risk_acceptance' OR expires_on IS NOT NULL)
) ENGINE=InnoDB;

CREATE TABLE exception_findings (
    exception_id  INT UNSIGNED NOT NULL,
    finding_id    INT UNSIGNED NOT NULL,
    PRIMARY KEY (exception_id, finding_id),
    KEY idx_ef_finding (finding_id),
    CONSTRAINT fk_ef_ex FOREIGN KEY (exception_id) REFERENCES exceptions(id),
    CONSTRAINT fk_ef_f FOREIGN KEY (finding_id) REFERENCES findings(id)
) ENGINE=InnoDB;

-- Nmap ile görülen açık portlar. Sonraki Nmap taramasında görünmeyen port kapanır.
CREATE TABLE asset_ports (
    asset_id      INT UNSIGNED NOT NULL,
    protocol      ENUM('tcp','udp') NOT NULL,
    port          SMALLINT UNSIGNED NOT NULL,
    service       VARCHAR(60)  NULL,
    product       VARCHAR(200) NULL,
    state         ENUM('open','closed') NOT NULL DEFAULT 'open',
    first_seen    DATETIME     NOT NULL,
    last_seen     DATETIME     NOT NULL,
    first_scan_id INT UNSIGNED NULL,
    last_scan_id  INT UNSIGNED NULL,
    PRIMARY KEY (asset_id, protocol, port),
    CONSTRAINT fk_ap_asset FOREIGN KEY (asset_id) REFERENCES assets(id),
    CONSTRAINT fk_ap_first FOREIGN KEY (first_scan_id) REFERENCES scans(id),
    CONSTRAINT fk_ap_last FOREIGN KEY (last_scan_id) REFERENCES scans(id)
) ENGINE=InnoDB;

INSERT INTO departments (name) VALUES ('Bilgi İşlem'), ('Altyapı'), ('Yazılım Geliştirme'), ('Ağ ve Güvenlik');
