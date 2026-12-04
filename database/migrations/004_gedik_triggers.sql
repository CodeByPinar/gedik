-- delimiter //
-- Gedik iş kuralları. Uygulama hesabının TRIGGER yetkisi yoktur; bu kurallar
-- uygulama atlatılsa da geçerlidir.

-- ------------------------------------------------------------------ Taramalar
-- İçe aktarma bitince tarama kaydı donar; tarama silinmez.
CREATE TRIGGER trg_scan_bu BEFORE UPDATE ON scans FOR EACH ROW
BEGIN
    IF OLD.status = 'done' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Tamamlanmış tarama kaydı değiştirilemez.';
    END IF;
    IF NEW.file_sha256 <> OLD.file_sha256 OR NEW.scanned_at <> OLD.scanned_at OR NEW.scanner <> OLD.scanner THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Tarama dosyası ve tarihi değiştirilemez.';
    END IF;
END
//

CREATE TRIGGER trg_scan_bd BEFORE DELETE ON scans FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Tarama kayıtları silinemez.';
END
//

CREATE TRIGGER trg_scan_bi BEFORE INSERT ON scans FOR EACH ROW
BEGIN
    IF NEW.scanned_at > NOW() + INTERVAL 1 DAY THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Tarama tarihi gelecekte olamaz.';
    END IF;
END
//

-- ------------------------------------------------------------------ Bulgular
CREATE TRIGGER trg_finding_bd BEFORE DELETE ON findings FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Bulgular silinemez; giderilir ya da istisna ile kapatılır.';
END
//

CREATE TRIGGER trg_finding_bu BEFORE UPDATE ON findings FOR EACH ROW
BEGIN
    IF NEW.asset_id <> OLD.asset_id OR NEW.vuln_id <> OLD.vuln_id OR NEW.port <> OLD.port OR NEW.protocol <> OLD.protocol THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Bulgunun varlığı, zafiyeti ve portu değiştirilemez.';
    END IF;
    IF NEW.first_seen <> OLD.first_seen OR NOT (NEW.first_scan_id <=> OLD.first_scan_id) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'İlk görülme kaydı değiştirilemez.';
    END IF;

    -- "Giderildi" yalnızca bir taramayla doğrulanır.
    IF NEW.status = 'fixed' AND OLD.status <> 'fixed' AND NEW.fixed_scan_id IS NULL THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Bulgu elle giderildi yapılamaz; giderildiğini yeni bir tarama doğrular.';
    END IF;

    -- Risk kabulü ve yanlış pozitif yalnızca onaylı, süresi dolmamış istisnayla.
    IF NEW.status IN ('risk_accepted','false_positive') AND NEW.status <> OLD.status THEN
        IF NOT EXISTS (
            SELECT 1 FROM exception_findings ef JOIN exceptions x ON x.id = ef.exception_id
             WHERE ef.finding_id = NEW.id AND x.status = 'approved'
               AND x.kind = IF(NEW.status = 'risk_accepted', 'risk_acceptance', 'false_positive')
               AND (x.expires_on IS NULL OR x.expires_on >= CURDATE())
        ) THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Risk kabulü ve yanlış pozitif için onaylanmış bir istisna gerekir.';
        END IF;
    END IF;
END
//

-- ------------------------------------------------------------------ Zaman çizelgesi
CREATE TRIGGER trg_fe_bu BEFORE UPDATE ON finding_events FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Bulgu zaman çizelgesi değiştirilemez.';
END
//

CREATE TRIGGER trg_fe_bd BEFORE DELETE ON finding_events FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Bulgu zaman çizelgesi silinemez.';
END
//

-- ------------------------------------------------------------------ İstisnalar
CREATE TRIGGER trg_ex_bi BEFORE INSERT ON exceptions FOR EACH ROW
BEGIN
    DECLARE maxd INT DEFAULT 365;
    SELECT CAST(v AS UNSIGNED) INTO maxd FROM settings WHERE k = 'exception_max_days';
    IF NEW.status <> 'pending' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'İstisna onay bekleyen olarak açılır.';
    END IF;
    IF CHAR_LENGTH(TRIM(NEW.reason)) < 20 THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'İstisna gerekçesi en az 20 karakter olmalı.';
    END IF;
    IF NEW.expires_on IS NOT NULL AND NEW.expires_on <= CURDATE() THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Bitiş tarihi bugünden sonra olmalı.';
    END IF;
    IF NEW.kind = 'risk_acceptance' AND NEW.expires_on > CURDATE() + INTERVAL maxd DAY THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Risk kabulü en fazla izin verilen süre (ayarlar) kadar olabilir.';
    END IF;
END
//

CREATE TRIGGER trg_ex_bu BEFORE UPDATE ON exceptions FOR EACH ROW
BEGIN
    IF OLD.status IN ('rejected','revoked','expired') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Kapanmış istisna değiştirilemez.';
    END IF;
    IF NEW.kind <> OLD.kind OR NEW.requested_by <> OLD.requested_by OR NEW.requested_at <> OLD.requested_at THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'İstisnanın türü ve isteyen kişi değiştirilemez.';
    END IF;
    IF OLD.status = 'approved' AND (NEW.reason <> OLD.reason OR NOT (NEW.expires_on <=> OLD.expires_on)
        OR NOT (NEW.compensating <=> OLD.compensating) OR NOT (NEW.decided_by <=> OLD.decided_by)) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Onaylanmış istisnanın gerekçesi ve süresi değiştirilemez; yeni istisna açın.';
    END IF;
    IF OLD.status = 'approved' AND NEW.status NOT IN ('approved','revoked','expired') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Onaylanmış istisna yalnızca geri alınabilir ya da süresi dolabilir.';
    END IF;
    IF OLD.status = 'pending' AND NEW.status IN ('revoked','expired') THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Onay bekleyen istisna önce onaylanmalı ya da reddedilmeli.';
    END IF;
    IF OLD.status = 'pending' AND NEW.status IN ('approved','rejected') THEN
        IF NEW.decided_by IS NULL OR NEW.decided_at IS NULL THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Kararı veren kişi ve zaman kaydedilmeli.';
        END IF;
        IF NEW.decided_by = NEW.requested_by THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'İstisnayı isteyen kişi onaylayamaz (görevler ayrılığı).';
        END IF;
        IF NEW.status = 'rejected' AND CHAR_LENGTH(TRIM(COALESCE(NEW.decision_note, ''))) = 0 THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Ret gerekçesi yazılmalı.';
        END IF;
        IF NEW.status = 'approved' AND NEW.expires_on IS NOT NULL AND NEW.expires_on < CURDATE() THEN
            SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Süresi geçmiş istisna onaylanamaz.';
        END IF;
    END IF;
END
//

CREATE TRIGGER trg_ex_bd BEFORE DELETE ON exceptions FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'İstisna kayıtları silinemez.';
END
//

-- Kapsam yalnızca onay beklerken belirlenir.
CREATE TRIGGER trg_ef_bi BEFORE INSERT ON exception_findings FOR EACH ROW
BEGIN
    IF (SELECT status FROM exceptions WHERE id = NEW.exception_id) <> 'pending' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Karar verilmiş istisnaya bulgu eklenemez.';
    END IF;
    IF (SELECT status FROM findings WHERE id = NEW.finding_id) = 'fixed' THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Giderilmiş bulgu için istisna istenemez.';
    END IF;
END
//

CREATE TRIGGER trg_ef_bu BEFORE UPDATE ON exception_findings FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'İstisna kapsamı değiştirilemez.';
END
//

CREATE TRIGGER trg_ef_bd BEFORE DELETE ON exception_findings FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'İstisna kapsamı değiştirilemez.';
END
//

-- ------------------------------------------------------------------ Varlıklar
CREATE TRIGGER trg_asset_bd BEFORE DELETE ON assets FOR EACH ROW
BEGIN
    IF EXISTS (SELECT 1 FROM findings WHERE asset_id = OLD.id) OR EXISTS (SELECT 1 FROM scan_hosts WHERE asset_id = OLD.id) THEN
        SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Taramada görülmüş varlık silinemez; pasif yapın.';
    END IF;
END
//
