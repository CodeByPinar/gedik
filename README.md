<div align="center">

# Yama

**Zafiyet yönetimi aracı**

Tarama sonuçlarını içe aktarma · Önceliklendirme · Giderme süreleri · Risk kabulü ve onay

[![CI](https://github.com/CodeByPinar/yama/actions/workflows/ci.yml/badge.svg)](https://github.com/CodeByPinar/yama/actions/workflows/ci.yml) ![Sürüm](https://img.shields.io/badge/s%C3%BCr%C3%BCm-0.1.0-7c3aed) ![PHP](https://img.shields.io/badge/PHP-8.3-777bb4?logo=php&logoColor=white) ![MariaDB](https://img.shields.io/badge/MariaDB-10.11-003545?logo=mariadb&logoColor=white) ![Ubuntu](https://img.shields.io/badge/Ubuntu-24.04_LTS-e95420?logo=ubuntu&logoColor=white) [![Lisans](https://img.shields.io/badge/lisans-MIT-7c3aed)](LICENSE)

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/panel-dark.png">
  <img src="docs/screenshots/panel-light.png" alt="Yama paneli: kritik ve süresi geçen açıklar, haftalık eğilim, zamanında giderme oranı">
</picture>

<sub>Panel: süresi geçen açıklar, son 12 haftanın eğilimi ve önce ele alınması gerekenler. Görüntüler GitHub temanıza göre açık ya da koyu gelir.</sub>

</div>

<br>

Tarama araçlarının (Nessus, OpenVAS / Greenbone, Nmap ya da Excel / CSV) çıktısını tek listede toplar. Her açığa bir sorumlu ve son tarih verir, hangisinin önce kapatılması gerektiğini sıralar. Bir açığın giderildiğini kişinin beyanı değil, sonraki tarama doğrular. Kapatılamayan açıklar için risk kabulü, ikinci bir kişinin onayıyla ve süreli olarak verilir.

PHP 8.3 + MariaDB ile yazıldı. Framework, Composer bağımlılığı ve CDN yok. Ubuntu Server 24.04 üzerinde tek komutla kurulur. Sunucunun internete çıkması gerekmez.

<sub>Proje Aralık 2026'ya kadar **Gedik** adını taşıyordu. Gedik adıyla yapılmış 0.1 kurulumları (`/opt/gedik`, `gedik` veritabanı) yeni ada kendiliğinden taşınmaz; Yama yanına ayrı olarak kurulur.</sub>

> **Kullanım kılavuzu:** [Yama-Kullanim-Kilavuzu.pdf](docs/kilavuz/Yama-Kullanim-Kilavuzu.pdf) (24 sayfa, A4). Roller, tarama yükleme, bulgular, öncelik hesabı, istisna onayı, raporlar, önerilen çalışma düzeni ve sık sorulan sorular. Son kullanıcılar ve yöneticiler için.

## İçindekiler

- [Ne yapar](#ne-yapar)
- [Ekranlar](#ekranlar)
- [Kurulum](#kurulum)
- [Demo](#demo)
- [Yedek ve geri dönüş](#yedek-ve-geri-dönüş)
- [Sorun giderme](#sorun-giderme)
- [Testler](#testler)
- [Güvenlik](#güvenlik)
- [Sınırlar](#sınırlar)

## Ne yapar

| Modül | Kapsam |
|---|---|
| **Tarama yükleme** | Nessus (`.nessus`), OpenVAS / Greenbone (XML), Nmap (`-oX`) ve Excel / CSV. Dosya önce okunur, ne değişeceği gösterilir; onaylanmadan hiçbir şey kaydedilmez. Aynı dosya iki kez yüklenemez. |
| **Bulgular** | Her açık için ilk ve son görülme, son tarih, sorumlu, iş kaydı numarası ve değiştirilemez zaman çizelgesi. Sonraki taramada görülmeyen açık "giderildi" olur, yeniden görülürse yeniden açılır. |
| **Önceliklendirme** | CVSS, CISA KEV listesi (saldırıda kullanılan açıklar), EPSS (saldırıda kullanılma olasılığı), cihazın internete açıklığı ve iş önemiyle 0–100 puan ve P1–P4 kademesi. |
| **Giderme süreleri** | Önem derecesine göre gün sayısı. İnternete açık cihazda süre yarıya iner; saldırıda kullanılan açığa en fazla 7 gün verilir. İlk kurulumda hazır seçeneklerden biri seçilir. |
| **İstisnalar** | Risk kabulü ya da hatalı tespit. Gerekçe zorunlu, risk kabulü süreli; isteyen kişi kendi isteğini onaylayamaz. Süresi dolan istisnanın açıkları kendiliğinden yeniden açılır. |
| **Varlıklar** | Taramadan gelen cihazlar kendiliğinden eklenir. Birim, sorumlu, erişim (internet / DMZ / iç ağ) ve iş önemi elle girilir. Açık portlar Nmap'ten izlenir. |
| **Raporlar** | Yönetim özeti ve cihaz raporu (yazdırılabilir), bulgu ve varlık CSV'si. |
| **Yönetim** | Roller, TOTP ile iki adımlı doğrulama, değiştirilemez denetim izi. |

Kurallar veritabanı tetikleyicilerinde uygulanır. Uygulama katmanı atlatılsa da şunlar yapılamaz:

- Bulguyu silmek ya da elle "giderildi" yapmak (giderildiğini yeni bir tarama doğrular)
- Onaylı bir istisna olmadan bulguyu risk kabulü ya da hatalı tespit olarak kapatmak
- Ayarlardaki en uzun süreden uzun risk kabulü vermek, gerekçesiz istisna açmak
- Onaylanmış istisnanın gerekçesini ya da süresini sonradan değiştirmek
- Tarama kaydını, bulgu zaman çizelgesini ya da denetim izini değiştirmek veya silmek

## Ekranlar

### Tarama yükleme

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/tarama-yukle-dark.png">
  <img src="docs/screenshots/tarama-yukle-light.png" alt="Tarama yükleme, 1. adım: dosya ve tarama aracı seçimi">
</picture>

Üç adım: dosya, ayrıntılar, kontrol ve onay. Dosyanın türü içeriğine bakılarak bulunur; kullanıcının bilmesi gerekmez.

<details>
<summary>Kontrol ve onay adımı</summary>
<br>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/tarama-onay-dark.png">
  <img src="docs/screenshots/tarama-onay-light.png" alt="Kaydetmeden önce özet: kaç cihaz, kaç yeni açık, kaç açık kapanacak">
</picture>

Kaydedilirse kaç yeni açık kaydı açılacağı, kaçının yeniden açılacağı ve kaçının giderildi sayılacağı gösterilir. Aynı araçla daha yeni bir tarama varsa uyarılır. Vazgeçilirse dosya silinir.
</details>

### Bulgular

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/bulgular-dark.png">
  <img src="docs/screenshots/bulgular-light.png" alt="Bulgu listesi: öncelik, son tarih, sorumlu ve durum">
</picture>

Öncelik, önem, durum, birim, sorumlu ve süresi geçenlere göre süzülür. Seçilen bulgulara toplu sorumlu atanır ya da istisna istenir.

<details>
<summary>Bulgu ayrıntısı</summary>
<br>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/bulgu-dark.png">
  <img src="docs/screenshots/bulgu-light.png" alt="Bulgu ayrıntısı: öncelik hesabı, son tarih ve zaman çizelgesi">
</picture>

Önceliğin nasıl hesaplandığı, son tarihin neden o gün olduğu ve bulgunun geçmişi tek sayfada.
</details>

### İstisna isteme

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/istisna-iste-dark.png">
  <img src="docs/screenshots/istisna-iste-light.png" alt="İstisna isteme: açıklar, tür, gerekçe ve özet adımları">
</picture>

Dört adım: açıklar, tür (risk kabulü ya da hatalı tespit), gerekçe, özet. İstek onaylayıcıya gider; onaylanınca bulgular kapanır, süresi dolunca yeniden açılır.

### Varlıklar

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/varliklar-dark.png">
  <img src="docs/screenshots/varliklar-light.png" alt="Varlık listesi: erişim, iş önemi ve açık bulgu sayıları">
</picture>

<details>
<summary>Varlık ayrıntısı ve yeni varlık</summary>
<br>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/varlik-dark.png">
  <img src="docs/screenshots/varlik-light.png" alt="Varlık ayrıntısı: açık bulgular, portlar ve taramalar">
</picture>
<br><br>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/varlik-ekle-dark.png">
  <img src="docs/screenshots/varlik-ekle-light.png" alt="Yeni varlık: cihaz, erişim ve önem, sorumlu, özet adımları">
</picture>
</details>

### İlk kurulum

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/kurulum-dark.png">
  <img src="docs/screenshots/kurulum-light.png" alt="İlk kurulum sihirbazı: kurum, süreler, birimler, güvenlik">
</picture>

Yönetici ilk girişte buraya yönlendirilir: kurum adı, giderme süreleri (Standart, Sıkı, Esnek ya da özel), birimler ve iki adımlı doğrulama. Sonra ilk tarama yükleme sayfası açılır.

### Tehdit bilgisi

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/tehdit-dark.png">
  <img src="docs/screenshots/tehdit-light.png" alt="Tehdit bilgisi: CISA KEV ve EPSS dosyaları ve sizde bulunan saldırıda kullanılan açıklar">
</picture>

CISA KEV ve EPSS dosyaları elle yüklenir; sunucunun internete çıkması gerekmez. Yükleme sonrası açık bulguların önceliği ve son tarihi yeniden hesaplanır.

## Kurulum

Yama tek bir Ubuntu Server 24.04 LTS sunucusuna, tek bir betikle kurulur. Aşağıdaki adımlar boş bir sanal makineden çalışan bir kuruluma kadar her şeyi anlatır. Ubuntu kurulumu dahil yaklaşık 20–30 dakika sürer.

**Adımlar:** [Gereksinimler](#gereksinimler) · [1. Sunucuyu hazırlama](#1-sunucuyu-hazırlama) · [2. Yama'yı kurma](#2-yamayı-kurma) · [3. İlk giriş](#3-i%CC%87lk-giri%C5%9F) · [4. İlk tarama](#4-i%CC%87lk-tarama) · [5. Gerçek TLS sertifikası](#5-gerçek-tls-sertifikası) · [6. Kurulumu doğrulama](#6-kurulumu-doğrulama) · [Güncelleme](#güncelleme) · [Demo](#demo) · [Aynı sunucuda başka site](#aynı-sunucuda-başka-site) · [Sorun giderme](#sorun-giderme)

### Gereksinimler

| | En az | Önerilen |
|---|---|---|
| İşletim sistemi | Ubuntu Server 24.04 LTS (64 bit) | Aynı, güncel yamalarla |
| İşlemci | 1 vCPU | 2 vCPU |
| Bellek | 1 GB | 2 GB |
| Disk | 10 GB | 20 GB + ham tarama dosyaları için yer |
| Ağ | İnternet (yalnızca paket kurulumu için) | Sabit IP ya da DNS kaydı |
| Erişim | `sudo` yetkili bir kullanıcı | SSH anahtarıyla giriş |

Nginx, PHP-FPM 8.3 ve MariaDB yalnızca Ubuntu'nun resmî depolarından kurulur. Ek PPA, Docker, Composer ya da CDN gerekmez. Yama tarama yapmaz; tarama aracınızın ürettiği dosyayı okur.

### 1. Sunucuyu hazırlama

<details open>
<summary><b>a) Sanal makineyi oluşturun</b> (VirtualBox, Hyper-V, VMware ya da Proxmox)</summary>

<br>

1. Ubuntu Server 24.04 LTS ISO'sunu [ubuntu.com/download/server](https://ubuntu.com/download/server) adresinden indirin.
2. Yeni bir sanal makine açın: **Linux / Ubuntu (64-bit)**, 2 vCPU, 2 GB bellek, 20 GB disk.
3. Ağ bağdaştırıcısını seçin:
   - **Köprü (Bridged):** Sunucu yerel ağdan IP alır, aynı ağdaki herkes erişir. Kurum içi kullanım için.
   - **NAT + port yönlendirme:** Sunucuya yalnızca kendi bilgisayarınızdan erişilir. Deneme için.

VirtualBox'ta NAT kullanıyorsanız, makine kapalıyken şu yönlendirmeleri ekleyin (`Yama-Server` yerine makinenizin adını yazın):

```powershell
VBoxManage modifyvm "Yama-Server" --natpf1 "https,tcp,127.0.0.1,8443,,443"
VBoxManage modifyvm "Yama-Server" --natpf1 "ssh,tcp,127.0.0.1,2222,,22"
```

Bu durumda Yama `https://localhost:8443`, SSH `ssh -p 2222 kullanici@127.0.0.1` ile açılır.

</details>

<details open>
<summary><b>b) Ubuntu Server'ı kurun</b></summary>

<br>

Kurulum sihirbazında varsayılanlar uygundur. Yalnızca şunlara dikkat edin:

| Ekran | Seçim |
|---|---|
| Kurulum türü | **Ubuntu Server** (minimized değil) |
| Ağ | DHCP ya da sabit IP; kurum içinde sabit IP önerilir |
| Disk | Tüm diski kullan; LVM varsayılanı uygundur |
| Profil | Sunucu adı (ör. `yama`) ve `sudo` yetkili kullanıcınız |
| SSH | **Install OpenSSH server** işaretli |
| Ek paketler (snap) | Hiçbiri |

Kurulum bitince sunucuya bağlanıp sistemi güncelleyin:

```bash
ssh kullanici@SUNUCU_IP
sudo apt-get update && sudo apt-get -y upgrade
sudo reboot
```

Saat dilimini değiştirmeniz gerekmez: uygulama ve veritabanı oturumu Türkiye saatine (Europe/Istanbul) sabitlenmiştir, son tarihler sunucunun saat diliminden etkilenmez. Saatin doğru olması ise önemlidir: `timedatectl` çıktısında `System clock synchronized: yes` görünmelidir.

> Sunucu yeni açıldığında Ubuntu arka planda otomatik güncelleme yapıyor olabilir. Betik `Could not get lock /var/lib/dpkg/lock-frontend` hatası verirse birkaç dakika bekleyip tekrar çalıştırın.

</details>

### 2. Yama'yı kurma

Sunucuya yeniden bağlanın, kodu indirin ve kurulum betiğini çalıştırın:

```bash
sudo apt-get install -y git
git clone https://github.com/CodeByPinar/yama.git
cd yama
sudo ./deploy/install.sh --domain yama.kurum.local --admin-email ben@kurum.local --admin-name "Ad Soyad"
```

`--domain` için kullanıcıların tarayıcıya yazacağı adı verin. DNS kaydınız yoksa sunucunun IP adresini de yazabilirsiniz.

**Betik seçenekleri**

| Seçenek | Açıklama |
|---|---|
| `--domain AD` | Nginx'in yanıt vereceği ad ve sertifikadaki ad. Varsayılan: sunucunun adı |
| `--admin-email E` | İlk yöneticinin e-postası (yalnızca ilk kurulumda kullanılır) |
| `--admin-name "AD"` | İlk yöneticinin adı. Varsayılan: `Yönetici` |
| `--demo` | Yönetici yerine hayali "Örnek Lojistik A.Ş." verisini yükler ([aşağıda](#demo)) |
| `--no-tls` | Sertifika üretmez, yalnızca HTTP. Önünde TLS sonlandıran bir yük dengeleyici varsa kullanın |
| `--no-firewall` | UFW'ye dokunmaz. Güvenlik duvarını kendiniz yönetiyorsanız kullanın |
| `-h`, `--help` | Yardımı gösterir |

**Betiğin yaptıkları**

1. Nginx, PHP-FPM 8.3 (`mysql`, `mbstring`, `intl`, `xml` eklentileriyle) ve MariaDB'yi kurar.
2. `yama` sistem kullanıcısını açar; kodu `root` sahipliğinde `/opt/yama`'e kopyalar. Uygulama kendi kodunu değiştiremez.
3. Biri migration, biri uygulama için iki veritabanı hesabı açar. Parolaları rastgele üretir ve `/etc/yama/config.php` dosyasına (`root:yama`, 640) yazar. Uygulama hesabının `TRIGGER`, `DROP`, `ALTER` yetkisi yoktur.
4. Migration'ları uygular: tablolar ve koruma tetikleyicileri.
5. `yama` kullanıcısıyla çalışan ayrı bir PHP-FPM havuzu kurar (`open_basedir` ile kendi dizinleriyle sınırlı). Yükleme sınırı 50 MB.
6. Nginx'te yalnızca `public/` klasörünü yayınlar; `index.php` dışındaki hiçbir `.php` dosyası çalışmaz. HTTP'yi HTTPS'e yönlendirir.
7. `--domain` adına kendinden imzalı TLS sertifikası üretir (`/etc/ssl/yama/`).
8. İki zamanlayıcı açar: gece yedeği (`yama-backup.timer`, 03:15) ve günlük görev (`yama-daily.timer`, 00:10; süresi dolan istisnaları kapatır, onaylanmadan bırakılan yüklemeleri siler).
9. UFW'de yalnızca SSH, HTTP ve HTTPS'e izin verir.
10. İlk yöneticiyi açar ve geçici parolasını ekrana **bir kez** yazar.

Betik bittiğinde şuna benzer bir çıktı görürsünüz:

```text
==> İlk yönetici
Kullanıcı oluşturuldu: ben@kurum.local (admin)
Geçici parola: ••••••••••••••••••••
Bu parola bir daha gösterilmeyecek.

==> Kurulum tamam
    Adres:  https://yama.kurum.local/   (ya da https://192.168.1.50/)
    Ayarlar: /etc/yama/config.php · Yedekler: /var/backups/yama
```

> Geçici parolayı hemen bir parola yöneticisine kaydedin. Kaybederseniz [Sorun giderme](#sorun-giderme) bölümüne bakın.

### 3. İlk giriş

1. **Adı çözümleyin.** DNS kaydı yoksa, Yama'yı açacağınız bilgisayarın `hosts` dosyasına sunucuyu ekleyin:
   - Windows: `C:\Windows\System32\drivers\etc\hosts` (Not Defteri'ni yönetici olarak açın)
   - macOS / Linux: `/etc/hosts`

   ```text
   192.168.1.50   yama.kurum.local
   ```

   VirtualBox NAT kullanıyorsanız IP yerine `127.0.0.1` yazın ve adresin sonuna port ekleyin: `https://yama.kurum.local:8443`.

2. **Tarayıcıda açın:** `https://yama.kurum.local`. Sertifika kendinden imzalı olduğu için tarayıcı uyarı gösterir; bu beklenen durumdur. Gerçek sertifika için [5. adım](#5-gerçek-tls-sertifikası).
3. **Giriş yapın.** Yönetici ilk girişte **kurulum sihirbazına** yönlendirilir. Dört adımda şunları seçersiniz:

   | Adım | Ne girilir |
   |---|---|
   | Kurum | Raporlarda ve giriş ekranında görünen kurum adı |
   | Süreler | Açıkların kaç günde kapatılması gerektiği. Hazır seçenekler aşağıda; "Özel" ile kendiniz de girebilirsiniz |
   | Birimler | Her satıra bir birim (Bilgi İşlem, Muhasebe…). Cihazlar ve sorumlular bunlara bağlanır |
   | Güvenlik | Yönetici ve onaylayıcılar için iki adımlı doğrulamanın zorunlu olup olmayacağı |

   | Hazır süre | Kritik | Yüksek | Orta | Düşük | Kimler için |
   |---|---|---|---|---|---|
   | Standart | 15 | 30 | 90 | 180 | Çoğu kurum |
   | Sıkı | 7 | 15 | 30 | 90 | Bankacılık, sağlık gibi denetimi yoğun sektörler |
   | Esnek | 30 | 60 | 120 | 365 | Küçük ekipler için başlangıç |

   Hepsi sonradan **Ayarlar** sayfasından değiştirilebilir. Süre değişince açık bulguların son tarihi yeniden hesaplanır.

4. **Hesabınızı koruyun.** Sağ üstteki adınıza tıklayıp geçici parolayı değiştirin ve iki adımlı doğrulamayı (TOTP) açın.
5. **Kullanıcılar** sayfasından ekibinizi ekleyin. Geçici parolayı (en az 12 karakter) siz belirlersiniz; kişiye güvenli bir yoldan iletin. Roller:

| Rol | Yapabilecekleri |
|---|---|
| İzleyici | Her şeyi görür, değiştiremez. İç denetçi ya da yönetim için |
| Düzenleyici | Tarama yükler, varlıkları düzenler, bulgulara sorumlu atar, istisna ister |
| Onaylayıcı | Her şeyi görür; istisna isteklerini onaylar ya da gerekçeyle reddeder |
| Yönetici | Hepsi + kullanıcılar, birimler, ayarlar, tehdit bilgisi dosyaları |

İstisnayı isteyen kişi onu onaylayamaz. Bu yüzden küçük bir ekipte bile en az iki kişi gerekir: biri düzenleyici, biri onaylayıcı (ya da iki yönetici).

### 4. İlk tarama

1. **Taramalar → Tarama içe aktar.** Tarama aracınızın dışa aktardığı dosyayı seçin:

   | Araç | Nasıl dışa aktarılır |
   |---|---|
   | Nessus | Tarama sonucu → **Export → Nessus** (`.nessus`) |
   | OpenVAS / Greenbone | Rapor sayfası → **XML** biçiminde indir |
   | Nmap | `nmap -sV -oX sonuc.xml 10.0.0.0/24`. Yalnızca cihaz ve port bilgisi; açık kaydı açmaz |
   | Excel / CSV | İlk satır başlık: cihaz (IP ya da ad), açığın adı, önem ya da CVSS. Port, CVE, açıklama ve çözüm isteğe bağlı |

   Sıkıştırılmış dosyaları (`.zip`, `.gz`) önce açın. Dosya en fazla 50 MB olabilir.

2. **Kontrol edin.** Yama dosyayı okur ve kaydetmeden önce özet gösterir: kaç cihaz, kaç yeni açık, kaçının giderildi sayılacağı. Uygunsa **Onayla ve kaydet**.
3. **Cihazları tamamlayın.** **Varlıklar** sayfasında taramadan gelen cihazlara birim, sorumlu, erişim (internete açık / DMZ / iç ağ) ve iş önemi verin. İnternete açık cihazlarda süre yarıya iner ve öncelik artar.
4. **Tehdit bilgisini yükleyin** (isteğe bağlı ama önerilir). **Tehdit bilgisi** sayfasındaki bağlantılardan iki dosyayı indirip yükleyin:
   - CISA KEV (`known_exploited_vulnerabilities.json`): saldırılarda kullanıldığı doğrulanan açıklar. Ayda bir yüklemek yeterli.
   - EPSS (`epss_scores-YYYY-MM-DD.csv.gz`): saldırıda kullanılma olasılığı. Haftada bir yüklemek yeterli.

Bundan sonraki her taramada Yama yeni açıkları ekler, görülmeyenleri "giderildi" yapar, yeniden görülenleri yeniden açar. Düzenli tarama (ör. ayda bir) yeterlidir.

> **Önemli:** Bir açığın "giderildi" sayılması için aynı cihazın yeniden taranması gerekir. Excel / CSV dosyası tüm sistemleri kapsamıyorsa, yükleme sırasında "dosyada olmayan açıkları giderildi say" seçeneğini işaretlemeyin.

### 5. Gerçek TLS sertifikası

Sunucunun internetten erişilebilen bir alan adı varsa Let's Encrypt kullanın:

```bash
sudo apt-get install -y certbot python3-certbot-nginx
sudo certbot --nginx -d yama.kurum.com.tr
```

Kurum içi sertifika otoriteniz varsa, sertifikayı ve anahtarı Nginx'in kullandığı yollara koyun:

```bash
sudo cp yama.crt /etc/ssl/yama/yama.crt          # sunucu + ara sertifikalar (fullchain)
sudo cp yama.key /etc/ssl/yama/yama.key
sudo chmod 600 /etc/ssl/yama/yama.key
sudo nginx -t && sudo systemctl reload nginx
```

### 6. Kurulumu doğrulama

```bash
# Servisler ayakta mı?
systemctl is-active nginx php8.3-fpm mariadb

# Uygulama yanıt veriyor mu? (giriş sayfası 200, korumalı sayfa 303)
curl -sk -o /dev/null -w '%{http_code}\n' https://localhost/login
curl -sk -o /dev/null -w '%{http_code}\n' https://localhost/findings

# Kaynak kodu dışarıdan okunamıyor mu? (404 beklenir)
curl -sk -o /dev/null -w '%{http_code}\n' https://localhost/bootstrap.php

# Zamanlayıcılar kurulu mu?
systemctl list-timers 'yama-*' --no-pager

# İlk yedeği hemen alıp doğrulayın
sudo systemctl start yama-backup.service
sudo sh -c 'cd /var/backups/yama/$(ls -t /var/backups/yama | head -1) && sha256sum -c SHA256SUMS'
```

Başka bir site de varsa `localhost` yerine `--domain` ile verdiğiniz adı kullanın: `curl -sk --resolve yama.kurum.local:443:127.0.0.1 https://yama.kurum.local/login`.

### Güncelleme

Betik tekrar çalıştırılabilir: verilere dokunmaz, yalnızca kodu günceller ve bekleyen migration'ları uygular. Mevcut `config.php` korunur.

```bash
sudo systemctl start yama-backup.service      # önce yedek
cd ~/yama
git pull
sudo ./deploy/install.sh --domain yama.kurum.local
```

Sürüm numarası sayfa altbilgisinde görünür.

### Demo

Sunum ya da deneme için, yönetici yerine hayali "Örnek Lojistik A.Ş." verisini yükler:

```bash
sudo ./deploy/install.sh --domain localhost --demo
```

| Demo kullanıcısı | Rol |
|---|---|
| `admin@ornek-lojistik.test` | Yönetici |
| `ayse@ornek-lojistik.test` | Düzenleyici (istisna isteyen) |
| `mehmet@ornek-lojistik.test` | Onaylayıcı |
| `zeynep@ornek-lojistik.test` | Düzenleyici |
| `denetci@ornek-lojistik.test` | İzleyici |

Hepsinin parolası `demo-parola-2026`. Demo verisi boş olmayan bir veritabanına yüklenmez. **Demo kurulumu gerçek veriyle kullanmayın:** parolalar herkesçe bilinir.

Demoda 17 cihaz ve son üç ayın 11 taraması (Nessus, OpenVAS, Nmap, CSV) var. Yeniden açılan açık, süresi geçen açıklar, onaylı ve onay bekleyen istisna, saldırıda kullanılan açıklar bilerek bırakıldı.

İstisna akışını denemek için: `ayse` ile girip bulgulardan birini seçin ve **İstisna iste** deyin, sonra `mehmet` ile girip onaylayın.

### Aynı sunucuda başka site

Yama kendi Nginx sitesi, PHP-FPM havuzu, veritabanı ve sertifikasıyla kurulur; aynı sunucudaki başka bir siteye dokunmaz. Nginx gelen isteği adına göre doğru siteye yönlendirir, bu yüzden her site için ayrı bir `--domain` verin ve DNS ya da `hosts` kaydını buna göre açın. İki site aynı IP'yi paylaşabilir.

Betik Nginx'in Ubuntu ile gelen varsayılan sitesini (`sites-enabled/default`) kapatır. O siteyi kullanıyorsanız kurulumdan sonra yeniden bağlayın.

### Dizinler

| Yol | İçerik | Sahip / izin |
|---|---|---|
| `/opt/yama` | Kod | `root`, uygulama yazamaz |
| `/opt/yama/public` | Web'e açık tek klasör | |
| `/etc/yama/config.php` | Veritabanı parolaları | `root:yama` 640 |
| `/var/lib/yama/scans` | Ham tarama dosyaları (sıkıştırılmış) | `yama` 750 |
| `/var/lib/yama/sessions` | Oturum dosyaları | `yama` 750 |
| `/var/backups/yama` | Gece yedekleri (14 gün) | `root` 700 |
| `/etc/ssl/yama` | TLS sertifikası ve anahtarı | anahtar 600 |

### Yedek ve geri dönüş

`yama-backup.timer` her gece 03:15'te (Türkiye saati) veritabanını tetikleyicilerle birlikte döker, ham tarama dosyalarını paketler, `SHA256SUMS` dosyası üretir ve 14 günden eski yedekleri siler.

```bash
systemctl list-timers 'yama-*'
journalctl -u yama-backup.service -n 20
```

Geri dönüş:

```bash
cd /var/backups/yama/YYYYMMDD-HHMMSS
sha256sum -c SHA256SUMS
gunzip -c yama.sql.gz | sudo mariadb yama
sudo tar -C /var/lib/yama -xf scans.tar
```

Yedekler aynı sunucuda durur. Sunucu kaybına karşı `/var/backups/yama` klasörünü düzenli olarak başka bir yere kopyalayın. Tarama dosyaları cihaz adları, IP'ler ve açıklar içerir; yedeği şifreli bir yere koyun.

### Sorun giderme

| Belirti | Olası neden | Çözüm |
|---|---|---|
| Betik `Could not get lock` diyor | Ubuntu arka planda güncelleme yapıyor | Birkaç dakika bekleyip betiği yeniden çalıştırın |
| `sudo: ./deploy/install.sh: command not found` | Dosya Windows'ta kopyalanıp çalıştırma izni kaybolmuş | `sudo bash ./deploy/install.sh ...` ile çalıştırın |
| Tarayıcı "bağlantı reddedildi" diyor | Ad çözümlenmiyor ya da güvenlik duvarı | `hosts` kaydını ve `sudo ufw status` çıktısını denetleyin; NAT'ta port yönlendirmesini kontrol edin |
| Başka bir sitenin sayfası açılıyor | Tarayıcıya yazılan ad `--domain` ile uyuşmuyor | Adresi `--domain` ile verdiğiniz adla açın |
| `502 Bad Gateway` | PHP-FPM çalışmıyor | `sudo systemctl status php8.3-fpm` ve `sudo journalctl -u php8.3-fpm -n 50` |
| `413 Request Entity Too Large` | Dosya 50 MB'tan büyük | Taramayı bölün ya da yalnızca gereken cihazları dışa aktarın |
| "Dosya türü tanınmadı" | Sıkıştırılmış ya da desteklenmeyen dosya | `.zip` / `.gz` dosyasını açın; Nessus için `.nessus`, OpenVAS için XML seçin |
| "Bu dosya zaten içe aktarılmış" | Aynı dosya daha önce yüklendi | Bağlantıdan önceki taramayı açın; yeniden yüklemeye gerek yok |
| Açık "giderildi" olmuyor | Cihaz sonraki taramada yoktu ya da CSV'de seçenek kapalı | Aynı cihazı yeniden tarayın; tüm sistemi kapsayan CSV'de seçeneği işaretleyin |
| "Veritabanına bağlanılamadı" | MariaDB kapalı | `sudo systemctl status mariadb` |
| Giriş yapınca tekrar giriş sayfasına dönüyor | HTTP üzerinden açılmış ama `secure_cookies` açık | HTTPS ile açın ya da `--no-tls` kurulumda `secure_cookies` değerini `false` yapın |
| "Çok fazla hatalı deneme" | 15 dakikada çok sayıda yanlış parola | 15 dakika bekleyin |
| Yönetici parolası unutuldu | — | Aşağıdaki komutla yeni bir yönetici açın, onunla girip eski hesabın parolasını **Kullanıcılar** sayfasından sıfırlayın |

Yeni yönetici açmak için:

```bash
sudo -u yama php /opt/yama/bin/create-user.php yeni@kurum.local "Ad Soyad" admin
```

Roller: `admin`, `editor`, `approver`, `viewer`.

## Öncelik nasıl hesaplanır

Puan 0–100 arasıdır ve yalnızca sıralama içindir:

| Bileşen | Katkı |
|---|---|
| CVSS puanı × 5 | en çok 50 |
| Saldırıda kullanılıyor (CISA KEV) | +20 |
| Saldırıda kullanılma olasılığı (EPSS) × 15 | en çok 15 |
| Cihaz internete açık / DMZ'de | +10 / +5 |
| Cihazın iş önemi (1–5) | 0–5 |

Kademeler: **P1** ≥ 70, **P2** ≥ 50, **P3** ≥ 30, **P4** altı. Son tarih ise önem derecesinden gelir (kurulumda seçilen süreler); internete açık cihazda yarıya iner, saldırıda kullanılan açıkta en fazla 7 gündür.

## Testler

Testler gerçek bir MariaDB veritabanında çalışır. Test veritabanını açın:

```sql
CREATE DATABASE yama_test CHARACTER SET utf8mb4 COLLATE utf8mb4_turkish_ci;
CREATE USER 'yama_test_migrate'@'127.0.0.1' IDENTIFIED BY 'migrate-test-pass';
GRANT CREATE, ALTER, DROP, INDEX, REFERENCES, TRIGGER, SELECT, INSERT, UPDATE, DELETE ON yama_test.* TO 'yama_test_migrate'@'127.0.0.1';
CREATE USER 'yama_test_app'@'127.0.0.1' IDENTIFIED BY 'app-test-pass';
GRANT SELECT, INSERT, UPDATE, DELETE ON yama_test.* TO 'yama_test_app'@'127.0.0.1';
```

Çalıştırın:

```bash
YAMA_CONFIG=tests/config.test.php php tests/run.php
```

127 test: dört ayrıştırıcı (örnek Nessus, OpenVAS, Nmap ve CSV dosyalarıyla), puanlama ve son tarih, bulgu yaşam döngüsü (yeni → giderildi → yeniden açıldı), kaydetmeden önce ön izleme, KEV ve EPSS yükleme, istisna onayı, veritabanı kuralları, CSV formül kaçışı, TOTP ve tüm sayfaların açılması. GitHub Actions her push'ta testleri çalıştırır ve kurulum betiğini temiz bir Ubuntu 24.04'te dener.

<details>
<summary>Klasörler</summary>

```
bin/         migrate, create-user, seed-demo, daily
database/    migration'lar (tablolar, tetikleyiciler)
deploy/      install.sh, backup.sh, nginx, php-fpm, systemd
docs/        ekran görüntüleri ve kullanım kılavuzu (PDF)
public/      index.php ve statik dosyalar (static/)
src/         alan sınıfları, ayrıştırıcılar ve route'lar
templates/   sayfa şablonları
tests/       entegrasyon testleri ve örnek tarama dosyaları
```
</details>

## Güvenlik

- Uygulama hesabı veritabanında yalnızca SELECT/INSERT/UPDATE/DELETE yetkisine sahip; şemayı ve tetikleyicileri değiştiremez.
- Tarama dosyaları XML dış varlıkları (XXE) kapalı olarak okunur; ham dosya sıkıştırılıp web'e açık olmayan bir klasörde SHA-256 ile saklanır.
- Sıkı CSP (satır içi script ve stil yok), CSRF koruması, HSTS, `X-Frame-Options: DENY`.
- CSV dışa aktarımda formül olarak çalışabilecek hücreler kaçışlanır.
- Parolalar PHP `password_hash` (bcrypt) ile saklanır; giriş denemeleri sınırlanır.
- İki adımlı doğrulama yönetici ve onaylayıcılar için zorunlu tutulabilir.

## Sınırlar

- Tarama yapmaz; tarama aracının çıktısını okur.
- Tarama araçlarına API ile bağlanmaz; dosya elle yüklenir.
- E-posta bildirimi ve iş kaydı sistemi (Jira vb.) entegrasyonu yok; iş kaydı numarası elle yazılır.
- KEV ve EPSS dosyaları elle güncellenir.

## Lisans

MIT. Bkz. [LICENSE](LICENSE).
