# PHP2Shell (CVE-2026-109618 & CVE-2026-109619) Kurumsal Savunma Kılavuzu (Playbook)

**Hazırlayan:** Sedat Karataş  
**Hedef Kitle:** Sistem Yöneticileri ve Bilgi Güvenliği Ekipleri  
**Tarih:** 2026

---

## Tek Bakışta 6 Adımlı Uygulama Sırası

### Adım 1 - Sürüm Kontrolü ve Yama Planı
Sunucuda `php -v` çalıştırın. Sürüm aşağıdaki eşiklerin altındaysa hemen güncelleyin:
- PHP `8.5` -> **`8.5.12`**
- PHP `8.4` -> **`8.4.27`**
- PHP `8.3` -> **`8.3.36`**
- PHP `8.2` -> **`8.2.35`**
- PHP `<= 8.1` -> Destek dışı (`8.2+` dalına geçin)

### Adım 2 - Servislerin Yeniden Başlatılması
Yama paketi kurulduktan sonra bellekteki eski PHP süreçlerini kapatmak için mutlaka servisleri yeniden başlatın:
```bash
sudo systemctl restart php8.3-fpm apache2
```

### Adım 3 - PHP Sıkılaştırma (`php.ini` / Acil Durum Profili)
- Kalıcı üretim ortamı için `configs/php-hardening.ini` (`session.upload_progress.enabled = Off`, `session.use_strict_mode = On`, `session.use_only_cookies = On`, `expose_php = Off`).
- Yama hemen atılamıyorsa geçici acil önlem olarak `configs/php-emergency-mitigation.ini` (`opcache.enable = 0` dahil) dosyasını uygulayın.

### Adım 4 - Apache / WordPress WAF Kuralları
- Genel PHP uygulamalarında `configs/apache-waf.conf` (`LimitRequestBody 1048576`, `?PHPSESSID=` `403`).
- WordPress sitelerinde `configs/wordpress-waf.conf` (`AllowOverride FileInfo`, `SAMEORIGIN`, `/wp-admin/` `16 MB`, `xmlrpc.php` engeli).

### Adım 5 - `tools/php_audit.php` ile 9 Maddelik Denetim
```bash
php tools/php_audit.php --docroot=/var/www/html
```
Çıktıda `PASS=9 | WARN=0 | FAIL=0` hedefleyin.

### Adım 6 - Sürekli İzleme ve İlk 30 Dakika Olay Müdahale
- Loglar için `tools/log_detector.py`, oturum dosyaları için `yara 4.5.2` çalıştırın.
- Şüphe anında oturumları silmeden `tools/collect_evidence.sh` ile `MANIFEST.sha256` paketi alın.
