# PHP2Shell (CVE-2026-109618 ve CVE-2026-109619): Çekirdek Tabanlı Uzaktan Kod Çalıştırma Zafiyetlerinin Teknik Analizi, Çok Katmanlı Tespiti ve Kurumsal Savunma Mimarisi

**Yazar:** Sedat Karataş  
**Kurum:**   
**Bölüm:** Siber Güvenlik Araştırma ve Uygulama Birimi  
**Yayın Tarihi:** 25.12.2026  
**Belge Türü:** Kapsamlı Teknik Araştırma Makalesi  
**İlgili Kayıtlar:** CVE-2026-109618, CVE-2026-109619 (GHSA-6wmf-4rv5-p3rp)  
**Kritiklik Derecesi:** CVSS v4.0 - 9.2 (Kritik)

---

## 1. Özet (Abstract) ve Yönetici Özeti

Web uygulamalarında karşılaşılan güvenlik açıklarının büyük çoğunluğu, geliştiricilerin uygulama katmanında bıraktığı girdi doğrulama eksikliklerinden, hatalı dosya yükleme kontrollerinden veya güvenli olmayan veritabanı sorgularından kaynaklanır. Buna karşılık 21 Ekim 2026 tarihinde duyurulan ve bilgi güvenliği topluluğunda **PHP2Shell** adıyla anılan **CVE-2026-109618** ve **CVE-2026-109619** kayıtları, klasik uygulama katmanı zafiyetlerinden köklü biçimde ayrılır. Her iki güvenlik açığı da doğrudan PHP çalışma zamanı motorunun çekirdek bellek yönetimi ve çok parçalı HTTP istek ayrıştırma mekanizmasında ortaya çıkmaktadır. CVSS v4.0 puanlamasına göre **9.2 (Kritik)** seviyesinde değerlendirilen bu açıklar, kimlik doğrulaması gerektirmeyen bir saldırganın yalnızca standart HTTP `POST` istekleri göndererek hedef sunucuda uzaktan kod çalıştırma (RCE) elde etmesine zemin hazırlayabilmektedir.

PHP2Shell'in kurumsal altyapılar açısından yarattığı asıl tehlike, uygulama kodunun kusursuz yazılmış olmasının tek başına koruma sağlamamasıdır. Özel geliştirilmiş bir ERP yazılımı, sade bir kurumsal tanıtım sayfası ya da güncel çekirdek sürümünde çalışan bir WordPress kurulumu, altında zafiyetli bir PHP sürümü (`8.5.11`, `8.4.26`, `8.3.35`, `8.2.34` veya destek dışı `8.1` ve altı) barındırıyorsa doğrudan çekirdek saldırı yüzeyine açık hâle gelir. Üstelik pek çok kurum, yalnızca paket yöneticisi üzerinden PHP ikili dosyasını güncelledikten sonra bellekte çalışan uzun ömürlü `php-fpm` veya `apache2` işçilerini yeniden başlatmayı unuttuğu için yamalanmış sandığı sunucularda savunmasız kalmaya devam etmektedir.

Bu makalede PHP2Shell güvenlik açıkları uçtan uca bir mühendislik perspektifiyle ele alınmaktadır. Öncelikle PHP çekirdeğinin istek yaşam döngüsü ve erken `multipart/form-data` işleme davranışı incelenerek iki CVE kaydının teknik kök nedenleri açıklanmaktadır. Ardından etkilenen sürümler, SAPI mimarilerine göre değişen risk profilleri ve izole Docker laboratuvarı (`PHP 8.3.35` ve yamalı `PHP 8.3.36`) üzerinde elde edilen canlı ağ (`tcpdump`/PCAP), oturum dosyası, hata günlüğü ve sistem çağrısı (`strace`) bulguları paylaşılmaktadır. Sonraki bölümlerde WordPress gibi yaygın içerik yönetim sistemlerindeki üretim ortamı risk ayrımı, MITRE ATT&CK çerçevesine göre saldırı zinciri eşleştirmesi, Suricata, YARA `4.5.2`, Sigma ve özel geliştirilen günlük analiz aracıyla kurulan çok katmanlı tespit mimarisi ayrıntılandırılmaktadır. Makale, sistem yöneticilerinin doğrudan uygulayabileceği sertleştirme profilleri, 9 kontrollü otomatik denetim aracı (`tools/php_audit.php`) ve NIST SP 800-61 ilkelerine uygun İlk 30 Dakika Olay Müdahale Rehberi ile son bulmaktadır.

---

## 2. PHP Çalışma Zamanı Mimarisi ve İstek Yaşam Döngüsü

PHP2Shell zafiyetlerinin neden uygulama kodundan önce tetiklendiğini kavramak için PHP'nin bir HTTP isteğini nasıl karşıladığını ve işlediğini adım adım incelemek gerekir. Çoğu geliştirici, bir isteğin doğrudan `index.php` veya `upload.php` dosyasının ilk satırından başladığını varsayar. Oysa PHP motoru, kullanıcı betiğini çalıştırmadan çok önce geniş bir başlatma ve veri ayrıştırma aşaması yürütür.

### 2.1 MINIT, RINIT, Çalıştırma ve RSHUTDOWN Aşamaları

Tipik bir web sunucusu ortamında (`Apache mod_php` veya `Nginx/Apache + PHP-FPM`) süreç yaşam döngüsü dört temel evreden oluşur:

1. **Modül Başlatma (`MINIT`):** Web sunucusu veya `php-fpm` ana süreci ayağa kalktığında bir kez çalışır. Çekirdek eklentiler, OPcache bellek havuzları ve genel `php.ini` yönergeleri bu aşamada belleğe yüklenir. Uzun ömürlü işçi (worker) süreçleri, aynı `MINIT` durumunu binlerce ardışık istek boyunca paylaşır.
2. **İstek Başlatma (`RINIT`):** Yeni bir HTTP isteği geldiğinde ilgili işçi süreci isteğe özgü bellek alanlarını ayırır, süper küresel değişkenleri (`$_GET`, `$_POST`, `$_COOKIE`, `$_FILES`, `$_SESSION`) hazırlar ve `Content-Type` başlığını kontrol ederek istek gövdesini ayrıştırır. Dosya yükleme ilerleme takibi (`session.upload_progress`) tam olarak bu aşamada devreye girer.
3. **Betik Çalıştırma (`zend_execute`):** Ancak ayrıştırma ve erken başlatma işlemleri tamamlandıktan sonra hedef `.php` dosyası derlenerek (veya OPcache'ten okunarak) çalıştırılır. Uygulama düzeyindeki tüm kimlik doğrulama, CSRF kontrolü ve yetki denetimleri bu evrede başlar.
4. **İstek Kapatma ve Temizleme (`RSHUTDOWN`):** İstek tamamlandığında veya çalışma sırasında kritik bir hata oluştuğunda ayrılan geçici bellek alanları serbest bırakılır, açık oturumlar diske yazılır ve küresel durum işaretçileri sıfırlanır. Sonraki istek aynı işçi sürecine geldiğinde temiz bir başlangıç ortamı bulmalıdır.

### 2.2 Uzun Ömürlü İşçi Süreçlerinin Güvenlik Etkisi

Modern üretim ortamlarında performans amacıyla her istek için sıfırdan yeni bir işletim sistemi süreci başlatılmaz. Bunun yerine `PHP-FPM` veya `Apache prefork/event` havuzları belirli sayıda işçi sürecini sürekli hazır tutar. Bir işçi sürecinin içinde normal dışı bir sonlandırma, bellek sınırı aşımı veya yarım kalmış temizleme akışı yaşandığında, aynı işçi süreci bir sonraki isteği devraldığı için önceki isteğe ait bozuk veya serbest bırakılmış işaretçilerle çalışma riski ortaya çıkar.

Bu mimari yapı, PHP2Shell'in iki kritik sonucunu açıklar. İlk olarak, saldırganın hedef uygulama içinde kimlik doğrulaması bulunan bir sayfaya veya özel bir dosya yükleme uç noktasına erişmesi şart değildir; PHP tarafından işlenen herhangi bir `.php` rotasına gönderilen özel biçimli çok parçalı `POST` isteği `RINIT` aşamasını tetikleyebilir. İkinci olarak, bir sistem yöneticisi PHP güncellemesi yapsa bile uzun ömürlü işçi süreçlerini yeniden başlatmadığı sürece bellekteki eski motor bu riski taşımaya devam eder.

---

## 3. Zafiyetin Kök Nedeni: session.upload_progress, CVE-2026-109618 ve CVE-2026-109619

PHP'nin varsayılan yapılandırmasında açık gelen `session.upload_progress.enabled = On` özelliği, büyük dosya yüklemeleri sırasında kullanıcının yükleme yüzdesini görebilmesi için tasarlanmıştır. Bir istemci `multipart/form-data` biçiminde bir `POST` isteği gönderip gövdesine `PHP_SESSION_UPLOAD_PROGRESS` adlı bir form alanı ve geçerli bir `PHPSESSID` (veya yeni bir oturum kimliği) eklediğinde PHP çekirdeği, yükleme henüz sürerken oturum mekanizmasını devreye sokar.

### 3.1 Erken Tetikleme ve Oturum Dosyasına Yazma

Bu davranışın güvenlik açısından kritik yönü, uygulamanın kendisinin `session_start()` çağrısı yapıp yapmamasından bağımsız olarak çekirdeğin erken oturum açabilmesidir. Saldırgan, yükleme gövdesine eklediği form alanını veya dosya adını kullanarak oturum dosyasına kontrollü veri yazılmasını tetikleyebilir. Ayrıca `session.use_strict_mode = Off` olduğunda sunucu, istemcinin rastgele belirlediği bir `PHPSESSID` değerini kabul edip doğrudan `/tmp/sess_<kimlik>` dosyasını oluşturur. Bu durum saldırgana hem öngörülebilir bir dosya adı hem de kontrol edilebilir bir içerik yüzeyi kazandırır.

Buna ek olarak, bazı uygulamalarda farklı dizinlerde farklı serileştirme işleyicileri (`session.serialize_handler`) tanımlanabilir. Örneğin yükleme dizininde `php_serialize`, API dizininde ise klasik `php` işleyicisi aktifse, dosya adına veya ilerleme değerine yerleştirilen `|` (dikey çizgi) ayıracı ikinci uç noktada yanlış ayrıştırmaya yol açar. Klasik `php` işleyicisi `|` karakterinden önceki kısmı anahtar, sonrasını serileştirilmiş PHP nesnesi olarak yorumlamaya çalışırken uyumsuz veri `Failed to decode session object` uyarısına ve oturum nesnesinin silinmesine sebep olabilir.

### 3.2 CVE-2026-109618: Bellek Sınırı Aşımı ve longjmp Durum Bozulması

**CVE-2026-109618**, PHP çekirdeğinde aşırı bellek tüketimi (Out-of-Memory - OOM) yaşandığında tetiklenen anormal akış kesmesiyle ilgilidir. C dilinde yazılmış PHP çalışma zamanı, ölümcül bir bellek veya yürütme hatası oluştuğunda klasik çağrı yığınını normal biçimde geri sarmak yerine `zend_bailout` mekanizması üzerinden `longjmp` sıçraması yürütür.

Normal şartlarda `longjmp` sonrasında `RSHUTDOWN` temizleme yordamlarının tüm geçici yapıları tutarlı biçimde sıfırlaması beklenir. Ancak erken `multipart/form-data` ve `session.upload_progress` işleme aşamasında özel biçimli isteklerle bellek baskısı oluşturulduğunda, belirli veri yapıları kısmen başlatılmış veya yarı güncel durumdayken `longjmp` devreye girebilir. Bu kesinti temizleme döngüsünü tutarsız bir durumda bıraktığında, bellekteki işaretçiler ve oturum bağlamları bozulmuş hâlde kalır ve sonraki adımlarda istismar edilebilir bir temel oluşturur.

### 3.3 CVE-2026-109619: Bayat Global Durum ve Use-After-Free

**CVE-2026-109619** (`GHSA-6wmf-4rv5-p3rp`), hata sonrası temizlenmeyen küresel durumların (stale global state) ve serbest bırakılmış bellek alanlarının yeniden kullanımının (Use-After-Free - UAF) doğurduğu kritik bir çekirdek zafiyetidir. Bir önceki istek veya erken hata yolu sırasında bellek havuzuna geri iade edilen bir yapıya ait işaretçi, ilgili küresel tablodan silinmezse bir sonraki işlem veya istek bu geçersiz adrese tekrar erişir.

UAF durumu, bozuk oturum verisi ve kontrollü çok parçalı `POST` gövdeleriyle birleştirildiğinde bellek düzeni saldırgan lehine şekillendirilebilir. PHP motorunun içindeki fonksiyon işaretçileri veya nesne yapıları manipüle edilerek uygulamanın hiçbir mantık hatası içermediği bir sunucuda dahi işletim sistemi düzeyinde komut çalıştırma noktasına ulaşılabilir.

### 3.4 İki CVE Kaydının Karşılaştırmalı Özeti

| Karşılaştırma Ölçütü | CVE-2026-109618 | CVE-2026-109619 |
| :--- | :--- | :--- |
| **Güvenlik Referansı** | CVE-2026-109618 | CVE-2026-109619 / GHSA-6wmf-4rv5-p3rp |
| **CVSS v4.0 Skoru** | 9.2 (Kritik) | 9.2 (Kritik) |
| **Kimlik Doğrulama** | Gerektirmez (Pre-Auth) | Gerektirmez (Pre-Auth) |
| **Kök Neden Sınıfı** | OOM / `longjmp` (`zend_bailout`) durum bozulması | Bayat global durum ve Use-After-Free (UAF) |
| **Etkilenen Aşama** | Erken istek ayrıştırma (`RINIT`) ve hata çıkışı | Hata sonrası temizleme (`RSHUTDOWN`) ve sonraki istek |
| **Tetikleyici Yüzey** | `multipart/form-data` + `PHP_SESSION_UPLOAD_PROGRESS` | `session.upload_progress` + bellek durumu manipülasyonu |
| **Birincil Giderim** | Yamalı PHP sürümü + servis yeniden başlatma | Yamalı PHP sürümü + servis yeniden başlatma |

### 3.5 Uçtan Uca Saldırı Akışı Diyagramı

Aşağıdaki akış şeması, bir PHP2Shell saldırı zincirinin hedef sunucu içindeki tipik ilerleyişini özetlemektedir:

```text
[Saldırgan HTTP İstemcisi]
        |
        |  POST /index.php  (multipart/form-data)
        |  Cookie / Alan: PHPSESSID + PHP_SESSION_UPLOAD_PROGRESS
        v
[Web Sunucusu: Apache / Nginx]  ---> (WAF yoksa istek doğrudan PHP'ye geçer)
        |
        v
[PHP Çekirdeği - RINIT Aşaması]  (index.php henüz çalışmadı!)
        |---> Oturum kaydı /tmp/sess_* oluşturulur veya güncellenir
        |---> OOM / longjmp (CVE-2026-109618) tetiklenerek durum bozulur
        |---> Bayat global işaretçi / UAF (CVE-2026-109619) oluşur
        v
[Bellek Manipülasyonu / Komut Çalıştırma Zinciri]
        |---> Şüpheli alt süreç başlatma (/bin/sh, curl, wget vb.)
```

Bu diyagramın en çarpıcı noktası, klasik uygulama güvenlik duvarı kütüphanelerinin veya PHP çerçevelerinin (`Laravel`, `Symfony`, `WordPress` çekirdek filtreleri) çoğunun yalnızca `zend_execute` aşamasında devreye girmesidir. Dolayısıyla PHP kodu içinde yazılan bir girdi kontrolü, `RINIT` aşamasındaki çekirdek ayrıştırmasını durduramaz.

---

## 4. Etkilenen Sürümler, SAPI Risk Matrisi ve Yama Analizi

PHP geliştirici ekibi 21 Ekim 2026 sonrasında aktif olarak desteklenen tüm PHP dalları için düzeltme sürümlerini yayımlamıştır. Kurumların envanter taraması yaparken yalnızca ana sürüm numarasına değil, nokta sürüm eşiğine de dikkat etmesi zorunludur.

### 4.1 Etkilenen ve Yamalı PHP Sürümleri Tablosu

| PHP Dalı | Destek Durumu | Son Zafiyetli Sürüm | Yamalı Sürüm (`>=`) | Önerilen Kurumsal Aksiyon |
| :--- | :--- | :--- | :--- | :--- |
| **`8.5`** | Aktif Destek | `8.5.11` | **`8.5.12`** | Acil paket güncellemesi ve işçi yeniden başlatma |
| **`8.4`** | Aktif Destek | `8.4.26` | **`8.4.27`** | Acil paket güncellemesi ve işçi yeniden başlatma |
| **`8.3`** | Güvenlik Desteği | `8.3.35` | **`8.3.36`** | Acil paket güncellemesi ve işçi yeniden başlatma |
| **`8.2`** | Güvenlik Desteği | `8.2.34` | **`8.2.35`** | Acil paket güncellemesi ve işçi yeniden başlatma |
| **`8.1 ve altı`** | Destek Dışı (EOL) | Tümü | **Resmî yama yok** | Acil olarak `8.2+` dalına geçiş ve geçici izolasyon |

Özellikle eski projelerde hâlen çalıştırılan PHP `8.1`, `8.0` ve `7.x` sürümleri artık resmî güvenlik güncellemesi almamaktadır. Bu sistemler için yalnızca yapılandırma sertleştirmesiyle yetinmek kabul edilebilir bir kalıcı risk yönetimi değildir; ilgili uygulamaların planlı ve hızlı bir göç süreciyle desteklenen bir PHP dalına taşınması gerekir.

### 4.2 SAPI Mimarilerine Göre Risk Karşılaştırması

PHP'nin web sunucusuna bağlanma biçimi (SAPI), bellek durumunun paylaşım kapsamını ve dolayısıyla olayın etki genişliğini doğrudan belirler:

| Çalışma Mimarisi | Süreç Paylaşımı | Risk Profili ve Operasyon Notu |
| :--- | :--- | :--- |
| **`Apache mod_php`** | PHP doğrudan Apache işçi sürecinin içinde gömülüdür | **Çok Yüksek:** İşçi süreçleri uzun ömürlüdür; bellek bozulması web sunucusu süreciyle aynı ayrıcalık alanında oluşir. |
| **`PHP-FPM` (Nginx / Apache)** | Ayrı PHP-FPM işçi havuzları uzun süre çalışır | **Yüksek:** Havuzlar istekler arasında yeniden kullanıldığı için bayat durum riski sürer; güncelleme sonrası `php-fpm` mutlaka yeniden başlatılmalıdır. |
| **Docker / Konteyner** | İmaj katmanı sabittir; çalışma zamanı host çekirdeğini paylaşır | **Yüksek (İmaj güncellenmezse):** `php:8.3.35-apache` gibi eski tabanlı imajlar yeniden derlenip (`8.3.36+`) konteynerler yeniden oluşturulmalıdır. |
| **`PHP CLI`** | Genellikle tekil komut çalışır ve kapanır | **Düşük (Web yüzeyi yok):** Doğrudan HTTP `multipart` isteği kabul etmediğinden birincil uzaktan saldırı yüzeyi değildir. |

### 4.3 Yama Sonrası Yeniden Başlatma Zorunluluğu

Yama doğrulama süreçlerinde en sık yapılan hata, `php -v` çıktısında yeni sürümün görülmesini yeterli saymaktır. Linux sistemlerinde `php -v` komutu yalnızca diskteki CLI ikili dosyasını çalıştırır ve yeni sürümü raporlar. Ancak önceden başlatılmış olan `php-fpm` veya `apache2` süreçleri, belleğe daha önce yüklenmiş olan eski paylaşılan kütüphaneyi ve eski PHP motorunu çalıştırmaya devam edebilir. Bu nedenle her güncelleme sonrasında hem servisin yeniden başlatılması hem de doğrudan HTTP yanıtı veya web bağlamında çalışan denetim aracıyla sürümün teyit edilmesi gerekir.

---

## 5. İzole Laboratuvar Mimarisi ve Deneysel Gözlemler

Zafiyetin çalışma davranışını güvenli ve tekrar edilebilir koşullarda incelemek için savunma odaklı `mikensec/php2shell-lab` ortamı yerel Docker Desktop (`29.9.3`) ve Docker Compose (`v5.7.0`) üzerinde kurulmuştur. Laboratuvar tasarımında en temel ilke, hiçbir test paketinin yerel bilgisayar dışına çıkamamasıdır. Bu amaçla konteynerler `internal: true` özelliğine sahip tamamen kapalı `labnet` sanal ağına bağlanmıştır. Windows ortamından klonlanan kabuk betiklerinde ortaya çıkan `CRLF -> LF` satır sonu uyumsuzluğu giderildikten sonra hedef (`php2shell-target`) ve analiz (`php2shell-analysis`) konteynerleri sorunsuz çalıştırılmıştır.

### 5.1 Oturum Dosyası Oluşumu ve Hata Günlüğü Analizi

İlk deney dizisinde `php2shell-analysis` konteyneri içinden zararsız `canary_probe.py` ve `check_poison.py` test betikleri hedef `PHP 8.3.35` sunucusuna yönlendirilmiştir. Çerez (`Cookie`) başlığı hiç gönderilmemesine rağmen çok parçalı `POST` isteğinin hedef konteynerde `/tmp/sess_labcanarya0791390f22a4a69ab4fc86a` benzeri doğrudan bir oturum dosyası oluşturduğu doğrudan doğrulanmıştır. Bu bulgu, uygulamanın özel bir oturum başlatma mantığı gerektirmeden PHP çekirdeğinin erken aşamada diske yazma davranışını kanıtlamaktadır.

İkinci olarak `/app/upload.php` (`php_serialize`) ve `/api/endpoint.php` (`php`) uç noktaları arasındaki işleyici uyumsuzluğu test edilmiştir. Uyumsuz yapılandırmada `filename=|inert_test_marker.txt` benzeri zararsız bir işaretçi gönderildiğinde, `/captures/php_error.log` dosyasına `"Failed to decode session object"` uyarısının düştüğü ve oturumun temizlendiği gözlemlenmiştir. Ardından `/api/.htaccess` yapılandırması da `php_serialize` olacak biçimde birleştirildiğinde (handler unification), API uç noktası oturum dizisini bozulmadan (`'name' => '|inert_test_marker.txt'`) okumuş ve hata günlüğüne yeni kayıt düşmemiştir.

### 5.2 Canlı Ağ Trafiği (`tcpdump`) ve Paket Yapısı

Ağ düzeyindeki görünürlüğü ölçmek için önce `php2shell-analysis` konteynerinde `tcpdump` çalıştırılmış, ancak bu konteynerin düşük ayrıcalıklı (`USER analyst` ve `no-new-privileges:true`) güvenlik kısıtlamaları nedeniyle `Operation not permitted` hatası alınmıştır. Laboratuvarın kendi en az ayrıcalık tasarımını doğrulayan bu gözlemin ardından `NET_RAW` ve `NET_ADMIN` yetkilerine sahip `php2shell-target` konteynerinde yakalama başlatılmıştır. Yakalanan PCAP trafiği, zararsız doğrulama isteğinin HTTP `POST` gövdesindeki `multipart/form-data` sınırlarını, `PHP_SESSION_UPLOAD_PROGRESS` alanını ve sunucunun döndürdüğü yanıt başlıklarını net biçimde ortaya koymuştur.

### 5.3 Sistem Çağrısı (`strace`) ile Dinamik Davranış Doğrulaması

Çalıştırılan doğrulama betiğinin arka planda fiilen zararsız kaldığını ve herhangi bir alt kabuk başlatmadığını doğrulamak için `run-poc.sh` aracı `strace` gözetiminde koşturulmuştur. Elde edilen **1993 satırlık** (`303.038` bayt) sistem çağrısı dökümü filtrelendiğinde şu zincir teyit edilmiştir:

- Konteyner içi DNS çözümlemesi (`127.0.0.11:53 -> 172.18.0.2`),
- Hedef HTTP portuna TCP bağlantısı (`connect()` -> `172.18.0.2:80`),
- `POST /index.php` ve çok parçalı gövde gönderimi (`sendto()`),
- Sunucudan `HTTP/1.1 200 OK` yanıtının alınması (`recvfrom()`),
- Alt kabuk (`/bin/sh` veya `/bin/bash`) başlatma sayısı: **0**,
- İstenmeyen dosya sistemi değişikliği (`dropped-files.diff`): **0 bayt**.

Bu dinamik analiz, laboratuvar ortamında yalnızca güvenli tespit doğrulaması yapıldığını kesin olarak belgelemekle kalmayıp canlı bir saldırıda hangi `execve` çağrılarının alarm üretmesi gerektiğini de somutlaştırmıştır.

### 5.4 Zafiyetli (8.3.35) ve Yamalı (8.3.36) Sürümlerin Yan Yana Karşılaştırması

Resmî `php:8.3.36-apache` imajı aynı izole `labnet` ağına dahil edilerek `php2shell-target` (`8.3.35`) ile yan yana çalıştırılmıştır. Sürüm ve yapı doğrulama çıktıları aşağıdaki farkı göstermiştir:

| Parametre | Zafiyetli Konteyner | Yamalı Konteyner |
| :--- | :--- | :--- |
| **PHP Sürümü** | `8.3.35` | `8.3.36` |
| **Zend Engine** | `v4.3.35` | `v4.3.36` |
| **Değerlendirme (`FIXED_IN=8.3.36`)** | `[VULNERABLE] 8.3.35 < 8.3.36` | `[PATCHED] 8.3.36 >= 8.3.36` |
| **Ağ Konumu** | İzole `labnet` | İzole `labnet` |

### 5.5 PHP Sıkılaştırması Öncesi ve Sonrası Davranış Farkı

Hedef konteynerde varsayılan ayarlar (`session.upload_progress.enabled = On`, `session.use_strict_mode = Off`) aktifken gönderilen istek `/tmp/sess_testbefore0001` (`458` bayt) dosyasını oluşturmuş ve dışarıdan verilen `Cookie: PHPSESSID=teststrictbefore01` değeri sunucu tarafından kabul edilmiştir.

Aynı konteynere `session.upload_progress.enabled = Off`, `session.upload_progress.cleanup = On` ve `session.use_strict_mode = On` ayarları uygulanıp servis yeniden başlatıldığında ise tablo kökten değişmiştir:

- İstek gönderildiğinde `/tmp/sess_testafter0001` dosyası **hiç oluşmamıştır** (`No such file or directory`).
- Dışarıdan verilen `Cookie: PHPSESSID=teststrict01` kimliği **reddedilmiş**, sunucu rastgele yeni bir oturum kimliği atamıştır.

---

## 6. Üretim Ortamı Uygulama Analizi: WordPress ve CMS Ortamları

İnternetteki web sitelerinin çok büyük bir bölümü WordPress gibi hazır PHP içerik yönetim sistemleriyle çalıştığından, PHP2Shell'in kurumsal yansımasını değerlendirirken bu ortamların özel olarak incelenmesi gerekir. `wp_php2shell_risk_analyzer.py` aracıyla dört farklı WordPress kurulum senaryosu değerlendirilmiştir:

| Senaryo | PHP Sürümü ve Eklenti Durumu | PHP2Shell Risk Düzeyi ve Teknik Değerlendirme |
| :--- | :--- | :--- |
| **1. Standart Güncel WordPress + Eski PHP** | `PHP 8.3.35`, yalnızca çekirdek WordPress | **Yüksek (Çekirdek Yüzeyi):** WordPress tek başına oturum dosyasını `include()`/`require()` ile çalıştırmasa da eski PHP sürümündeki çekirdek bellek bozulması (UAF) riski devam eder. |
| **2. WordPress + Zafiyetli Eklenti + Eski PHP** | `PHP 8.3.35`, LFI/eklenti hatası mevcut | **Kritik (Tam RCE Zinciri):** Oturum dosyası yazma yüzeyi eklenti üzerinden dosya dahil etme hatasıyla birleştiğinde doğrudan uzaktan kod çalıştırmaya gider. |
| **3. Sıkılaştırılmış WordPress + Eski PHP** | `PHP 8.3.35` + Acil INI + WP WAF | **Orta (Geçici Koruma):** Saldırı yüzeyi ciddi ölçüde daralır; ancak kalıcı çözüm için PHP güncellemesi ertelenmemelidir. |
| **4. WordPress + Yamalı PHP + WP WAF** | `PHP 8.3.36+` + Sertleştirme + WP WAF | **Düşük (Hedef Durum):** Çekirdek açık kapatılmıştır ve ek katmanlar otomatik taramalara karşı koruma sağlar. |

Operasyonel uyumluluk açısından en sık sorulan soru, `session.upload_progress.enabled = Off` ayarının WordPress giriş veya medya yükleme ekranlarını bozup bozmayacağıdır. WordPress kendi oturum ve kimlik doğrulama sistemini PHP'nin varsayılan `PHPSESSID` mekanizmasıyla değil kendi imzalı çerezleriyle yönettiği için bu ayar WordPress'in çekirdek işleyişini olumsuz etkilemez. Web sunucusu (Apache) tarafında ise aşırı katı genel kurallar yerine kalıcı bağlantıları (`.htaccess` permalink) koruyan `AllowOverride FileInfo`, yönetim paneli önizlemelerini bozmayan `X-Frame-Options: SAMEORIGIN`, kimlik doğrulamalı medya ve eklenti yüklemeleri için `/wp-admin/` yollarında `16 MB` yükleme limiti ve kullanılmayan `xmlrpc.php` giriş noktasının kapatılması doğru dengeyi sağlar.

---

## 7. Saldırı Zinciri ve MITRE ATT&CK Eşleştirmesi

PHP2Shell davranışlarını yalnızca savunma araçları gözünden değil, saldırgan bakış açısıyla da doğrulamak amacıyla izinli **TryHackMe PHP2Shell (`cvephp2shell`)** senaryosundaki altı görev analiz edilmiştir. Elde edilen gözlemler beş aşamalı bir saldırı yaşam döngüsüne dönüştürülmüş ve **MITRE ATT&CK** kurumsal çerçevesi ile savunma katmanlarına eşleştirilmiştir:

| Aşama | Saldırı Adımı | MITRE ATT&CK İlişkisi | Önleme Katmanı | Tespit Katmanı |
| :--- | :--- | :--- | :--- | :--- |
| **1. Keşif** | Sunucu ve PHP sürüm bilgisini (`X-Powered-By`, hata mesajları) toplama | `T1592` (Gather Victim Host Information) | `expose_php = Off`, `display_errors = Off`, `ServerTokens Prod` | Apache erişim günlükleri, tarayıcı `User-Agent` engeli (`403`) |
| **2. Hazırlık ve İlk Erişim** | `multipart/form-data` içinde `PHP_SESSION_UPLOAD_PROGRESS` ve sabit `PHPSESSID` gönderme | `T1190` (Exploit Public-Facing Application) | `session.upload_progress.enabled = Off`, `use_strict_mode = On`, `?PHPSESSID=` engeli | Suricata (`sid:30260001–30260004`), WAF `403` / `413` kayıtları |
| **3. Bellek Bozulması** | Aşırı bellek / `longjmp` ve UAF koşullarını zorlayarak çekirdek durumunu bozma | `T1203` (Exploitation for Client/Runtime Execution) | Yamalı PHP (`8.5.12` / `8.4.27` / `8.3.36` / `8.2.35+`) ve geçici `opcache.enable = 0` | `php_error.log` bellek taşması ve oturum çözme uyarıları |
| **4. Oturum Kalıcılığı / İz** | `/tmp/sess_*` dosyalarında bozuk veya `<?php` içeren içerik bırakma | `T1505` (Server Software Component) | `session.upload_progress.cleanup = On`, tek tip `php_serialize` işleyici | Resmî `yara 4.5.2` taraması (`php_uploadprogress_session_poison.yar`) |
| **5. Kod / Kabuk Çalıştırma** | Web süreci altından `/bin/sh`, `/bin/bash`, `curl` gibi alt süreçlerin başlatılması | `T1059` (Command and Scripting Interpreter) | Yamalı PHP, en az ayrıcalıklı çalışma kullanıcısı, konteyner izolasyonu | Sigma süreç kuralları ve `tools/log_detector.py` (`SIGMA-SHELL-SPAWN`) |

Bu eşleştirme, tek bir savunma mekanizmasının hiçbir zaman yeterli olmadığını ortaya koyar. Örneğin yalnızca `exposure` gizlemek keşfi zorlaştırır ama `T1190` istismarını durdurmaz; yalnızca WAF kullanmak ise büyük veya farklı kodlanmış gövdelerde atlatılabilir. En güçlü savunma, çekirdek yamasıyla kök nedeni kapatırken ağ, disk, günlük ve süreç katmanlarında tespit görünürlüğünü korumaktır.

---

## 8. Çok Katmanlı Tespit Mimarisi (Detection Engineering)

PHP2Shell girişimlerini düşük yanlış alarm oranıyla yakalamak için dört operasyonel katman ve bir birleşik doğrulama paketi tasarlanmıştır.

### 8.1 Ağ Katmanı: Suricata Kuralları

Laboratuvar deposundaki `php_uploadprogress.rules` kural seti (`sid:30260001–30260004`) HTTP `POST` gövdesinde `PHP_SESSION_UPLOAD_PROGRESS`, olağandışı `PHPSESSID` parametreleri ve yükleme alanı içine gizlenmiş `<?php` etiketlerini denetler. Otomatik doğrulama betiği (`rules_selftest.py`) çalıştırıldığında **11 test senaryosunun tamamından (11/11 PASS)** başarıyla geçilmiş, normal kullanıcı dosya yükleme ve giriş isteklerinde yanlış alarm üretilmediği doğrulanmıştır. Aynı kural mantığı, laboratuvardan yakalanan doğrudan HTTP PCAP dökümü ve doğrudan oturum dosyaları üzerinde de birebir eşleşme sağlamıştır.

### 8.2 Disk Katmanı: Resmî YARA 4.5.2 Taraması

Bir sunucuda geçmişe dönük ihlal şüphesi bulunduğunda ilk kontrol edilmesi gereken dizinlerden biri PHP oturum dizinidir (`/tmp` veya `/var/lib/php/sessions`). Resmî **YARA 4.5.2** motoru, `php_uploadprogress_session_poison.yar` kuralıyla laboratuvardan elde edilen 4 doğrudan oturum dosyası ve 1 normal test dosyası üzerinde çalıştırılmıştır:

- Zararsız test işaretini taşıyan **3 zehirlenmiş oturum dosyası** eksiksiz yakalanmıştır.
- Normal oturum dosyasında **0 yanlış alarm** üretilmiştir.

Üretim sunucularında bu taramanın zamanlanmış salt okunur denetim göreviyle çalıştırılması, bellek bozulması henüz tam RCE aşamasına ulaşmadan erken uyarı üretebilir.

### 8.3 Günlük ve Süreç Katmanı: tools/log_detector.py ve Sigma

Sunucu hata günlükleri, Apache erişim kayıtları ve süreç izleme dökümlerini tek seferde taramak amacıyla geliştirilen `tools/log_detector.py` aracı beş temel anomaliyi aramaktadır:

1. Oturum nesnesi çözme hataları (`Failed to decode session object`),
2. Bellek taşması ve `zend_bailout` / OOM kayıtları,
3. PHP başlangıç ve eklenti uyarıları,
4. Şüpheli çok parçalı yükleme ve `?PHPSESSID=` erişim istekleri,
5. Web sunucusu bağlamında anormal kabuk başlatma davranışları (`SIGMA-SHELL-SPAWN`).

Araç, kendi doğrulama testlerinde **8/8** başarı sağlamış, konteyner kayıtları üzerinde **18 şüpheli bulguyu** sınıflandırarak raporlamıştır. Ayrıca kontrollü bir süreç simülasyon kaydı üzerinde normal web işlemleri temiz geçirilirken şüpheli `/bin/sh` komutu **`[CRITICAL] SIGMA-SHELL-SPAWN`** uyarısıyla yakalanmıştır.

### 8.4 Web Sunucusu Katmanı: Apache ve WordPress Uyumlu WAF Kuralları

PHP çekirdeğine ulaşmadan önce bariz kötü niyetli veya boyut olarak anormal istekleri engellemek için iki ayrı Apache koruma yapılandırması hazırlanmıştır. Genel PHP uygulamaları için tasarlanan `configs/apache-waf.conf` dosyasının temel bölümleri şöyledir:

```apache
ServerTokens Prod
ServerSignature Off

<IfModule mod_headers.c>
    Header always set X-Content-Type-Options "nosniff"
    Header always set X-Frame-Options "DENY"
</IfModule>

<Directory /var/www/html>
    AllowOverride None
    LimitRequestBody 1048576

    <IfModule mod_rewrite.c>
        RewriteEngine On
        RewriteCond %{QUERY_STRING} (^|&)PHPSESSID= [NC]
        RewriteRule ^ - [F,L]
        RewriteCond %{HTTP_USER_AGENT} (php2shell-lab/canary|sqlmap|nikto) [NC]
        RewriteRule ^ - [F,L]
    </IfModule>
</Directory>
```

WordPress ortamları için uyarlanan `configs/wordpress-waf.conf` yapılandırmasında ise `AllowOverride FileInfo`, `X-Frame-Options "SAMEORIGIN"`, herkese açık uç noktalarda `2 MB` (`2097152`), yönetim yükleme yollarında `16 MB` (`16777216`) limiti ve `xmlrpc.php` engeli uygulanmıştır:

```apache
<LocationMatch "^/wp-admin/(async-upload|media-new|update)\.php$">
    LimitRequestBody 16777216
</LocationMatch>

<Files "xmlrpc.php">
    Require all denied
</Files>
```

Canlı Apache testlerinde normal tarayıcı istekleri **`HTTP/1.1 200 OK`** alırken `?PHPSESSID=` ve bilinen otomatik tarayıcı imzaları **`403 Forbidden`**, `1,2 MB` üzeri gövdeye sahip istekler ise **`413 Request Entity Too Large`** yanıtıyla PHP'ye ulaşmadan kesilmiştir.

### 8.5 Birleşik Canlı Doğrulama

Yukarıdaki tüm tespit ve koruma araçlarını tek seferde doğrulamak amacıyla oluşturulan `savunma_test_paketi.py` paketi, beş ayrı test takımını canlı olarak çalıştırıp **`5/5 Suite`** ve **`25/25 Alt Kontrol`** başarısıyla tamamlanmıştır.

---

## 9. Kapsamlı Giderim, Sıkılaştırma ve Otomatik Denetim

Kalıcı güvenlik, yalnızca saldırı belirtilerini tespit etmekle değil kök nedeni ve gereksiz saldırı yüzeylerini sistematik biçimde daraltmakla sağlanır.

### 9.1 Kalıcı Üretim Profili (`configs/php-hardening.ini`)

Yamalı PHP sürümüne geçildikten sonra tüm üretim sunucularına uygulanması önerilen `configs/php-hardening.ini` profili aşağıdaki gibidir:

```ini
session.upload_progress.enabled = Off
session.upload_progress.cleanup = On
session.use_strict_mode = On
session.use_only_cookies = On
session.serialize_handler = php_serialize
expose_php = Off
log_errors = On
display_errors = Off
error_log = /var/log/apache2/php_error.log
```

Bu direktiflerin her biri belirli bir risk vektörünü hedef alır:
- `session.upload_progress.enabled = Off`: Erken `multipart` yükleme ilerleme oturum yazım yüzeyini kapatır.
- `session.upload_progress.cleanup = On`: Oturum ilerleme kayıtlarının işlem bitiminde diskte kalmasını önler.
- `session.use_strict_mode = On`: İstemcinin dışarıdan uydurduğu veya başlatılmamış `PHPSESSID` değerlerini reddeder.
- `session.use_only_cookies = On`: Oturum kimliklerinin URL sorgu dizgesi üzerinden taşınmasını engeller.
- `session.serialize_handler = php_serialize`: Uygulama genelinde tek tip ve güvenli serileştirme biçimini standartlaştırır.
- `expose_php = Off`: HTTP yanıt başlıklarından `X-Powered-By: PHP/...` bilgisini kaldırarak keşif zorluğu yaratır.
- `log_errors = On` ve `display_errors = Off`: Hata ayrıntılarının saldırgana değil yalnızca sunucu tarafındaki günlüklere yazılmasını sağlar.

### 9.2 Geçici Acil Durum Profili ve OPcache Dengesi

Değişiklik yönetimi, bağımlılık testi veya bakım penceresi nedeniyle PHP güncellemesi birkaç saat ya da birkaç gün ertelenmek zorundaysa `configs/php-emergency-mitigation.ini` dosyası devreye alınmalıdır. Bu profil, yukarıdaki sekiz temel ayara ek olarak geçici bir önlem niteliğinde şu satırı içerir:

```ini
opcache.enable = 0
```

OPcache'in kapatılması bellek paylaşım yüzeyini daraltarak ek bir geçici koruma katmanı sunar. Bununla birlikte OPcache normal koşullarda PHP betiklerinin derlenmiş bayt kodunu bellekte tuttuğu için kapatılması yoğun trafikli sunucularda CPU kullanımını ve yanıt sürelerini artırabilir. Dolayısıyla `opcache.enable = 0` kalıcı bir çözüm değil, yalnızca **yama uygulanana kadar** devrede tutulması gereken geçici bir acil durum frenidir. Yamalı sürüme geçildikten sonra OPcache güvenle yeniden etkinleştirilebilir.

### 9.3 tools/php_audit.php: 9 Maddelik Otomatik Denetim

Çok sayıda sunucuda yapılandırma eksiklerini gözle kontrol etmek hataya açıktır. Bu nedenle geliştirilen `tools/php_audit.php` aracı, tek komutla (`php tools/php_audit.php --docroot=/var/www/html`) dokuz kritik kontrolü otomatik değerlendirir:

| Kontrol No | Denetlenen Öğe | Başarı (`PASS`) Koşulu |
| :--- | :--- | :--- |
| **1** | `PHP_VERSION` | `8.5.12+`, `8.4.27+`, `8.3.36+` veya `8.2.35+` (EOL dallar `FAIL`) |
| **2** | `session.upload_progress.enabled` | `Off` |
| **3** | `session.upload_progress.cleanup` | `On` |
| **4** | `session.use_strict_mode` | `On` |
| **5** | `session.use_only_cookies` | `On` |
| **6** | `session.serialize_handler` | Tüm `.htaccess` ve varsayılan ayarlarda tek tip (karışık işleyici `FAIL`) |
| **7** | `expose_php` | `Off` (açık ise `WARN`) |
| **8** | `error_handling` | `log_errors = On` ve `display_errors = Off` |
| **9** | `opcache.enable` | Yamasız sürümde `0/Off` (yamalı sürümde `On` güvenli kabul edilir) |

Aracın karar mantığı beş farklı kurumsal sunucu profili üzerinde simüle edilerek doğrulanmıştır:

| Sunucu Profili | Denetim Skoru | Üretilen Karar |
| :--- | :--- | :--- |
| **1. Eski Sunucu (`8.3.35`, önlemsiz)** | `3/9` | `KRITIK (ACIL MUDAHALE)` |
| **2. Acil Durum (`8.3.35` + Acil INI)** | `8/9` | `GECICI_KORUMA (YAMA GEREKLI)` |
| **3. Yama Kuruldu, Restart Unutuldu** | `7/9` | `KRITIK (ACIL MUDAHALE)` |
| **4. Yamalı + Restart, INI Eksik** | `6/9` | `IYILESTIRME_GEREKLI` |
| **5. Kurumsal Hedef (`8.3.36` + 9/9)** | `9/9` | `TAM_UYUMLU` |

Özellikle **3. profil**, yalnızca yama paketi kurmanın yeterli olmadığını; yeniden başlatma unutulduğunda sistemin hâlen `KRITIK` risk sınıfında değerlendirildiğini net biçimde göstermektedir.

---

## 10. İlk 30 Dakika Olay Müdahale (Incident Response) Rehberi

Üretim ortamında PHP2Shell şüphesi (beklenmedik `php_error.log` bellek taşmaları, şüpheli `/tmp/sess_*` dosyaları, WAF `403`/`413` patlamaları veya anormal alt süreçler) tespit edildiğinde sistem yöneticileri **NIST SP 800-61 Rev. 2** yaklaşımına paralel aşağıdaki beş zaman dilimini uygulamalıdır:

| Zaman Dilimi | Aşama | Somut Operasyonel Adımlar |
| :--- | :--- | :--- |
| **0–5. Dakika** | **İzolasyon ve İlk Kontrol** | Şüpheli sunucuyu dış ağdan veya yük dengeleyiciden izole edin. Aktif ağ bağlantılarını ve `php-fpm` / `apache2` alt süreçlerini listeleyerek devam eden bir komut çalıştırma olup olmadığını kontrol edin. |
| **5–10. Dakika** | **Salt Okunur Delil Koruma** | Oturum dosyalarını (`/tmp/sess_*`) ve günlükleri **kesinlikle silmeyin**. `tools/collect_evidence.sh` betiğini çalıştırarak yapılandırma, günlük ve oturum örneklerini ayrı bir inceleme dizinine salt okunur biçimde yedekleyin. |
| **10–15. Dakika** | **Tarama ve Önceliklendirme** | Yedeklenen kayıtları `tools/log_detector.py`, oturum dosyalarını `yara 4.5.2` ile tarayın. Birden fazla sunucu etkilenmişse `ilk_30dk_karar_motoru.py` (6 senaryo doğrulamalı) önceliklendirme mantığını kullanın. |
| **15–25. Dakika** | **Giderim Uygulaması** | Mümkünse doğrudan yamalı PHP sürümüne geçin (`8.5.12`/`8.4.27`/`8.3.36`/`8.2.35+`). Yama hemen yapılamıyorsa `configs/php-emergency-mitigation.ini` profilini ve Apache/WordPress WAF kurallarını devreye alın. |
| **25–30. Dakika** | **Yeniden Başlatma ve Doğrulama** | Tüm web/PHP işçi servislerini yeniden başlatın (`systemctl restart php8.3-fpm apache2`), `tools/php_audit.php` ile `9/9` sonucunu teyit edin ve izleme altında kademeli olarak trafiği geri açın. |

### Olay Anında Sık Yapılan Hatalar
1. **Sunucuyu veya `/tmp` dizinini hemen temizlemek:** Olay sonrası kök neden ve etki alanı analizini imkânsız hâle getirir.
2. **Sadece PHP uygulamasının eklenti/kodunu güncellemek:** Çekirdek seviyesindeki PHP2Shell riski PHP sürümü yükseltilmedikçe kapanmaz.
3. **Yama sonrası yeniden başlatmayı atlamak:** Eski süreçler bellekte çalışmaya devam ettiğinde koruma devreye girmez.
4. **WordPress sitelerine körü körüne katı WAF kuralı koymak:** `.htaccess` kalıcı bağlantılarını veya `/wp-admin/` yüklemelerini bozarak hizmet kesintisi yaratır; bu nedenle uygulamaya uyarlanmış `configs/wordpress-waf.conf` benzeri kurallar tercih edilmelidir.

---

## 11. Sonuç, Kurumsal Öneriler ve Resmî Kaynakça

**CVE-2026-109618** ve **CVE-2026-109619** (PHP2Shell) güvenlik açıkları, modern web güvenliğinde yalnızca uygulama kaynak kodunu taramanın yeterli olmadığını; çalışma zamanı motorlarının (PHP, Node.js, Python vb.) çekirdek yaşam döngülerinin de düzenli envanter, yama ve sertleştirme süreçlerine tabi tutulması gerektiğini güçlü biçimde göstermiştir.

İzole laboratuvar doğrulamaları, izinli saldırı zinciri incelemeleri ve geliştirilen savunma araçları ışığında kurumlara şu sürdürülebilir güvenlik adımları önerilmektedir:

1. **Merkezi PHP Envanteri ve Sürüm Politikası:** Tüm fiziksel, sanal ve konteyner tabanlı PHP servislerinin tam nokta sürümleri düzenli izlenmeli; destek dışı (`<= 8.1`) sürümlerin üretimden kaldırılması için takvim belirlenmelidir.
2. **Otomatik Yama Doğrulama:** Güncelleme otomasyonları (`Ansible`, CI/CD boru hatları) paket kurulumu sonrası mutlaka servis yeniden başlatma ve `tools/php_audit.php` benzeri bir doğrulama adımını içermelidir.
3. **Standart Sertleştirme Temel Çizgisi (Baseline):** `configs/php-hardening.ini` ayarları yeni kurulan tüm PHP sunucularının varsayılan şablonuna eklenmelidir.
4. **Katmanlı Görünürlük:** Suricata ağ imzaları, zamanlanmış `yara 4.5.2` oturum taramaları ve `tools/log_detector.py` günlük alarmları merkezi SIEM altyapısına bağlanmalıdır.
5. **Uygulamalı Olay Müdahale Tatbikatları:** İlk 30 Dakika Olay Müdahale akışı düzenli masa başı ve laboratuvar tatbikatlarıyla test edilmeli; ekip üyeleri delil silmeden müdahale alışkanlığını kazanmalıdır.

### Resmî Kaynakça

1. PHP Resmî Sürüm ve Güvenlik Değişiklik Kayıtları (PHP 8.x ChangeLog): https://www.php.net/ChangeLog-8.php
2. PHP Resmî Dokümantasyonu - Oturum ve `session.upload_progress` Ayarları: https://www.php.net/manual/en/session.configuration.php
3. PHP Resmî Dokümantasyonu - OPcache Yapılandırma Ayarları: https://www.php.net/manual/en/opcache.configuration.php
4. CVE-2026-109618 Resmî Kayıt Sayfası: https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-109618
5. CVE-2026-109619 / GHSA-6wmf-4rv5-p3rp Güvenlik Danışma Kaydı: https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp
6. `mikensec/php2shell-lab` Savunma Odaklı Laboratuvar Deposu ve Tespit Kuralları: https://github.com/mikensec/php2shell-lab
7. TryHackMe - PHP2Shell (`cvephp2shell`) Eğitim Odası: https://tryhackme.com/room/cvephp2shell
8. YARA 4.5.2 Resmî Dokümantasyonu: https://yara.readthedocs.io/en/stable/
9. MITRE ATT&CK Kurumsal Matris: https://attack.mitre.org/
10. NIST SP 800-61 Rev. 2 - Bilgisayar Güvenliği Olay İşleme Rehberi: https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final
