# İP1 — Eşlenik Çok-Çıkarıcılı Referans Veri Kümesi: Tasarım

- **Tarih:** 13 Aralık 2026
- **Durum:** Onaylandı (13 Aralık 2026 — ekip onay koşullarıyla)
- **Birincil bilimsel ve metodolojik referans:** TÜBİTAK 2209-A son sürüm (`2209/2209A_SON_YUKLENECEK.pdf`), Bölüm 1.2 Hedef 1, 2.2, 2.3, 3.1 (İP1 satırı), 3.2 (İP1 riskleri). Belgede tanımlanan araştırma soruları, hipotezler, iş paketleri, denklemler, E1–E6 hata taksonomisi, lojistik regresyon / Random Forest / XGBoost modelleri, konformal kalibrasyon, hata yayılım grafiği, SHAP ön elemesi, KKS, birleşik risk skoru $S(x)$, B0–B5 karşılaştırma yöntemleri ve kapsam sınırları aynen korunur. Bilimsel yöntemi değiştirecek yeni kararlar ekip onayı olmadan alınmaz.
- **Kapsam:** Yalnızca İP1. İP2 ve İP3 ayrı tasarım dokümanlarıyla ele alınacak. Bu doküman, onların ihtiyaç duyduğu çıktıları (özellik grupları, hata etiketleri, bölme manifestosu) üretecek biçimde kurgulanmıştır.

---

## 1. Amaç ve gerekçe

Projenin çekirdek iddiası şu: akış özellikleri "doğru ölçüm" değildir, sezgisel kurallar uygulayan çıkarıcı yazılımların çıktısıdır ve bu çıktılar akış × özellik düzeyinde hatalı olabilir. Bu iddiayı sınamak için önce **gerçek** çıkarıcı hatalarının etiketli olduğu bir referans gerekir. İP1 bu referansı üretir:

> Aynı CIC-IDS2017 PCAP kaydını iki CICFlowMeter yapılandırmasıyla (orijinal ve Engelen vd. 2021 düzeltilmiş) işle, akışları eşleştir, özellik farklarını (δⱼ) hesapla, hangi değerin doğru olduğunu ham paketlerden bağımsız olarak yeniden hesaplayarak belirle.

İP2 (hata taksonomisi + enjeksiyon + referans modeller) ve İP3 (özellik güvenilirlik katmanı) bu çıktıların üzerine kurulur. İP3'ün "gerçek hatalarda AUROC ≥ 0,80" hedefi doğrudan İP1'in paket düzeyinde doğrulanmış hata etiketlerine bağlıdır.

## 2. Başarı ölçütleri (2209-A İP1 satırından)

| # | Ölçüt | Hedef |
|---|---|---|
| S1 | Çıkarıcı yapılandırması | ≥ 2 (orijinal + düzeltilmiş CICFlowMeter) |
| S2 | Akış eşleşme oranı | ≥ %90 (tanım §6.2 Adım 4) |
| S3 | Paket düzeyinde doğrulanmış akış | ≥ 1.000, tabakalı (tanım §6.2 Adım 7) |
| S4 | Özellik sözleşmesi | Belgelenmiş ve repoda sürümlü |
| S5 | Veri bölme kayıt dosyası | Sızıntısız, oturum + zaman bütünlüğü korunmuş, repoda sürümlü |

## 3. Hedefler, hedef dışı olanlar, anti-hedefler

**Hedefler**
- S1–S5'i önce bir pilot günde, ardından aynı kodla haftanın tüm günlerinde sağlamak.
- Her adımın yeniden üretilebilir olması: sabit commit'li çıkarıcı imajları, SHA-256'lı veri manifestosu, yapılandırma dosyasından okunan parametreler, sabit random seed.
- İP2/İP3'ün doğrudan tüketebileceği, belgelenmiş ara çıktı formatları.

**Hedef dışı (bu tasarımda ve genel kapsamda yok)**
- NFStream ve Zeek çıkarıcıları. 2209-A'da fizibiliteye bağlı ek olarak geçiyor. Boru hattı yeni çıkarıcı eklemeye açık tasarlanacak ama bu turda eklenmeyecek.
- Model eğitimi, hata enjeksiyonu, güvenilirlik katmanı (İP2/İP3).
- CSE-CIC-IDS2018 dış doğrulaması (İP6).
- Prototip, arayüz, servis katmanı (İP5).
- LLM tabanlı açıklama, otomatik trafik engelleme ve hasmane (adversarial) saldırılar proje kapsamına kesinlikle eklenmeyecek.
- `2209/` klasöründeki başvuru dokümanlarında herhangi bir değişiklik.

**Anti-hedefler (teknik olarak çalışsa bile başarısızlık sayılır)**
- Düzeltilmiş çıkarıcının çıktısını otomatik olarak "doğru" kabul etmek. Doğruluk yalnızca bağımsız PCAP yeniden hesabıyla belirlenir (2209-A, Denklem 1 açıklaması). Bu kural akış sınırları için de geçerlidir.
- Eşleşmeyen akışları sessizce atmak. Her eşleşmeyen akış bir neden koduyla raporlanır.
- IP adresi, port, zaman damgası, Flow ID gibi tanımlayıcıların özellik sözleşmesinde model girdisi olarak işaretlenmesi.
- Ham veri veya büyük ara çıktıların Git'e girmesi.
- Herhangi bir parametrenin (tolerans, ε, eşleşme penceresi) veriye bakılarak, özellikle test kümesine bakılarak ayarlanması. Bu parametreler önceden, gerekçesiyle sabitlenir (§6.2 Adım 3).

## 4. Kısıtlar

- **Ortam:** Windows 11, 460 GB boş disk, Python 3.13 (miniconda base), Docker 29, WSL2 Ubuntu. `tshark` yok.
- **Çıkarıcılar Java + jnetpcap tabanlıdır.** jnetpcap yerel kütüphanesi Linux x86_64 için hazır. Windows'ta derleme sorunlu olduğundan çıkarıcılar **Docker (linux/amd64)** içinde çalıştırılır. Ömer'in MacBook Air M2'sinde bu imajlar emülasyonla (yavaş) çalışır. Ağır işlemler HP OMEN'de veya bu makinede yapılmalıdır.
- **Yayımlanmış CSV'lerin sınırı:** UNB'nin `GeneratedLabelledFlows` CSV'lerinde `Timestamp` sütunu bazı günlerde saniye ve AM/PM bilgisi içermiyor, biçimi de günden güne değişiyor. Bu yüzden yayımlanmış CSV'ler üzerinden ±1 s'lik eşleme güvenilir olmaz. Ayrıca UNB CSV'leri CICFlowMeter-V3 ile üretilmiş, güncel GitHub sürümü ise V4. **Sonuç:** eşlenik referansı, iki çıkarıcıyı aynı PCAP üzerinde kendimiz çalıştırarak kuruyoruz. Yayımlanmış CSV'ler yalnızca etiket kaynağı ve tutarlılık kontrolü olarak kullanılır (§6.2 Adım 1).
- **Python sandbox notu:** Bu ortamda Python ajan sandbox'ının dışında çalıştırılmak zorunda, bu yüzden Python komutları kullanıcı onayı ister. Bu bir tasarım kısıtı değil, iş akışı notu.

## 5. Yaklaşımlar

| | Yaklaşım | Artı | Eksi |
|---|---|---|---|
| **1 (seçildi)** | **Hibrit:** Pilot günde iki CICFlowMeter da Docker'da, yerelde çalıştırılır. Eşleme, δⱼ, bölme, paket doğrulama ve sözleşme bu çıktılar üzerine kurulur. Yayımlanmış UNB ve DistriNet CSV'leri etiket ve tutarlılık kontrolü için kullanılır. Pilot geçince aynı kod diğer günlere uygulanır. | Hızlı iterasyon. Boru hattı hataları küçük veride yakalanır. Tüm ölçütler karşılanır. | Pilotun ardından ikinci bir "tam çalıştırma" turu gerekir. |
| 2 | Baştan 5 günün tüm PCAP'ini (~50 GB) indirip iki çıkarıcıyla tek seferde işlemek. | Tek geçişte nihai çıktı. | Bir boru hattı hatası saatlerce işlem kaybettirir. İlk geri bildirim çok geç gelir. |
| — (elendi) | Yalnızca Python `cicflowmeter` portu veya NFStream. | Kurulumu kolay. | 2209-A orijinal ve Engelen düzeltilmiş CICFlowMeter'ı zorunlu kılıyor. Python portu orijinal Java sürümünün hatalarını birebir üretmiyor. |

Kullanıcı 13 Aralık 2026'da Yaklaşım 1'i seçti. Ancak §4'teki zaman damgası kısıtı nedeniyle Yaklaşım 1'in ilk halindeki "hazır CSV'leri eşleştir" fikri, "pilot günde iki çıkarıcıyı kendimiz çalıştıralım" biçimine kaydırıldı. 460 GB boş disk bunu rahatça mümkün kılıyor.

## 6. Tasarım

### 6.1 Boru hattı

```mermaid
flowchart LR
    A["Veri edinimi<br/>PCAP + UNB CSV + DistriNet CSV<br/>SHA-256 manifest"] --> B1["Çıkarıcı A<br/>orijinal CICFlowMeter<br/>(Docker)"]
    A --> B2["Çıkarıcı B<br/>Engelen düzeltilmiş<br/>(Docker)"]
    B1 --> C["Kanonik şemaya eşleme<br/>(özellik sözleşmesi)"]
    B2 --> C
    B2 --> L["Etiketleme<br/>(DistriNet mantığı)"]
    C --> D["Akış eşleme<br/>5'li + başlangıç ±1 s"]
    L --> D
    D --> E["δⱼ hesabı"]
    D --> S["Oturum grupları +<br/>bölme manifestosu 60/20/20"]
    E --> F["Bölme × etiket × δ × protokol<br/>tabakalı örneklem ≥ 1.000"]
    S --> F
    F --> G["Bağımsız PCAP yeniden hesap<br/>(dpkt)"]
    G --> H["Hakemlik +<br/>hata etiketi tablosu"]
```

Bölme, örneklemden **önce** kurulur. Bölme yalnızca eşleşme gruplarına ve zamana dayanır, δ'ya ya da doğrulama sonuçlarına bakmaz. Böylece örneklem bölme bazında tabakalanabilir ve İP3'ün test kümesinde yeterli sayıda gerçek hata garanti edilir.

### 6.2 Adımlar

**Adım 0: Veri edinimi ve doğrulama**
- Pilot gün: **Çarşamba** (`Wednesday-WorkingHours.pcap`, ~13 GB; DoS Hulk/GoldenEye/slowloris/Slowhttptest + Heartbleed).
- İndirilecekler: pilot günün ham PCAP'i, aynı günün UNB `GeneratedLabelledFlows` CSV'si ve DistriNet'in aynı gün için yayımladığı düzeltilmiş CSV (erişilebiliyorsa).
- Her dosyanın SHA-256 değeri, boyutu, kaynak URL'si ve indirme tarihi `data/manifest.yaml`'a yazılır. Manifest Git'e girer, veri girmez.
- İlk kontrol olarak yayımlanmış CSV'lerdeki `Timestamp` biçimi ve çözünürlüğü raporlanır. Amaç §4'teki varsayımı doğrulamak.

**Adım 1: Çıkarıcıları çalıştırma**
- İki Docker imajı aynı Dockerfile'dan, farklı build argümanlarıyla üretilir:
  - **A (orijinal):** `ahlashkari/CICFlowMeter`, Engelen fork'unun ayrıldığı **taban commit**'e (`9d91f721cc3ef588f0d82ec0f19970660904812b`) sabitlenir.
  - **B (düzeltilmiş):** `GintsEngelen/CICFlowMeter`, DistriNet'in 2021 yılında yayımladığı PR #1–#3 düzeltmeleriyle (bulk özellikleri, Down/Up oranı, `flowLengthStats` çift sayım giderimi) uyumlaştırılan **`bdd9644d446a962dde63e44fc960d5523cf5a8f3`** commit'ine sabitlenir (13 Aralık 2026 ekip onayı — Seçenek A). Bu commit A ile birebir aynı 84 sütunluk şemayı korur; önceki `acf4e47c` sürümüne ait CSV, provenance ve karşılaştırma çıktıları silinmeden arşivde (`data/archive/extractor_b_acf4e47c/` ve `reports/ip1/archive/extractor_b_acf4e47c/`) saklanır. Yayımlanan CNS 2022 DistriNet CSV'sindeki 5 ek sütun (`Fwd RST Flags`, `Bwd RST Flags`, `ICMP Code`, `ICMP Type`, `Total TCP Flow Time`) sözleşmede duplicate olarak değil `non_canonical_extra_columns` altında belgelenir; karşılaştırma mevcut 76 kanonik özellik üzerinden yapılır.
- Gerekçe: aynı tabandan başlamak, iki çıktı arasındaki farkın yalnızca Engelen düzeltmelerinden geldiğini garanti eder. V3/V4 sürüm farkı karışmaz.
- **İzin verilen yamalar ve izlenebilirlik:** Yalnızca **çıktı biçimi** yamaları, iki imaja **aynı** şekilde uygulanır. Örnekler: başlangıç ve bitiş zamanını epoch µs olarak yazan ek sütunlar, başsız (headless) PCAP→CSV komut satırı giriş noktası, derlemeyi mümkün kılan bağımlılık düzeltmeleri. Akış oluşturma veya özellik hesaplama mantığına dokunan hiçbir yama yapılmaz. Uygulanan tüm yamalar `docker/cicflowmeter/patches/` altında ayrı dosyalar olarak tutulur; bağımlılık sürümleri, commit hash'leri, yama ve derlenen JAR/çıktı SHA-256 hash değerleri kayıt altına alınır (`reports/ip1/extractor_provenance.json`).
- Zaman aşımları iki çıkarıcıda da aynıdır ve `configs/ip1.yaml`'dan okunur: akış zaman aşımı **120 s**, aktivite zaman aşımı **5 s** (CICFlowMeter varsayılanları, CIC-IDS2017 ayarı).
- **Tutarlılık kontrolleri:**
  - **B ↔ DistriNet CSV (engelleyici teknik kontrol):** Satır sayısı farkı ≤ %1 olmalı. Ortak anahtarla eşleşen akışların ≥ %99'unda tüm özellikler sözleşme toleransı içinde aynı olmalı. **Geçmezse pilot durur.** Önce commit ve parametreler DistriNet'inkilerle hizalanmaya çalışılır. 2 iş günü içinde sağlanamazsa sapma raporlanır ve ekip onayıyla devam edilir.
  - **TÜBİTAK S2 hedefi (korunur):** Bu teknik kontrollere ek olarak Adım 4'teki ≥ %90 akış eşleşme hedefi korunur.
  - **A ↔ UNB V3 CSV:** Satır sayısı ve dakika çözünürlüğünde eşleşen akışlarda özellik uyumu yalnızca raporlanır. **Engelleyici değildir.** Amaç, A'nın yayımlanmış CIC-IDS2017'deki hata desenlerini (ör. TCP appendix'ler) ne ölçüde ürettiğini belgelemek. Fark büyükse rapora "A, V4 tabanını temsil eder" notu düşülür.

**Adım 2: Etiketleme ve İP2/İP3 veri kümesi kapsamı**
- **B merkezli birincil veri kümesi:** İP2 ve İP3 için her B akışı bir satır olarak tutulur; eşleşen A değerleri, göreli uyumsuzluklar ($\delta_j$) ve bağımsız paket doğrulama durumları aynı satıra ilişkilendirilir.
- **Temiz referans / doğrulanmamış B ayrımı:** Paket düzeyinde doğrulanan temiz referans kayıtları ile doğrulanmamış (veya `b_error` / `needs_review` işaretli) B kayıtları açık bir durum sütunuyla (`verification_status`: `verified_clean`, `verified_b_error`, `verified_needs_review`, `unverified`) birbirinden ayrıştırılır.
- B çıktısı DistriNet'in `WTMC2021-Code` deposundaki etiketleme mantığıyla etiketlenir: saldırı zaman pencereleri, IP'ler ve "Attempted" kategorisi.
- Eşleşen A akışları etiketi B'den alır. Eşleşmeyen A akışları (ör. appendix'ler) birincil modelleme kümesine girmez; İP2'deki E2 analizi için ayrı bir tabloda saklanır, ait oldukları B akışının oturum grubuna bağlanır ve aynı kuralla etiketlenir.
- Etiketler hem ikili (Benign/Attack) hem çok sınıflı (aile + "Attempted") olarak saklanır. "Attempted" akışların ikili görevde nasıl ele alınacağına İP2 karar verir. İP1 bu bilgiyi kaybetmeden saklar.

**Adım 3: Özellik sözleşmesi (kanonik şema)**
- `contracts/feature_contract.yaml` dosyası her özellik için şunları içerir:
  - `name` (kanonik ad), `source_columns` (çıkarıcı başına sütun adı), `dtype`, `unit` (µs, bayt, paket, adet/s…)
  - `definition`: özelliğin **neyi ölçmesi gerektiği**, tek cümlelik açık tanım ve `definition_source`. Öncelik sırası: (1) Engelen vd. (2021) makalesinde düzeltilmiş anlam verilmişse o, (2) CIC'nin resmi özellik açıklamaları, (3) bunlar belirsiz bırakıyorsa ekibin kendi tanımı, `definition_source: team` olarak açıkça işaretlenir. Örneğin "uzunluk" IP toplam uzunluğu mu yoksa yük (payload) mü, başlık uzunluğuna seçenekler dahil mi, Flow Bytes/s paydası saniye mi µs mi: bunların hepsi burada sabitlenir.
  - `direction` (forward/backward/both; yönün nasıl belirlendiği)
  - `aggregation` (akış geneli, aktif/boşta penceresi, bulk…)
  - `missing_behavior` (NaN, ∞, −1 gözcü değeri ne anlama gelir, nasıl temsil edilir)
  - `epsilon`: δⱼ paydasındaki, birime göre seçilmiş küçük sabit
  - `tolerance`: "eşit" sayılma toleransı. **Önceden, gerekçesiyle sabitlenir, veriye bakılarak ayarlanmaz.** Varsayılanlar: sayım alanları (paket, bayt, bayrak) için 0 (tam eşitlik). Zaman alanları için 1 µs mutlak (pcap zaman çözünürlüğü). Türetilmiş kayan noktalı alanlar (ortalama, std, oranlar) için 1e-6 göreli artı birimin `epsilon`'u. Bir özellik bu varsayımlardan saparsa gerekçesi sözleşmeye yazılır.
  - `group`: İP3 Hit Rate(3) için özellik grubu. Örnekler: `duration_iat`, `fwd_bwd_counts`, `length_stats`, `flags`, `rates`, `bulk`, `window`, `active_idle`.
  - `role` (`feature` | `identifier` | `label`). Tanımlayıcılar hiçbir zaman `feature` olamaz.
  - `verifiable`: bağımsız dpkt betiği bu özelliği yeniden hesaplayabiliyor mu?
- Sözleşme bir yükleyici ve doğrulayıcıyla kod düzeyinde zorunlu kılınır. CSV'deki her sütunun sözleşmede bir karşılığı olmalı. Karşılığı yoksa boru hattı durur. Böylece E5 şema eşleme hatası bizim kendi boru hattımızda oluşamaz.

**Adım 4: Akış eşleme**
- Anahtar: (Src IP, Src Port, Dst IP, Dst Port, Protocol) ve başlangıç zamanı farkı ≤ 1 s. Başlangıç zamanı Adım 1'deki µs çözünürlüklü ek sütundan alınır.
- ±1 s penceresi 2209-A'da önceden tanımlanmıştır ve sabittir. Veriye göre ayarlanmaz.
- İki çıkarıcı da yönü ilk paketten belirlediği için 5'li anahtar doğrudan karşılaştırılır. Ters yönlü anahtar ayrıca denenir. Bu yolla bulunan eşleşmeler `direction_flip` olarak işaretlenir (E1 adayı).
- Aynı anahtarda birden fazla aday varsa en yakın başlangıç zamanına göre 1:1 açgözlü eşleme yapılır.
- **Eşleşme oranı = eşleşen B akışı / toplam B akışı.** Referans B (düzeltilmiş) akış tanımıdır. Orijinal çıkarıcı akışı ilk FIN'de kapatıp "TCP appendix" denen kısa kuyruk akışları üretir ve bunlar 1:1 eşleşemez.
- Eşleşmeyen her akış bir neden koduyla saklanır: `tcp_appendix` (A'da, bir B akışının zaman aralığına düşen kuyruk parçası; E2 akış sınırı hatası gözlemi), `split_flow`, `no_candidate`, `time_out_of_window`.
- Çıktı: `matched_pairs.parquet`, `unmatched_a.parquet`, `unmatched_b.parquet`, `match_report.json`.

**Adım 5: δⱼ hesabı**
- Her eşleşen çift ve `feature` rolündeki her özellik için Denklem (1): δⱼ = |xⱼᴬ − xⱼᴮ| / (|xⱼᴮ| + εⱼ).
- NaN/∞ değerleri ayrı bir durum koduyla tutulur (E3 adayı) ve δ hesabına sayısal olarak katılmaz.
- Çıktı: uzun format `deltas.parquet` (pair_id, feature, x_a, x_b, delta, status) ve özellik bazında özet.

**Adım 6: Oturum grupları ve bölme manifestosu**
- Oranlar: %60 eğitim / %20 doğrulama (kalibrasyon) / %20 test.
- Önce **oturum grupları** kurulur. Aynı 5'li üzerinde zaman olarak örtüşen ya da ardışık olan tüm akışlar tek grup olur: aynı bağlantının parçaları, eşleşen A/B çiftleri, appendix'ler. Ardından her çok sınıflı etiket içinde gruplar başlangıç zamanına göre sıralanır. İlk %60 eğitim, sonraki %20 doğrulama, son %20 test olur. Böylece hem zaman sırası korunur hem de her saldırı ailesi her bölmede temsil edilir.
- Bir grup birden fazla etiket içeriyorsa çoğunluk etiketinin sırasına göre yerleşir ve raporlanır.
- Manifest şunları içerir: hem A hem B akışları için `flow_uid → (group_id, split)` eşlemesi, oluşturma parametreleri, seed ve girdi dosyalarının SHA-256'ları. Manifest Git'e girer (sıkıştırılmış CSV). Sızıntı kontrolü: hiçbir `group_id` birden fazla bölmede görünmemeli. Bu kontrol bir testle zorunlu kılınır.
- Pilot gün bölmesi **geçicidir**. Nihai bölme, tüm günler işlendikten sonra aynı kuralla yeniden üretilir.

**Adım 7: Tabakalı örneklem, bağımsız paket doğrulama ve hakemlik**
- **Örneklem (tarafsız ve hata-zenginleştirilmiş ayrı):** En az 1.000 eşleşen çift paket düzeyinde doğrulanır. Örneklem iki açık ve ayrı küme etiketiyle (`sample_kind`: `unbiased` | `error_enriched`) tutulur:
  1. **`unbiased` (tarafsız test ve genel değerlendirme örneklemi):** Her bölmede (özellikle test bölmesinde en az **300 çift** hedeflenir) doğal dağılımı bozmadan (yalnızca etiket × protokol tabakalı, $\delta$ koşulu koymadan) çekilir. İP3'ün tarafsız test değerlendirmesinde bu küme kullanılır.
  2. **`error_enriched` (hata bakımından zenginleştirilmiş örneklem):** Test bölmesinde tolerans aşımı bulunan ($\delta >$ tolerans) en az **100 çift** hedeflenir; `unbiased` örneklemde bu sayıya ulaşılmadıysa kalan kısım yalnızca `error_enriched` etiketiyle eklenir. Yeterli tolerans aşımı bulunan örnek mevcut değilse tüm uygun çiftler alınır ve durum şeffaf biçimde rapora yazılır (tolerans değiştirilmez).
  - Eğitim ve doğrulama bölmelerinden de (etiket × $\delta$ > tolerans × protokol) tabakalı olarak çekim yapılır; nadir tabakaların tamamı alınır ve toplam doğrulanmış çift sayısı ≥ 1.000 sağlanır. Seed sabittir.
- Ek olarak `tcp_appendix` nedenli eşleşmeyen A akışlarından küçük bir örneklem E2 gözlemi için doğrulanır.
- **Bağımsız referans betiği:**
  - PCAP'i `dpkt` ile **tek geçişte** okur. Yalnızca örneklemdeki akışların 5'lisine ve zaman aralığına düşen paketleri toplar.
  - **Her çıkarıcının akışını kendi sınırlarıyla doğrular.** A akışı için, A'nın başlangıç ve bitiş zamanı arasındaki paketlerden; B akışı için B'nin sınırları arasındaki paketlerden yeniden hesap yapar. Böylece özellik hesaplama hataları akış sınırı farkından ayrılır ve B'nin sınır kuralları "doğru" kabul edilmemiş olur.
  - Özellikleri CICFlowMeter kodundan değil, sözleşmedeki `definition` alanından yeniden hesaplar.
  - **Akış sınırı doğruluğu ayrıca ve bağımsız olarak** TCP belirtimine göre denetlenir: karşılıklı FIN alışverişi, iki yönden herhangi birinde RST, kapanıştan sonra gelen paketler, 120 s / 5 s zaman aşımları. Bu TCP kurallarının semantik karşılıkları, çıkarıcıların ilgili kaynak kodundan (`ahlashkari/CICFlowMeter` ve `GintsEngelen/CICFlowMeter`) teyit edilerek sözleşmeye/belgeye işlenir. Sonuç her akış için `boundary_ok` / `boundary_violation_type` olarak kaydedilir. Bu, E2 için gerçek etikettir.
- **Doğrulanmış akış tanımı (S3):** Bir çift, `verifiable: true` olan tüm özellikler hem A hem B için yeniden hesaplanabildiyse ve referans betiğinin kendi tutarlılık kontrollerinden geçtiyse "doğrulanmış" sayılır. Kontroller: paket sayısı tutarlılığı, toplam bayt = ileri + geri. Bir özellik bu çiftte hesaplanamadıysa çift sayılmaz ve nedeni raporlanır.
- **Hakemlik:** Her (çift, özellik) için sonuç şu kategorilerden biri olur:
  - `both_correct`: x_ref, A ve B'ye tolerans içinde eşit
  - `a_error`: x_ref = x_B ≠ x_A
  - `b_error`: x_ref = x_A ≠ x_B
  - `both_error_agree`: x_A = x_B ≠ x_ref. İki çıkarıcı aynı, referans farklı: büyük olasılıkla tanım uyuşmazlığı veya referans hatası.
  - `three_way_disagree`: üçü de farklı
- `both_error_agree` ve `three_way_disagree` sonuçları **hata etiketi olarak kullanılmaz**, `needs_review` ile işaretlenir. Bir özellikte bu oran > %5 ise o özellik için sözleşmedeki tanım ve referans kodu gözden geçirilir. Gözden geçirme veri üzerinde değil, tanım üzerinde yapılır ve sonuç sözleşme sürümüne yazılır.
- Çıktı: `verified_errors.parquet` (pair_id, feature, extractor, x, x_ref, abs_err, rel_err, adjudication) ve doğrulama raporu (özellik bazında hata oranı, çıkarıcı bazında hata oranı, `needs_review` oranları, doğrulanamayan özelliklerin listesi).

**Adım 8: Tüm günlere genişleme**
- Pilot S1–S5'i sağladıktan sonra aynı boru hattı Pazartesi, Salı, Perşembe ve Cuma PCAP'lerine uygulanır. Bölme yeniden üretilir. ≥ 1.000 doğrulanmış akış hedefi ve test tabanları tüm haftaya tabakalı olarak yeniden dağıtılır.

### 6.3 Repo düzeni (öneri)

```
Sezgi/
├─ configs/ip1.yaml                # tüm parametreler (zaman aşımları, ±1 s, seed, oranlar, örneklem tabanları)
├─ contracts/feature_contract.yaml
├─ docker/cicflowmeter/
│  ├─ Dockerfile                   # build-arg ile A/B
│  └─ patches/                     # yalnızca çıktı biçimi yamaları, A ve B'ye aynı
├─ src/sezgi/ip1/                  # acquire, extract, label, contract, match, delta, split, verify
├─ tests/
├─ data/                           # .gitignore: raw/, interim/, processed/
│  └─ manifest.yaml                # Git'e girer
├─ reports/ip1/                    # eşleşme, δ, doğrulama raporları (küçük, Git'e girer)
└─ docs/superpowers/specs/
```

Python ortamı: `environment.yml` ile ayrı bir conda ortamı (`sezgi`, Python 3.11; xgboost/shap uyumluluğu için 3.13 yerine). Ana kütüphaneler: pandas, pyarrow, dpkt, pyyaml, pydantic (sözleşme doğrulama), pytest.

## 7. Kararlar ve onay durumu

| Karar | Durum |
|---|---|
| Yaklaşım 1 (hibrit, pilot → tüm günler) | Onaylandı (13 Aralık 2026) |
| `2209/` Git dışında; `2209A_SON_YUKLENECEK.pdf` temel bilimsel referans | Onaylandı (13 Aralık 2026) |
| A ve B ayrı Docker ortamlarında, sabit commit'lerde; yalnızca çıktı biçimi yamaları; yamalar, bağımlılıklar ve dosya hash'leri kayıtlı | Onaylandı (13 Aralık 2026) |
| B ↔ DistriNet kontrolü engelleyici (≤ %1 satır, ≥ %99 özellik uyumu) + TÜBİTAK ≥ %90 akış eşleşme hedefi korunur; A ↔ UNB V3 yalnızca raporlanır | Onaylandı (13 Aralık 2026) |
| Pilot gün = `Wednesday-WorkingHours.pcap`; diğer günlere pilot doğrulaması sonrası geçilir | Onaylandı (13 Aralık 2026) |
| Oturum + zaman bütünlüklü ~%60/%20/%20 bölme örneklemden önce; ≥ 1.000 doğrulanmış akış; test ≥ 300 çift, ≥ 100 tolerans aşımı hedefi (yetersizse şeffaf rapor) | Onaylandı (13 Aralık 2026) |
| Hata bakımından zenginleştirilmiş örneklem (`error_enriched`) ile tarafsız test değerlendirmesi (`unbiased`) ayrı tutulur | Onaylandı (13 Aralık 2026) |
| Bağımsız doğrulama için `dpkt`; tolerans/$\varepsilon$/eşleme kuralları önceden sabit; akış sınırları bağımsız denetlenir; B otomatik doğru varsayılmaz; çözülemeyenler `needs_review`; TCP kural semantiği kaynak koddan teyit edilir | Onaylandı (13 Aralık 2026) |
| İP2/İP3 için B merkezli veri kümesi (eşleşen A, $\delta_j$ ve doğrulama durumu bağlı); temiz referans ile doğrulanmamış B kayıtları ayrıştırılır; eşleşmeyen A parçaları E2 için saklanır | Onaylandı (13 Aralık 2026) |
| Python 3.11 tabanlı `sezgi` Conda ortamı | Onaylandı (13 Aralık 2026) |
| Kapsam dışı: LLM tabanlı açıklama, otomatik trafik engelleme, hasmane saldırılar; bilimsel yöntemi değiştirecek yeni kararlar ekip onayı olmadan alınmaz | Onaylandı (13 Aralık 2026) |
| **Extractor B uyumlaştırması (Seçenek A):** Extractor B `bdd9644d446a962dde63e44fc960d5523cf5a8f3` (DistriNet 2021 PR #1–#3, 84 sütun); önceki `acf4e47c` arşivlenir; CNS 2022 5 ek sütunu `non_canonical_extra_columns` olarak belgelenir | Onaylandı (13 Aralık 2026) |
| **Karar 1 — Özellik düzeyinde maskeleme (İP2/İP3):** Yalnızca `567` satırlık `verified_clean` alt kümesiyle sınırlı kalmak yerine bağımsız doğrulamaya dayalı özellik düzeyinde maskeleme kullanılabilir; `needs_review` temiz/hatalı sayılmaz, `b_error` temiz referans olmaz, `a_error`'da B ancak bağımsız doğrulamayla destekleniyorsa temiz sayılır, doğrulanamayan `10` özellik ayrı statüdedir, doğrulanmamış B kesin temiz etiketlenmez, İP2 enjeksiyonlarında kök neden ve etkilenen bağımlı özellik başlangıç güvenilirliği kontrol edilir, İP3 koşullu regresyonda hedef+tahmin edici güvenilirliği dikkate alınır, doğrulama maskeleri çalışma zamanı girdisi olmaz, eğitim/kalibrasyon/test özellik bazlı kullanılabilir örnek sayıları ayrı raporlanır, `567` `verified_clean` yüksek güvenilirlikli kontrol alt kümesi olarak ayrıca değerlendirilir ve örneklem seçilim yanlılığı incelenir (İP2/İP3 tasarım belgelerinde açıkça tanımlanıp danışman değerlendirmesine sunulur) | Onaylandı (14 Aralık 2026) |
| **Karar 2 — Nadir saldırı sınıfları:** Mevcut oturum ve zaman bütünlüğüne dayalı haftalık veri bölmesi korunur; `Heartbleed` (`n=11`) sınıfının yalnızca eğitim kümesinde bulunması kabul edilen veri kümesi sınırlılığıdır; oturum bütünlüğü bozulmaz, yeniden rastgele bölme yapılmaz, test performansına ilişkin desteklenmeyen iddia üretilmez; çok sınıflı değerlendirmelerde test desteği bulunmayan sınıflar açıkça işaretlenir ve metrik hesaplama politikası belgelenir | Onaylandı (14 Aralık 2026) |

## 8. Builder'a bırakılanlar

- Modül ve fonksiyon adları, dosya formatı ayrıntıları (parquet şeması).
- Dockerfile'ın iç yapısı, Maven/Gradle derleme adımları.
- Özellik gruplarının kesin listesi (yukarıdaki gruplar başlangıç önerisi).
- `verifiable` özellik kümesinin kesin sınırı. En az şunları içermeli: süre, paket/bayt sayıları, paket uzunluğu istatistikleri, IAT istatistikleri, bayrak sayaçları, akış oranları.
- Raporların görsel biçimi.

## 9. Riskler (2209-A Risk Tablosu'nda İP1'e düşenler)

| Risk | B planı |
|---|---|
| PCAP boyutu / işlem süresi | Gün bazında işleme, tek geçişli dpkt okuma. 460 GB disk yeterli. |
| Eşleşme oranı < %90 | Zaman aşımı parametrelerinin ve µs zaman sütununun iki çıkarıcıda aynı olduğunu doğrula. Pencere ayarlanmaz. Eşleşmeyenlerin neden dağılımı raporlanır. 2209-A'daki B planına göre hipotezler kontrollü enjeksiyonla (İP2) sınanır. |
| Eski Java/jnetpcap derleme sorunları | Docker linux/amd64 imajı. Derleme başarısız olursa önceden derlenmiş JAR dağıtımları (repo release'leri) değerlendirilir. Yalnızca derleme/çıktı yamalarına izin var. |
| B, DistriNet CSV'sini yeniden üretemez | Commit ve parametre hizalaması (2 gün). Olmazsa sapma raporlanır, kullanıcı onayıyla devam edilir. |
| DistriNet CSV'sine erişilemez | Etiketleme, `WTMC2021-Code` mantığı yeniden uygulanarak B çıktısı üzerinde yapılır. Tutarlılık kontrolü UNB CSV'siyle sınırlı tutulur ve engelleyici olmaz. |
| Referans ile iki çıkarıcı aynı anda uyuşmaz | `needs_review` hakemliği; tanım gözden geçirmesi sözleşme sürümüne yazılır. |
| Etiket hatası / sızıntı | Bölme manifestosu, grup sızıntı testi ve SHA-256'lar sayesinde etkilenen deneyler izlenir; bölme yeniden üretilir. |
