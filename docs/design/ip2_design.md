# İP2 Tasarım Dokümanı: Hata Taksonomisi (E1–E6), Kontrollü Hata Enjeksiyon Kütüphanesi ve Referans Modeller

- **Tarih:** 15 Aralık 2026 *(Revizyon 1.1: 16 Aralık 2026 — D-IP2-1 Revize Seçenek B, Oturum-Ayrık Kalibrasyon CV, Gerçek Pilot Maliyet Güncellemesi)*
- **Branch:** `ip2` (`main` @ `1464927` üzerinden açıldı; İP1 çıktıları değiştirilmedi)
- **Bağlayıcı Bilimsel Referans:** `2209/2209A_SON_YUKLENECEK.pdf` (Bölüm 1.2 Hedef 2, Bölüm 2.2, 2.4, 2.8, 3.1, 3.2)
- **Bağlayıcı Etiket Sözleşmesi:** `contracts/label_contract.yaml` (`v2.0.0`)
- **Bağlayıcı Özellik Sözleşmesi:** `contracts/feature_contract.yaml` (`v1.0.0`)
- **Bağlayıcı Kararlar:** İP1 Kapanış Kararı 1 (Özellik Düzeyinde Maskeleme) ve Karar 2 (Nadir Saldırı Sınıfları — 14 Aralık 2026); İP2 Tasarım Onayı D-IP2-1..D-IP2-5 (15 Aralık 2026); D-IP2-1 Revize Seçenek B ve Geliştirme-Verisi Kalibrasyon Protokolü Onayı (16 Aralık 2026)

---

## 1. Amaç, Kapsam ve Kesin Sınırlar

### 1.1 Amaç
İP2 iki temel bilimsel çıktıyı tekrarlanabilir, sızıntısız ve İP3/İP4'e doğrudan beslenebilir sözleşmelerle üretir:
1. **Hata Taksonomisi (E1–E6) ve Kontrollü Hata Enjeksiyon Kütüphanesi (`src/sezgi/ip2/injection/`):** Gerçekçi çıkarıcı hatalarını `E1, E3, E4, E5` türlerinde, 4 hata oranı ($\rho \in \{0.01, 0.05, 0.10, 0.20\}$), 3 şiddet düzeyi (`low`, `medium`, `high`), tekli/çoklu özellik bozulması ve iki mod (`raw`, `physically_consistent`) altında deterministik olarak enjekte eden, %100 birim test kapsamlı kütüphane. `E2` ve `E6` yalnızca İP1 çoklu-çıkarıcı çıktılarında gözlemsel olarak incelenir; sentetik enjekte edilmez.
2. **Referans Saldırı Tespit Modelleri (`src/sezgi/ip2/models/`):** Lojistik Regresyon (LR), Random Forest (RF) ve XGBoost sınıflandırıcılarının ikili (birincil) ve 9 sınıflı saldırı ailesi (ikincil) görevlerinde, 5 sabit rastgele tohumla (`42, 123, 2026, 3407, 7777`), sınıf ağırlıklarıyla (SMOTE olmadan), port ablation (`without_ports` vs `with_ports`) ile sızıntısız eğitilmesi, doğrulama kalibrasyonu ve raporlanması.

### 1.2 Kapsam Dışı (Non-Goals & Anti-Goals)
- **Kapsam Dışı:** İP3 güvenilirlik katmanı (protokol kuralları, konformal regresörler, birleştirici), İP4 KKS / SHAP ön elemesi / birleşik risk skoru $S(x)$, İP5 prototip, İP6 dış veri kümesi (CSE-CIC-IDS2018), LLM açıklaması, otomatik trafik engelleme, hasmane (adversarial) saldırılar.
- **Anti-Goals (Kesin Yasaklar):**
  - İP1 haftalık bölme manifestosunu (`data/splits/weekly_split_manifest.csv.gz`) değiştirmek veya seed'e bağlı yeniden bölmek.
  - Bağımsız `dpkt` doğrulama maskelerini model girdisi yapmak.
  - Enjeksiyon sırasında gerçek saldırı etiketini değiştirmek veya özellik hata etiketi ile saldırı sınıfı etiketini karıştırmak.
  - `needs_review` veya `b_error` hücrelerini temiz referans kabul etmek.
  - Test kümesini hiperparametre seçimi, eşik belirleme veya olasılık kalibrasyonu için kullanmak.
  - Ana deneylerde SMOTE veya P2/P3 etiket politikaları için ek model eğitimi başlatmak.

---

## 2. Değerlendirilen Mimari Yaklaşımlar ve Seçim Gerekçesi

| Yaklaşım | Açıklama | Avantaj / Dezavantaj | Karar |
|---|---|---|---|
| **A. Materyalize Disk Enjeksiyonu** | Her `4 tür × 4 oran × 3 şiddet × 2 mod × 2 arity × 5 seed` kombinasyonu (960 senaryo) için tüm 420k satırlık test Parquet dosyasını diske yazmak. | İncelemesi basit; ancak ~450 GB+ disk tüketir ve 16 GB RAM'li makinelerde I/O darboğazı yaratır. | **Elendi** |
| **B. Sözleşme-Odaklı Deterministik Akış Enjeksiyonu + Sürümlü Paketler (Seçilen)** | Enjeksiyon operatörleri deterministik `seed + scenario_id` ile çalışma zamanında (on-the-fly) veya hafif **delta/maske manifestoları** olarak üretilir; yalnızca seçili standart kıyaslama senaryoları ile `567` `verified_clean` kontrol alt kümesi diske yazılır. Modeller sürümlü paket (`model + preprocessor + calibrator + feature_allowlist + metadata.json`) olarak saklanır. | Disk maliyeti `< 2 GB`, RAM `< 4 GB`, %100 bit düzeyinde tekrarlanabilir (`seed` + `scenario_id` ile aynı bozulmuş matris her an yeniden üretilir), İP3/İP4 için temiz sözleşme sunar. | **Seçildi** |
| **C. Monolitik Notebook / Tek Betik** | Tüm enjeksiyon ve eğitim kodunu tek bir deney betiğinde toplamak. | Hızlı başlangıç sağlar; ancak 2209-A'nın *"kütüphane birim testlerinin %100'ü başarılı"* ve İP3/İP4/İP5 yeniden kullanım şartlarını bozar. | **Elendi** |

---

## 3. Sınıflandırma ve Etiketleme Politikası (`contracts/label_contract.yaml`)

### 3.1 Dokuz Kanonik Saldırı Ailesi ve Korunan Sütunlar
Orijinal 25 sınıflı İP1 etiketleri **asla silinmez**. İP2 etiketleme modülü her akış için beş sütunu ayrı ayrı korur:
1. `label_original`: `weekly_b_centric_dataset.parquet` içindeki ham 25 sınıflı etiket.
2. `attack_family`: 9 kanonik aileden biri (`Benign`, `DoS`, `DDoS`, `PortScan`, `BruteForce/Patator`, `WebAttack`, `Bot`, `Infiltration`, `Heartbleed`). `is_attempted=True` akışlarında dahi temel saldırı ailesi burada korunur.
3. `is_attempted`: Akışın başarısız/girişim (`Attempted`) olup olmadığını gösteren boolean bayrak.
4. `label_binary`: Aktif politikaya göre türetilen ikili hedef (`Benign` / `Attack` veya P3'te hariç).
5. `label_multiclass`: Aktif politikaya göre türetilen 9 sınıflı hedef.

**Sıfır Sessiz Varsayılan Kuralı (`fail_on_unmapped: true`):** `contracts/label_contract.yaml` dışındaki herhangi bir etiket değeri sessizce `Benign` veya `Other` yapılmaz; doğrudan `ValueError` fırlatılır.

### 3.2 Etiket Politikaları (`P1-CNS2022`, `P1-WTMC2021`, `P2`, `P3`) — D-IP2-1 Revizyonu (16 Aralık 2026)
Keşifsel İP2 pilotunda (`seed=42`, `without_ports`, `P1-WTMC2021`) Perşembe günündeki **71.657** `Infiltration - Portscan` akışının WTMC 2021 pencere kurallarıyla `Benign` etiketlenip tamamının `val_calib` içine düşmesi sonucu `IsotonicRegression` kalibrasyonunun çöktüğü (LR FNR `%0,98 → %69,81`) ampirik olarak saptanmıştır. Bu bulgu üzerine **D-IP2-1 Revize Seçenek B** kabul edilmiştir:
- **İP1 Veri Bütünlüğü:** `weekly_b_centric_dataset.parquet`, ham PCAP dosyaları, çıkarıcı çıktıları ve `weekly_split_manifest.csv.gz` **hiçbir şekilde değiştirilmez**. Tüm etiket dönüşümleri yalnızca sürümlü İP2 etiketleme katmanında (`src/sezgi/ip2/labels.py`, `contracts/label_contract.yaml v2.0.0`) uygulanır.
- **`P1-CNS2022` (`Attempted → Benign`, CNS 2022 referans etiketleri) — Ana Deney Protokolü Adayı:** DistriNet CNS 2022 referans CSV'leriyle `(day, flow_id, start_epoch_us)` mikrosaniye düzeyinde bire-bir eşleştirme (`2.099.099` `matched_exact` + `10` `matched_multi_consistent` = `2.099.109` akış, `%99,919` kapsama, `0` `ambiguous_conflict`). Eşleşmeyen `1.705` akış (`%0,081`, `unmatched_no_cns`) sessiz varsayılan etiket almadan açıkça dışlanır ve `ip2_label_disagreement_audit.csv` içinde belgelenir. `Infiltration - Portscan` akışları, akış-tabanlı NIDS'in gözlemlediği davranış türü gereği `attack_family = "PortScan"` ve `behavior_type = "PortScan"` olarak eşlenirken, orijinal kampanya bağlamı `attack_context_original = "Infiltration"` alanında korunur.
- **`P1-WTMC2021` (`Attempted → Benign`, İP1 WTMC 2021 etiketleri) — Karşılaştırma Protokolü:** İP1'in deterministik WTMC 2021 etiketlerini (`2.100.814` akış) korur; etiket kaynağı duyarlılığını ölçmek için `P1-CNS2022` ile paralel raporlanır.
- **`P2` (`Attempted → attack_family`) ve `P3` (`Attempted → Excluded`) — Opsiyonel Duyarlılık Analizi:** Sözleşme ve testlerde korunur; şimdilik ek model eğitimi başlatılmaz.
- **Korunan Provenance Sütunları (Model Girdisi Yasaklı):** `label_wtmc2021`, `label_cns2022`, `label_source`, `label_disagreement`, `label_match_status`, `attack_family`, `is_attempted`, `attack_context_original`, `behavior_type`.

### 3.3 CNS 2022 `Attempted Category` Semantik Doğrulaması
`data/raw/{monday..friday}/*.csv` (`2.099.976` satır) üzerinde doğrudan doğrulanan DistriNet CNS 2022 `Attempted Category` kodları `contracts/label_contract.yaml` içine işlenmiştir:
- `-1` (`2.088.096`): Attempted değil (`BENIGN` veya etkin saldırı).
- `0` (`4.803`): İleri yönde yük yok / tamamlanmamış TCP el sıkışması veya yük öncesi reddedilen bağlantı.
- `1` (`4.067`): `Botnet - Attempted` (ARES C2 sunucusu erişilemez).
- `2` (`23`): Bağlantı sıfırlama / sunucu hatası.
- `3` (`27`): `SSH-Patator - Attempted` (tamamlanmamış SSH kimlik doğrulama).
- `4` (`75`): Uygulama/HTTP katmanı reddi (`DoS Hulk/Slowhttptest/Slowloris`, `Web Brute Force`).
- `5` (`138`): `DoS Slowloris - Attempted` (eksik başlık zaman aşımı).
- `6` (`2.804`): `DoS Slowhttptest - Attempted` (başarısız slow-HTTP bağlantısı).

> **Önemli Fark (Danışman Onay Maddesi `D-IP2-1`):** İP1'de `src/sezgi/ip1/label.py` WTMC 2021 deterministik kurallarıyla (saldırı penceresi + sıfır ileri yüklü TCP) `9.144` Attempted akışı üretmiştir; dış CNS 2022 CSV'sinde ise uygulama katmanı kodları (özellikle Cat 1 Botnet ve Cat 6 Slowhttptest) nedeniyle `11.880` Attempted satırı vardır. İP2 ana deneyleri dış eşleme hatası üretmemek için İP1'in deterministik `weekly_b_centric_dataset.parquet` etiketlerini kullanır; bu fark şeffaf biçimde belgelenir.

### 3.4 Nadir Saldırı Sınıfları ve `Heartbleed` Politikası (Karar 2)
`Heartbleed` (`train: 11`, `val: 0`, `test: 0`) mevcut oturum/zaman bölmesinde yalnızca eğitimdedir. Bölme bozulmaz; çok sınıflı değerlendirmede iki makro-F1 birlikte raporlanır:
- **`macro_f1_supported` (8 sınıf):** `test_support > 0` olan 8 sınıf üzerinden (birincil çok sınıflı özet).
- **`macro_f1_all9` (9 sınıf):** `Heartbleed` için `zero_division=0` ve `zero_test_support=true` bayrağıyla tam tablo.

---

## 4. Taslak Model Özellik İzin Listesi (Feature Allowlist)

`contracts/feature_contract.yaml` (`v1.0.0`) içindeki **76 kanonik özellik** 9 gruba ayrılır:

| Grup | Sayı | Doğrulanabilirlik (`dpkt`) | Özellikler |
|---|---:|---|---|
| `duration_iat` | 15 | 15/15 doğrulanabilir | `flow_duration`, `flow_iat_{mean,std,max,min}`, `fwd_iat_{tot,mean,std,max,min}`, `bwd_iat_{tot,mean,std,max,min}` |
| `fwd_bwd_counts` | 6 | 6/6 doğrulanabilir *(1 artık hata)* | `tot_fwd_pkts`, `tot_bwd_pkts`, `totlen_fwd_pkts`, `totlen_bwd_pkts`, `down_up_ratio`, `fwd_act_data_pkts` *(artık hata: %52,89 `needs_review`)* |
| `length_stats` | 16 | 16/16 doğrulanabilir | `{fwd,bwd}_pkt_len_{max,min,mean,std}`, `pkt_len_{min,max,mean,std,var}`, `pkt_size_avg`, `{fwd,bwd}_seg_size_avg` |
| `rates` | 4 | 4/4 doğrulanabilir | `flow_byts_s`, `flow_pkts_s`, `fwd_pkts_s`, `bwd_pkts_s` |
| `flags` | 12 | 12/12 doğrulanabilir | `{fwd,bwd}_{psh,urg}_flags`, `{fin,syn,rst,psh,ack,urg,cwe,ece}_flag_cnt` |
| `header_window` | 5 | 5/5 doğrulanabilir *(1 artık hata)* | `{fwd,bwd}_header_len`, `init_fwd_win_byts`, `init_bwd_win_byts` *(artık hata: %30,95 `needs_review`)*, `fwd_seg_size_min` |
| `active_idle` | 8 | 8/8 doğrulanabilir | `active_{mean,std,max,min}`, `idle_{mean,std,max,min}` |
| `bulk` | 6 | **0/6 doğrulanamaz (ayrı statü)** | `{fwd,bwd}_byts_b_avg`, `{fwd,bwd}_pkts_b_avg`, `{fwd,bwd}_blk_rate_avg` |
| `subflow` | 4 | **0/4 doğrulanamaz (ayrı statü)** | `subflow_{fwd,bwd}_{pkts,byts}` |

### 4.1 İki İzin Listesi Profili (Port Ablation)
1. **`without_ports` (Birincil — 77 özellik):** 76 kanonik davranışsal özellik + `protocol` (one-hot/kategorik kodlu, yalnızca `train`'den öğrenilir; TCP/UDP/Other). `src_port` ve `dst_port` **hariçtir**.
2. **`with_ports` (Port Ablation — 79 özellik):** `without_ports` + `src_port` + `dst_port` (2209-A Bölüm 2.2 gereği port özelliklerinin etkisi ayrı ablation deneyiyle ölçülür).

### 4.2 Kesin Yasaklı Sütunlar (Model Girdisi Olamaz)
- **Tanımlayıcılar ve Zaman Damgaları:** `flow_id`, `src_ip`, `dst_ip`, `timestamp_str`, `start_epoch_us`, `end_epoch_us`, `day`, `weekly_pair_id`, `weekly_group_id`, `weekly_split`, `pilot_inspected_session`, `pilot_day_session`, `independent_test_eligible`.
- **Doğrulama Maskeleri ve Hata Etiketleri (Karar 1):** `sample_kind`, `s3_verified`, `a_has_error`, `b_has_error`, `has_needs_review`, `boundary_ok_b`, `boundary_violation_type_b`, `verification_status` ve tüm İP2 enjeksiyon maskeleri.
- **Hedef Etiketler:** `raw_label`, `label_original`, `attack_family`, `is_attempted`, `label_binary`, `label_multiclass`.

> **Not (`bulk` ve `subflow` 10 doğrulanamayan özellik — Danışman Onay Maddesi `D-IP2-2`):** Ana referans modellerde 2209-A'nın tam kanonik vektör tanımıyla uyumlu olarak 76 özellik korunur; ancak bu 10 özellik `feature_verifiability_status = "non_verifiable"` etiketiyle ayrı izlenir ve İP2/İP3 hata enjeksiyonu doğrulama etiketlemesinde kesin temiz referans olarak işaretlenmez.

---

## 5. Bilimsel Güvenlik Kuralları ve Doğrulama Bölmesi Ayrıştırması

### 5.1 Doğrulama Bölümünün Ayrıştırılması (`val_select` vs `val_calib`)
`weekly_split == "val"` bölmesi (`420.265` akış, `411.638` benzersiz `weekly_group_id`) iki farklı amaçla kullanılacaktır: (1) hiperparametre ve karar eşiği seçimi, (2) olasılık kalibrasyonu (ve İP3 konformal kalibrasyonu). Aynı satırların hem model seçimi hem kalibrasyon için kullanılmasını önlemek amacıyla `val` bölmesi, **oturum bütünlüğü (`weekly_group_id`) ve kronolojik sıra korunarak** iki ayrık alt kümeye bölünür:
- **`val_select` (%50 `val`, ~210.132 akış):** Her gün/saldırı katmanı içinde ilk %50 kronolojik `weekly_group_id` bloğu — yalnızca hiperparametre seçimi ve karar eşiği belirleme için.
- **`val_calib` (%50 `val`, ~210.133 akış):** İkinci %50 kronolojik `weekly_group_id` bloğu — yalnızca olasılık kalibrasyonu (Platt / isotonic denetimi, Brier/ECE) ve İP3 konformal kalibrasyon skoru hesabı için.
- **Değişmezler:** `groups(val_select) ∩ groups(val_calib) = ∅`, `test` bölmesine hiçbir şekilde dokunulmaz, bu ayrım deterministik olarak `data/splits/ip2_val_partition.parquet` dosyasına kaydedilir.
- **`(day, attack_family)` Katmanlı Ayrım vs Global Kronolojik Ayrım Farkı (Sızıntı ve Destek Denetimi):**
  - Global kronolojik (`day`-only, katmansız) %50/%50 ayrım uygulandığında, CIC-IDS2017'de tek zaman penceresine sıkışan saldırı aileleri yalnızca tek bir yarıya düşmektedir (`val_select` içinde `DDoS = 0`, `Infiltration = 0`, `Heartbleed = 0`; `val_calib` içinde `WebAttack = 0`, `Bot = 0`, `Heartbleed = 0`). Bu durum hem model seçimini hem çok sınıflı kalibrasyonu kör bırakmaktadır.
  - `(day, attack_family)` katmanlı kronolojik oturum ayrımı ise her `(gün, sınıf)` bloğu içinde kendi kronolojik sırasını ve `%100` oturum-ayrıklığını (`session_overlap = 0`) koruyarak 8 test-destekli sınıfın tamamını hem `val_select` hem `val_calib` içinde temsil eder.
  - **Önemli Not (`P1-CNS2022` altında mevcut `ip2_val_partition.parquet` etkisi):** Mevcut `ip2_val_partition.parquet` WTMC2021 etiketleriyle üretildiği için Perşembe'deki `71.657` `Infiltration - Portscan` akışının tamamı `val_calib` içine düşmekte (`val_calib` Attack oranı `%54,9`, `train/val_select/test` `%20,6`), bu da `val_calib` üzerinde sınıf ön-olasılığı (prior) kayması yaratmaktadır. `P1-CNS2022` ile yeniden katmanlandığında (`stratified_cns_rebuilt`, haftalık `train/val/test` üyeliği sabit kalmak şartıyla) `val_select` (`51.720` PortScan) ve `val_calib` (`51.734` PortScan) dengelenmektedir; ancak her iki senaryoda da `val` içindeki toplam Perşembe PortScan yoğunluğu `train`/`test`'ten yüksektir (`ip2_label_policy_comparison.md` belgesinde ayrıntılı analiz edilmiştir).

### 5.2 Sızıntısız Ön İşleme (Yalnızca `train`'den Öğrenilir)
İP1 denetiminde Extractor B'de doğal olarak sonlu-olmayan ve negatif değerler saptanmıştır: `flow_byts_s` (`602` NaN, `191` Inf), `flow_pkts_s` (`793` Inf, `31` negatif), `flow_duration` (`31` negatif), `flow_iat_{mean,std,max,min}` (`252` NaN, `2.922` negatif `flow_iat_min`).
- **Sızıntısız Kural:** `±inf` değerleri `NaN`'a çevrilir, `SimpleImputer(strategy="median")` ve (LR için) `StandardScaler()` parametreleri **yalnızca `train`** üzerinde `fit` edilir; `val_select`, `val_calib` ve `test`'e yalnızca `transform` uygulanır.
- **Doğal vs Sentetik Hata Ayrımı:** Enjeksiyon kütüphanesi ön işleme **öncesinde** ham B özellik uzayında çalışır (böylece E3 `inf`/`NaN`/`-1` artefaktları gerçekçi biçimde modele ulaşır ve modelin ön işleme hattının bu artefaktlara tepkisi de gerçekçi olarak ölçülür).

### 5.3 Karar 1 (Özellik Düzeyinde Maskeleme) ve 567 `verified_clean` Kontrol Alt Kümesi
- `weekly_verified_errors.parquet` (`extractor == "extractor_b"`, `346.764` hücre) üzerinden her `(weekly_pair_id, feature)` hücresi için güvenilirlik durumu çıkarılır:
  - `clean_verified`: `adjudication == "both_correct"` **veya** (`adjudication == "a_error"` ve `is_error == False` ve `needs_review == False`, yani B bağımsız `dpkt` ile doğrulanmış).
  - `natural_b_error`: `adjudication == "b_error"`.
  - `needs_review`: `adjudication ∈ {"both_error_agree", "three_way_disagree"}`.
  - `unverified`: `s3_verified == False` (doğrulanmamış B kaydı — **kesin temiz referans olarak etiketlenmez**, operasyonel/enjeksiyon havuzu olarak ayrı statüde raporlanır).
  - `non_verifiable`: `bulk` (6) ve `subflow` (4) özellikleri.
- **İP2 Enjeksiyon Güvenilirlik Kontrolü:** Bir akışta kök neden özelliği $j$ ve fiziksel tutarlı modda etkilenen bağımlı özellikler $D(j)$ seçilirken, doğrulanan alt kümede `needs_review` veya `natural_b_error` statüsündeki hücreler temiz başlangıç referansı olarak kullanılmaz.
- **Kontrol Alt Kümesi:** `weekly_verified_clean_reference.parquet` (`567` satır) üzerinde enjeksiyon ve model değerlendirmesi **ayrı bir yüksek güvenilirlikli kontrol raporu** olarak ayrıca çalıştırılır; tam küme ile arasındaki seçilim yanlılığı (`selection_bias_audit`) incelenir.

---

## 6. Hata Taksonomisi (E1–E6) ve Enjeksiyon Operatörlerinin Matematiksel Tanımları

| Kod | Hata Türü | İP2 Modu | Etkilenen Özellik Grupları |
|---|---|---|---|
| **E1** | Yön atama hatası | **Sentetik enjeksiyon** | `fwd_bwd_counts`, `length_stats`, `duration_iat` (Fwd/Bwd IAT), `flags` (Fwd/Bwd), `header_window` |
| **E2** | Akış sınırı hatası (bölünme/birleşme) | **Yalnızca gözlemsel** (`weekly_unmatched_a_e2.parquet`, 770.250 parça) | `duration_iat`, `fwd_bwd_counts`, `flags` |
| **E3** | Türetilmiş oran / sayısal artefakt | **Sentetik enjeksiyon** | `rates` (`flow_byts_s`, `flow_pkts_s`, `fwd_pkts_s`, `bwd_pkts_s`), `header_window` (`init_fwd_win_byts`, `init_bwd_win_byts`), `duration_iat` |
| **E4** | Birim / ölçek uyumsuzluğu | **Sentetik enjeksiyon** | `duration_iat` (15), `rates` (4), `active_idle` (8) |
| **E5** | Şema eşleme hatası | **Sentetik enjeksiyon** | Herhangi bir doğrulanabilir özellik çifti |
| **E6** | Yakalama kaynaklı bozulma | **Yalnızca gözlemsel** (İP1 gerçek çıkarıcı farkları) | `duration_iat` (std/max), `length_stats` |

### 6.1 Ortak Enjeksiyon Parametreleri
- **Hata oranı:** $\rho \in \{0.01, 0.05, 0.10, 0.20\}$ (seçilen akışların oranı).
- **Şiddet düzeyi:** $\lambda \in \{\text{low}, \text{medium}, \text{high}\}$.
- **Bozulma aritesi:** `single` (akış başına 1 kök neden / 1 hata olayı) ve `multi` (akış başına eşzamanlı $m \in \{2, 3\}$ bağımsız kök neden).
- **Tutarlılık modu:**
  - `raw`: Yalnızca hedef/kök özellikler değiştirilir; türetilmiş özellikler eski değerinde kalır.
  - `physically_consistent`: Kök özellik değiştikten sonra deterministik bağımlılık grafiğindeki türetilmiş özellikler yeniden hesaplanır (gerçekçi, saptanması zor hatalar).

### 6.2 Operatörlerin Matematiksel Tanımları

#### (1) E1 — Yön Atama Hatası (`DirectionSwapOperator`)
İleri (`fwd`) ve geri (`bwd`) yön çiftleri $\mathcal{P}_{\text{dir}} = \{(\text{tot\_fwd\_pkts}, \text{tot\_bwd\_pkts}), (\text{totlen\_fwd\_pkts}, \text{totlen\_bwd\_pkts}), (\text{fwd\_pkt\_len\_max}, \text{bwd\_pkt\_len\_max}), (\text{fwd\_pkt\_len\_min}, \text{bwd\_pkt\_len\_min}), (\text{fwd\_pkt\_len\_mean}, \text{bwd\_pkt\_len\_mean}), (\text{fwd\_pkt\_len\_std}, \text{bwd\_pkt\_len\_std}), (\text{fwd\_iat\_tot}, \text{bwd\_iat\_tot}), (\text{fwd\_iat\_mean}, \text{bwd\_iat\_mean}), (\text{fwd\_iat\_std}, \text{bwd\_iat\_std}), (\text{fwd\_iat\_max}, \text{bwd\_iat\_max}), (\text{fwd\_iat\_min}, \text{bwd\_iat\_min}), (\text{fwd\_psh\_flags}, \text{bwd\_psh\_flags}), (\text{fwd\_urg\_flags}, \text{bwd\_urg\_flags}), (\text{fwd\_header\_len}, \text{bwd\_header\_len}), (\text{fwd\_pkts\_s}, \text{bwd\_pkts\_s}), (\text{fwd\_seg\_size\_avg}, \text{bwd\_seg\_size\_avg}), (\text{init\_fwd\_win\_byts}, \text{init\_bwd\_win\_byts})\}$:
- **`low` (kısmi yön karışması):** Seçilen yönlü sayısal çiftlerde $\alpha = 0.25$ oranında çapraz karışım:
  $$x'_{f} = (1 - \alpha) x_{f} + \alpha x_{b}, \quad x'_{b} = \alpha x_{f} + (1 - \alpha) x_{b}$$
  (paket sayıları tam sayıya yuvarlanır, toplam paket $N_{\text{tot}} = x_f + x_b$ korunur).
- **`medium` (baskın yön bozulması):** $\alpha = 0.50$ (simetrik çökme — Rassam & Alasaly 2026 varyans kaybı etkisini modeller).
- **`high` (tam yön ters çevirme):** $\alpha = 1.0$: $(x'_f, x'_b) = (x_b, x_f)$.
- **`physically_consistent` yayılımı:**
  $$\text{down\_up\_ratio}' = \begin{cases} \lfloor x'_{\text{bwd\_pkts}} / x'_{\text{fwd\_pkts}} \rfloor & x'_{\text{fwd\_pkts}} > 0 \\ 0 & \text{aksi halde} \end{cases}, \quad \text{fwd\_pkts\_s}' = \frac{x'_{\text{fwd\_pkts}}}{d_{\text{s}}}, \quad \text{bwd\_pkts\_s}' = \frac{x'_{\text{bwd\_pkts}}}{d_{\text{s}}}$$
  (burada $d_{\text{s}} = \text{flow\_duration} / 10^6$).

#### (2) E3 — Türetilmiş Oran / Sayısal Artefakt (`NumericalArtifactOperator`)
- **`low` (gözcü / sınır kayması):** `init_fwd_win_byts` veya `init_bwd_win_byts` $\leftarrow -1$ (eski CICFlowMeter gözcü değeri) **veya** `flow_duration` $\leftarrow 0$ kaynaklı oran doygunluğu ($x_{\text{rate}}' = 10^6 \cdot \text{num}$).
- **`medium` (negatif / eksik artefakt):** Hedef özellikte `NaN` veya negatif işaret çevirme $x'_j = -|x_j| - 1$ (Engelen vd. 2021 negatif süre/IAT artefaktı).
- **`high` (sıfıra bölme / taşma):** `flow_byts_s` ve/veya `flow_pkts_s` $\leftarrow +\infty$ (`np.inf`), veya `flow_duration` $\leftarrow 0$.
- **`physically_consistent` yayılımı:** Eğer kök neden `flow_duration` $\leftarrow 0$ ise tüm türetilmiş hızlar (`flow_byts_s`, `flow_pkts_s`, `fwd_pkts_s`, `bwd_pkts_s`) IEEE-754 bölme kuralıyla (`num / 0.0` → `inf` veya `0/0` → `NaN`) eşzamanlı güncellenir.

#### (3) E4 — Birim / Ölçek Uyumsuzluğu (`UnitScaleOperator`)
Zaman tabanlı özellikler ($\mu\text{s} \leftrightarrow \text{ms} \leftrightarrow \text{s}$) ve hız tabanlı özellikler ($\text{bayt/s}$, $\text{paket/s}$):
- Ölçek çarpanı $c(\lambda) \in \{10^{\pm 1} \text{ (low)},\; 10^{\pm 3} \text{ (medium: }\mu\text{s}\leftrightarrow\text{ms)},\; 10^{\pm 6} \text{ (high: }\mu\text{s}\leftrightarrow\text{s)}\}$:
  $$x'_j = c(\lambda) \cdot x_j$$
- **`physically_consistent` yayılımı:** Zaman birimi $c$ ile ölçeklendiğinde (`flow_duration' = c \cdot flow_duration` ve tüm IAT/active/idle zaman özellikleri $c$ ile ölçeklendiğinde), hız özellikleri ters ölçekle güncellenir:
  $$\text{rate}' = \frac{\text{rate}}{c(\lambda)} \quad (\text{flow\_byts\_s}, \text{flow\_pkts\_s}, \text{fwd\_pkts\_s}, \text{bwd\_pkts\_s})$$

#### (4) E5 — Şema Eşleme Hatası (`SchemaMappingOperator`)
Aynı veya farklı gruplardan bir özellik çiftinin $(j, k)$ yanlış eşlenmesi veya çift sütun kopyalaması:
- **`low` (grup-içi yakın sütun takası):** Aynı özellik grubundan iki sütun takas edilir (ör. `fwd_pkt_len_mean` $\leftrightarrow$ `fwd_pkt_len_std`, veya `flow_iat_mean` $\leftrightarrow$ `fwd_iat_mean`).
- **`medium` (çift sütun üzerine yazma):** Bir sütunun değeri aynı/komşu gruptaki başka bir sütunun üzerine yazılır ($x'_j \leftarrow x_k$; UNB V3 `Fwd Header Length.1` benzeri).
- **`high` (grup-arası çapraz sütun takası):** Farklı birimli/anlamlı iki gruptan sütunlar takas edilir (ör. `flow_duration` $\leftrightarrow$ `totlen_fwd_pkts`).
- **`physically_consistent` yayılımı:** Eğer kök takas `totlen_fwd_pkts`, `totlen_bwd_pkts`, `tot_fwd_pkts`, `tot_bwd_pkts` veya `flow_duration` sütunlarından birini değiştirmişse, bağımlı oranlar (`flow_byts_s`, `flow_pkts_s`, `fwd_pkts_s`, `bwd_pkts_s`, `down_up_ratio`, `fwd_pkt_len_mean`, `bwd_pkt_len_mean`, `pkt_size_avg`) yeni kök değerlerden deterministik olarak yeniden hesaplanır.

---

## 7. Referans Modeller ve İP2 Deney Matrisi

### 7.1 Model Mimarileri ve Sınıf Dengesizliği
- **Logistic Regression:** `StandardScaler` + `LogisticRegression(class_weight="balanced", solver="lbfgs", max_iter=1000, C ∈ {0.1, 1.0, 10.0})`.
- **Random Forest:** `RandomForestClassifier(class_weight="balanced_subsample", n_estimators=200, max_depth ∈ {16, 24, None}, min_samples_leaf ∈ {2, 5}, n_jobs=-1)`.
- **XGBoost:** `XGBClassifier(tree_method="hist", n_estimators=300, max_depth ∈ {6, 8}, learning_rate ∈ {0.05, 0.1}, subsample=0.8, colsample_bytree=0.8, n_jobs=-1)` — ikilide `scale_pos_weight = n_neg / n_pos` (yalnızca `train`'den), çok sınıflıda ters sınıf frekansı `sample_weight` (yalnızca `train`'den).
- **Sabit 5 Seed:** `42, 123, 2026, 3407, 7777` (yalnızca model başlangıç/örnekleme durumunu kontrol eder; veri bölmesini **asla** değiştirmez).
- **Hiperparametre & Kalibrasyon:** Hiperparametreler `val_select` üzerinde (ikili: makro-F1 / FNR dengesi; çok sınıflı: `macro_f1_supported`) seçilir; olasılık kalibrasyonu (Platt / isotonic karşılaştırması, ECE & Brier) `val_calib` üzerinde ölçülür ve en iyi kalibratör sabitlenir. `test` yalnızca son değerlendirmede 1 kez okunur.

### 7.2 İP2 Deney Matrisi

| Deney Kodu | Görev | Politika | Özellik Seti | Modeller | Seed Sayısı | Toplam Eğitim |
|---|---|---|---|---|---:|---:|
| **EXP-2A (Birincil)** | İkili (`Benign`/`Attack`) | `P1` | `without_ports` (77) | LR, RF, XGBoost | 5 (`42..7777`) | **15 model** |
| **EXP-2B (İkincil)** | 9 Sınıf Saldırı Ailesi | `P1` | `without_ports` (77) | LR, RF, XGBoost | 5 (`42..7777`) | **15 model** |
| **EXP-2C (Port Ablation)** | İkili + 9 Sınıf | `P1` | `with_ports` (79) | LR, RF, XGBoost | 5 (`42..7777`) | **30 model** |
| **EXP-2D (Kontrollü Enjeksiyon)** | Enjeksiyon matrisi (`4 tür × 4 oran × 3 şiddet × 2 mod × 2 arity`) | `P1` | `without_ports` | EXP-2A & 2B sabit modelleri | 5 enjeksiyon seed'i | **960 senaryo (on-the-fly)** |
| **EXP-2E (Kontrol Alt Kümesi)** | `567` `verified_clean` akış üzerinde temiz + enjeksiyon değerlendirmesi + seçilim yanlılığı denetimi | `P1` | `without_ports` | EXP-2A & 2B sabit modelleri | 5 seed | **Ayrı kontrol raporu** |
| **EXP-2F (Gözlemsel E2/E6)** | İP1 `weekly_unmatched_a_e2.parquet` ve A vs B gerçek uyumsuzluklarının referans modellere etkisi | `P1` | `without_ports` | EXP-2A sabit modelleri | 5 seed | **Gözlemsel rapor** |

---

## 8. Hesaplama ve Depolama Maliyeti Analizi (Gerçek Pilot Ölçümleriyle Güncellenmiş)

Donanım (2209-A Bölüm 3.3): **MSI Katana 15 (i7-12650H 10 çekirdek, 16 GB RAM, RTX 4070)** ve **Masaüstü (Ryzen 5 7500F, 16 GB RAM, RTX 5060)**.

### 8.1 Gerçek Pilot Ölçümleri (2,1M Akış, `seed=42`, `without_ports`)
- **Bellek (RAM):** `train` (`1,26M × 79`, `float32`) $\approx 398\text{ MB}$; eğitim sırasında tepe RAM $\approx 3,2\text{–}4,5\text{ GB}$ (16 GB içinde güvenli).
- **Depolama (Model Paketleri):** 6 pilot paketi (LR + RF `max_samples=0.4` + XGBoost `ubj`) toplam **`6,91 MB`** (`LR: 0,01 MB`, `RF: 1,95–2,25 MB`, `XGB: 0,49–2,20 MB`).
  - **60 model paketi (1 protokol):** $\approx \mathbf{69\text{ MB}}$ (ilk 1,5 GB tahmininden ~20× daha kompakt).
  - **120 model paketi (iki protokol tam koşulursa):** $\approx \mathbf{138\text{ MB}}$.
- **Eğitim Süresi (60 Model — Tek Ana Protokol):**
  - `seed=42, without_ports` (hiperparametre araması dahil, gerçek ölçüm): `bin LR 51,5 s`, `bin RF 184,1 s`, `bin XGB 88,8 s`, `mc LR 211,5 s`, `mc RF 160,8 s`, `mc XGB 377,2 s` → **6 model = `17,5 dk`**.
  - `seed=42, with_ports` (6 model, hiperparametre araması dahil): $\approx \mathbf{18\text{ dk}}$.
  - Kalan `48` model (`4 seed × 12 konfigürasyon`, `seed=42` hiperparametrelerini yeniden kullanarak tek fit): $\approx \mathbf{42\text{–}50\text{ dk}}$.
  - **60 model toplam eğitim süresi:** $\approx \mathbf{75\text{–}85\text{ dk}}$ (~1,3 saat).

### 8.2 960 Benzersiz Enjeksiyon Senaryosu vs Toplam Inference Matrisi
24 senaryo × 3 ikili model pilotu `420k` test kümesinde **`35,1 s`** sürmüştür (`72` model-senaryo değerlendirmesi; enjeksiyon başına ortalama `%9` satırda inference yapıldığı için `%91` hızlanma). Ancak **960 benzersiz enjeksiyon senaryosu** ile bu senaryoların farklı model/seed/görev/port varyantlarında değerlendirilmesinden doğan **toplam inference sayısı** birbirinden ayrıdır:

| EXP-2D Değerlendirme Kapsamı | Model Sayısı | Benzersiz Senaryo | Toplam Model-Senaryo Inference | Tahmini Süre (Ölçümlü) |
|---|---:|---:|---:|---:|
| **Pilot ölçümü (gerçek)** | 3 (`bin, wo, s42`) | 24 | 72 | **35,1 sn** |
| **Kapsam 1 (Tek seed ikili, `without_ports`)** | 3 (`bin, wo, s42`) | 960 | **2.880** | **~23,4 dk** |
| **Kapsam 2 (5 seed ikili, `without_ports`)** | 15 (`bin, wo, 5 seeds`) | 960 | **14.400** | **~75–95 dk** |
| **Kapsam 3 (5 seed ikili + 9-sınıf, `without_ports`)** | 30 (`bin+mc, wo, 5 seeds`) | 960 | **28.800** | **~2,8–3,5 saat** |
| **Kapsam 4 (Tam 60 model, port ablation dahil)** | 60 (`bin+mc, wo+wp, 5 seeds`) | 960 | **57.600** | **~5,5–7,0 saat** |

> **Önemli Şeffaflık Notu:** Önceki `~23,4 dk` tahmini yalnızca **Kapsam 1** (`3 model × 960 senaryo = 2.880 inference`) için geçerlidir. Tam `30` veya `60` model üzerinde 960 senaryo koşulacaksa enjeksiyon matrisi senaryo başına 1 kez üretilip tüm modellere paylaşılarak bellek/CPU yükü optimize edilmelidir.

---

## 9. Test ve Bilimsel Doğrulama Stratejisi

2209-A İP2 başarı ölçütü: **Kütüphane birim testlerinin %100'ü başarılı + 4 tür × 4 oran × 3 şiddet + 3 model × 5 seed referans sonuçları raporlanmış.**

1. **Sözleşme ve Etiket Testleri (`tests/ip2/test_labels.py`):**
   - 25 ham etiketin tamamı eşlenir; bilinmeyen etiket `ValueError` fırlatır.
   - `P1`, `P2`, `P3` politikaları `label_original`, `attack_family`, `is_attempted` sütunlarını bozmadan doğru `label_binary` / `label_multiclass` üretir.
2. **Sızıntı ve Bölme Testleri (`tests/ip2/test_splits_and_features.py`):**
   - `val_select ∩ val_calib = ∅` (hem satır hem `weekly_group_id`), `test` değişmezliği.
   - Yasaklı sütunların (IP, timestamp, doğrulama maskeleri) izin listesine sızması `ValueError` ile engellenir.
   - `Preprocessor` yalnızca `train` verisiyle `fit` edilir; `test` istatistikleri `fit`'e asla girmez.
3. **Enjeksiyon Kütüphanesi Testleri (`tests/ip2/test_injection.py`):**
   - Determinizm: aynı `seed + scenario_id` bit düzeyinde özdeş çıktı üretir.
   - Etiket dokunulmazlığı: enjeksiyon sonrası `label_original`, `label_binary`, `label_multiclass` %100 aynı kalır.
   - Oran doğruluğu: $\rho \in \{0.01, 0.05, 0.10, 0.20\}$ hedef satır sayısı $\pm 1$ satır içinde tutturulur.
   - Fiziksel tutarlılık vs ham mod ayrımı: `physically_consistent` modda türetilmiş özellikler matematiksel formülle güncellenir ve `propagated_features` listesinde kaydedilir; `raw` modda türetilmiş özellikler değişmez.
   - Karar 1 maskeleme koruması: `needs_review` ve `natural_b_error` hücreleri temiz başlangıç referansı olarak işaretlenmez; `natural_b_error_mask` ile `injected_error_mask` ayrı sütunlarda saklanır.
   - `E2` ve `E6` sentetik enjeksiyon çağrısı açık `ValueError("Observational-only error type")` fırlatır.
4. **Model & Metrik Testleri (`tests/ip2/test_models.py`):**
   - Sentetik mini veri kümesi üzerinde LR, RF, XGBoost (ikili + çok sınıflı) uçtan uca eğitim, kalibrasyon, paket kaydetme/yükleme ve `Heartbleed` (`zero_test_support=True`) metrik ayrım testi.

---

## 10. İP3 ve İP4 İçin Çıktı Sözleşmeleri

İP3 (güvenilirlik katmanı) ve İP4 (KKS, SHAP ön elemesi, duyarlılık haritası) aşağıdaki sabit sözleşmeleri tüketecektir:

1. **Sürümlü Model Paketi (`models/ip2/<task>/<feature_set>/<model_name>/seed_<seed>/`):**
   - `bundle_manifest.json`: `bundle_version`, `task` (`binary`/`multiclass`), `label_policy` (`P1`), `feature_set` (`without_ports`/`with_ports`), `feature_names` (sıralı liste), `class_names`, `seed`, `hyperparameters`, `val_select_metrics`, `val_calib_metrics` (ECE, Brier), `calibration_method`, `git_commit`, `split_manifest_sha256`.
   - `preprocessor.joblib`: Yalnızca `train` ile eğitilmiş dönüştürücü.
   - `model.joblib` (LR/RF) veya `model.ubj` (XGBoost) + `calibrator.joblib`.
2. **Doğrulama Ayrımı Manifestosu (`data/splits/ip2_val_partition.parquet`):**
   - Sütunlar: `weekly_pair_id`, `weekly_group_id`, `val_subsplit` (`val_select` | `val_calib`).
3. **Enjeksiyon Sonuç Sözleşmesi (`InjectionResult` / Parquet şeması):**
   - Akış kimliği & bölmeler: `weekly_pair_id`, `weekly_split`, `scenario_id`, `error_type`, `rate`, `severity`, `mode`, `arity`, `seed`.
   - Saldırı etiketleri (değişmez): `label_original`, `attack_family`, `is_attempted`, `label_binary`, `label_multiclass`.
   - Ayrı hata/doğrulama etiketleri: `is_injected_row`, `root_cause_features` (list), `propagated_features` (list), `injected_feature_mask`, `natural_b_error_mask`, `needs_review_mask`, `is_verified_clean_control`.
   - Model tahmin karşılaştırması (İP4 KKS/H1 girdisi): `y_pred_clean`, `y_pred_corrupted`, `p_attack_clean`, `p_attack_corrupted`, `decision_flipped` (`y_pred_clean != y_pred_corrupted`), `is_misclassified_clean`, `is_misclassified_corrupted`.
4. **İP2 Kapanış Raporları (`reports/ip2/`):**
   - `ip2_reference_model_results.csv` (3 model × 5 seed × ikili/9-sınıf × port ablation; makro-F1, FPR, FNR, `macro_f1_supported`, `macro_f1_all9`, Brier, ECE).
   - `ip2_injection_summary.csv` (960 senaryo bazında karar değişim oranı ve metrik kaymaları).
   - `ip2_verified_clean_control_report.csv` (`567` akış kontrol alt kümesi + seçilim yanlılığı karşılaştırması).
   - `ip2_feature_mask_availability.csv` (Karar 1 gereği `train` / `val_select` / `val_calib` / `test` bölmelerindeki özellik bazlı kullanılabilir örnek sayıları).
   - `ip2_observational_e2_e6_report.md` (E2 `weekly_unmatched_a_e2.parquet` ve A vs B gerçek hata özeti).

5. **İP3 ve İP4 Güvenlik Sözleşmeleri (16 Aralık 2026 Revizyonu):**
   - **Saldırı Etiketi vs Özellik Hatası Ayrımı:** Saldırı sınıfı etiket uyuşmazlıkları (`label_disagreement`) ile özellik çıkarım hataları (`natural_b_error`, `injected_error_mask`) kesinlikle ayrı alanlarda tutulur; biri diğerine karıştırılmaz.
   - **İP3 Konformal Kalibrasyon Bağımsızlığı:** İP3'teki konformal kalibrasyon, özellik tutarlılık/koşullu regresyon artık skorlarını ($s_j(x)$) kalibre eder; İP2 saldırı olasılığı kalibrasyonundan (Platt/Isotonic/Temperature) kavramsal ve istatistiksel olarak bağımsızdır. Saldırı etiketinin düzeltilmesi İP3 konformal geçerliliğini otomatik olarak garanti etmez.
   - **İP4 Sabitlik ve Çift Sonuç Değişkeni Kuralı:** İP4'te sabit model, sabit ön işleme (`preprocessor.joblib`), sabit kalibratör (`calibrator.joblib`) ve sabit karar eşiği (`decision_threshold`) kullanılır. Aynı akışın temiz ve bozulmuş sürümlerindeki **karar değişimi (`decision_flipped = (y_pred_clean != y_pred_corrupted)`)** ile **gerçek yanlış sınıflandırma (`is_misclassified_corrupted = (y_pred_corrupted != y_true)`)** her zaman ayrı sonuç değişkenleri olarak saklanır.

---

## 11. Metodolojik Karar Kayıtları ve Revizyon Geçmişi

| Kod | Konu | Onaylanan Karar | Revizyon / Durum |
|---|---|---|---|
| **D-IP2-1** *(Rev. 16.12.2026)* | Saldırı etiketlerinin kaynağı (`WTMC2021` vs `CNS2022`) | **Revize Seçenek B:** İP1 verilerine dokunmadan İP2 etiketleme katmanında iki tutarlı protokol tanımlanır: **`P1-CNS2022`** (ana deney protokolü adayı, `(day, flow_id, start_epoch_us)` mikrosaniye exact eşleştirme, `1.705` eşleşmeyen kayıt sessiz varsayılan almadan dışlanır, `Infiltration - Portscan → PortScan` + `attack_context_original=Infiltration`) ve **`P1-WTMC2021`** (karşılaştırma protokolü). | İlk onayda WTMC2021 ana kaynak seçilmişti; pilotta Perşembe `71.657` `Infiltration - Portscan` akışının `val_calib`'de kalibrasyonu çökertmesi üzerine 16.12.2026'da Revize Seçenek B onaylandı. |
| **D-IP2-2** | Doğrulanamayan 10 özellik (`bulk` + `subflow`) | 76 kanonik özellik referans modellerde korunur; bu 10 özellik `non_verifiable` statüsünde ayrılır ve enjeksiyon temiz-referans metriklerine dahil edilmez. | **Onaylandı (15.12.2026)** |
| **D-IP2-3** *(Rev. 16.12.2026)* | `val` bölmesinin `val_select`/`val_calib` ayrımı ve kalibrasyon seçimi | `val` bölmesi oturum-ayrık `(day, attack_family)` katmanlı kronolojik %50/%50 ayrılır. Kalibrasyon adayları (`Identity`, `Platt`, `Isotonic`; çok sınıflı `Identity`, `Temperature Scaling`, `OvR Platt`) **yalnızca `val_calib` üzerinde oturum-ayrık 5-fold GroupKFold OOF cross-fitting** ile değerlendirilir; `test` kümesine bakarak seçim yapılmaz. `Identity` seçilirse `is_calibrated=False` açıkça işaretlenir. | **Onaylandı ve OOF cross-fitting ile güçlendirildi (16.12.2026)** |
| **D-IP2-4** | `Heartbleed` (`test_support = 0`) çok sınıflı metrik politikası | `macro_f1_supported` (8 sınıf, birincil) ve `macro_f1_all9` (9 sınıf, `zero_division=0` uyarısıyla) birlikte raporlanır. | **Onaylandı (15.12.2026)** |
| **D-IP2-5** | Enjeksiyon senaryolarının deterministik on-the-fly üretimi | 960 benzersiz senaryo `seed + scenario_id` ile deterministik üretilir; `target_rate` vs `realized_rate` ve no-op kontrolü zorunludur. | **Onaylandı (15.12.2026)** |
| **D-IP2-6** *(Yeni, 16.12.2026)* | Keşifsel pilot şeffaflığı ve test sızıntısı sınırlılığı | İlk 6 `P1-WTMC2021` modelinde `test` metriklerinin incelenmiş olması keşifsel pilot bulgusu olarak açıkça işaretlenir ve proje sınırlılıklarına eklenir. Revize pilot seçimi yalnızca geliştirme (`train`/`val_select`/`val_calib`) verisinde yapılır. | **Kayıt altına alındı (16.12.2026)** |
| **D-IP2-7** *(Onay, 16.12.2026)* | Ana etiket protokolü ve karşılaştırma kapsamı | **`P1-CNS2022` ana deney protokolüdür** (`60` model: 3 alg × 5 seed × 2 görev × 2 özellik seti; `2.099.109` exact-matched akış, `1.705` eşleşmeyen hariç, `Infiltration - Portscan → PortScan` + `attack_context_original=Infiltration`). **`P1-WTMC2021` karşılaştırma protokolüdür** (`30` model: 3 alg × 5 seed × 2 görev × `without_ports`, elma-elma kıyaslama için aynı `2.099.109` eşleşmiş akış ve aynı haftalık split üzerinde). | **Onaylandı (16.12.2026)** |
| **D-IP2-8** *(Onay, 16.12.2026)* | Kalibrasyon politikası (**K2**) | Mevcut `data/splits/ip2_val_partition.parquet` değiştirilmez (`train/val_select/test` doğal `%20,64` saldırı dağılımı korunur). **LR:** her zaman `identity` (`is_calibrated=false`). **RF & XGBoost:** ikili ve çok sınıflı bağımsız; `val_calib` 5-fold `GroupKFold` OOF + `val_select` aktarım denetimi birlikte değerlendirilir, aktarım denetimini geçemeyen kalibratör yerine `identity` (`is_calibrated=false`) seçilir. `val_select` geliştirme kararıdır, bağımsız nihai skor değildir. | **Onaylandı — K2 (16.12.2026)** |
| **D-IP2-9** *(Onay, 16.12.2026)* | EXP-2D hata enjeksiyonu kapsamı | **`P1-CNS2022` `without_ports` 30 model** (`3 alg × 5 seed × 2 görev`) × **960 benzersiz senaryo** = **28.800 model-senaryo inference** (`~2,8–3,5 saat`). `with_ports` yalnızca temiz ablasyonda tutulur; `P1-WTMC2021` enjeksiyon matrisine dahil edilmez. | **Onaylandı — 30 Model (16.12.2026)** |
