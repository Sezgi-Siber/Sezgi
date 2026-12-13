# İP1 Haftalık Kapanış Raporu — Eşlenik Çok-Çıkarıcılı Referans Veri Kümesi (CIC-IDS2017)

- **Tarih:** 14 Aralık 2026
- **Kapsam:** CIC-IDS2017 tam haftalık 5 iş günü (`Monday`, `Tuesday`, `Wednesday`, `Thursday`, `Friday` — `56.370.702` ham paket, `~52,4 GB` PCAP)
- **Bilimsel Referans:** TÜBİTAK 2209-A Son Sürüm (`2209/2209A_SON_YUKLENECEK.pdf`)
- **Genel Kapanış Durumu:** **`all_weekly_gates_passed = true`** (5 / 5 günün tamamı tüm engelleyici teknik kontrollerden ve S1–S5 başarı ölçütlerinden geçmiştir.)

---

## 1. Veri Edinimi, Bütünlük ve Çıkarıcı Provenance Özeti

Tüm 5 günün ham PCAP dosyaları UNB resmî `.md5` özetleriyle **%100 bit düzeyinde doğrulanmış**, SHA-256 değerleri `data/manifest.yaml` dosyasında ve günlük çıkarıcı provenance kayıtları `reports/ip1/weekly_extractor_provenance.json` dosyasında sabitlenmiştir.

- **Extractor A (Sabit):** `ahlashkari/CICFlowMeter` @ `9d91f721cc3ef588f0d82ec0f19970660904812b` (`sezgi-cfm-a:pinned`, JAR SHA-256: `21437216...`)
- **Extractor B (Sabit):** `GintsEngelen/CICFlowMeter` @ `bdd9644d446a962dde63e44fc960d5523cf5a8f3` (`sezgi-cfm-b:pinned`, JAR SHA-256: `7e25ed90...`, önceki `acf4e47c` pilot sürümü arşivli)
- **Ortak Çalışma Parametreleri:** `flow_timeout_s = 120`, `activity_timeout_s = 5`, `OpenJDK 1.8.0_514`, Java çıkarım mantığına ekip müdahalesi yok.

| Gün | Ham PCAP | Toplam Paket | A Akış | B Akış | DistriNet CSV | Çıkarım Süresi | Boru Hattı Süresi |
|---|---:|---:|---:|---:|---:|---:|---:|
| **Monday** | 10,08 GiB | 11.709.971 | 529.918 | 371.749 | 371.624 | 418,9 sn | 132,8 sn |
| **Tuesday** | 10,29 GiB | 11.551.954 | 445.908 | 322.003 | 322.078 | 417,7 sn | 122,0 sn |
| **Wednesday** | 12,50 GiB | 13.788.878 | 692.703 | 496.779 | 496.641 | ~548 sn | 373,3 sn |
| **Thursday** | 7,73 GiB | 9.322.025 | 458.967 | 362.368 | 362.076 | 325,0 sn | 114,5 sn |
| **Friday** | 8,23 GiB | 9.997.874 | 703.283 | 547.915 | 547.557 | 434,6 sn | 151,6 sn |
| **HAFTALIK TOPLAM** | **48,83 GiB** | **56.370.702** | **2.830.779** | **2.100.814** | **2.099.976** | **~35,7 dk** | **~14,9 dk** |

*(Haftalık birleştirme + sıfırdan 60/20/20 bölme + kapanış raporları: `134,59 sn`.)*

---

## 2. Günlük ve Haftalık Engelleyici Kontroller (B ↔ DistriNet) ve Yönlü Eşleme (S2)

| Gün | Satır Farkı (≤%1) | Min Tekil Özellik (≥%99) | 76 Özellik Birlikte | B ↔ DistriNet | B→A (S2 ≥%90) | A→B (1:1) | 1:1 Çift | 1 B→Çok A | Çok B→1 A | Bağlı A Parça (`tcp_app`+`split`) | Yetim A | Yetim B |
|---|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Monday** | %0,034 | %99,79 (`flow_iat_min`) | %99,76 | **GEÇTİ** | **%99,73** | %69,97 | 244.988 | 125.512 | 261 | 159.157 | 0 | 43 |
| **Tuesday** | %0,023 | %99,79 (`flow_iat_min`) | %99,75 | **GEÇTİ** | **%99,68** | %71,98 | 218.858 | 101.604 | 496 | 124.950 | 0 | 17 |
| **Wednesday** | %0,028 | %99,79 (`flow_iat_min`) | %99,70 | **GEÇTİ** | **%96,71** | %69,35 | 308.809 | 163.418 | 8.116 | 212.287 | 0 | 63 |
| **Thursday** | %0,081 | %99,77 (`flow_iat_min`) | %99,71 | **GEÇTİ** | **%97,80** | %77,22 | 258.114 | 88.936 | 7.351 | 104.566 | 0 | 25 |
| **Friday** | %0,065 | %99,85 (`flow_iat_min`) | %99,83 | **GEÇTİ** | **%97,46** | %75,93 | 385.816 | 145.269 | 2.305 | 169.290 | 0 | 48 |
| **HAFTALIK** | **%0,040** | **≥ %99,77 (0 < %99)** | **≥ %99,70** | **5/5 GEÇTİ** | **%98,08** | **%72,79** | **1.416.585** | **624.739** | **18.529** | **770.250** (`668.287`+`101.963`) | **0** | **196** |

- **Semantik Not:** Haftalık A→B birincil 1:1 eşleşme oranı `2.060.529 / 2.830.779 = %72,79` iken kalan `770.250` A akışının **%100'ü** (`668.287` `tcp_appendix` + `101.963` `split_flow`) kapsayıcı B akışlarına aralık bağlı olduğu için tamamen bağlantısız (yetim) A akışı `0` çıkmıştır (`reports/ip1/weekly_match_report.json`).

---

## 3. Bağımsız `dpkt` Paket Düzeyinde Doğrulama (S3 — 5.254 Çift × 66 Özellik = 346.764 Hücre)

Çarşamba pilotundan öğrenilen ve sonraki 4 gün için önceden sabitlenen `%5` ön-örnekleme tamponu (`sample_oversample_ratio = 0,05`) ile haftalık toplam **`5.254`** çift bağımsız `dpkt` öz-denetiminden geçerek doğrulandı (yalnızca `4` öz-denetim firesi: Monday `2`, Tuesday `1`, Wednesday `0`, Thursday `0`, Friday `1`) ve ayrıca **`250`** adet `tcp_appendix` parçası bağımsız olarak denetlendi.

### 3.1 Tarafsız (`unbiased`) ve Hata-Zenginleştirilmiş (`error_enriched`) Ayrı Hakemlik Sonuçları

| Örneklem Türü | Hücre (×66) | `both_correct` | `a_error` | `b_error` | `both_error_agree` | `three_way_disagree` |
|---|---:|---:|---:|---:|---:|---:|
| **`unbiased` (Tarafsız)** | `225.020` | `197.845` (%87,92) | `23.987` (%10,66) | `219` (%0,10) | `2.755` (%1,22) | `122` (%0,05) |
| **`error_enriched` (Zenginleştirilmiş)** | `121.836` | `106.989` (%87,81) | `13.165` (%10,81) | `104` (%0,09) | `1.510` (%1,24) | `68` (%0,06) |
| **Haftalık Toplam (`5.254` çift)** | **`346.856`** | **`304.834` (%87,88)** | **`37.152` (%10,71)** | **`323` (%0,09)** | **`4.265` (%1,23)** | **`190` (%0,05)** |

*(Detaylı gün × özellik hakemlik tablosu: `reports/ip1/weekly_verification_report.csv`.)*

### 3.2 Haftalık Tutarlılık ve Bilinen Artık Hatalar
- **5 günün tamamında** `> %5` `needs_review` eşiğini aşan özellikler birebir aynı **2** özelliktir:
  1. **`fwd_act_data_pkts`** (`%52,89` `needs_review`, `2.778 both_error_agree`) — `BasicFlow.firstPacket()` ilk ileri paketi saymıyor.
  2. **`init_bwd_win_byts`** (`%30,95` `needs_review`, **`281 b_error`**, `1.462 both_error_agree`, `164 three_way_disagree`) — `BasicFlow.addPacket()` her ters pakette pencereyi üzerine yazıyor.
- Diğer **64 / 66** doğrulanabilir özelliğin tamamında haftalık `needs_review` oranı **`≤ %0,30`** düzeyindedir (`reports/ip1/known_extractor_issues.md`).

---

## 4. Haftalık Birleşik Veri Kümesi, Sıfırdan 60/20/20 Bölme (S5) ve Pilot İzolasyonu

- **Birleşik B Merkezli Veri Kümesi (`data/processed/weekly/weekly_b_centric_dataset.parquet`, `472,7 MB`):** `2.100.814` B akışı.
  - Durum ayrımı: `unverified = 2.095.560`, `verified_needs_review = 4.384`, `verified_b_error = 303`, **`verified_clean = 567`**.
- **Bağımsız Doğrulanmış Temiz Referans (`data/processed/weekly/weekly_verified_clean_reference.parquet`, `157 KB`):** Yalnızca `verification_status == "verified_clean"` (`567` akış); `needs_review` ve `b_error` kayıtlarından kesin olarak ayrıştırılmıştır.
- **Sıfırdan Haftalık 60/20/20 Bölme (`data/splits/weekly_split_manifest.csv.gz`, `32,8 MB`):**
  - Pilot bölmeleri birleştirilmeden tüm 5 günlük zaman çizelgesi ve `2.083.032` oturum grubu üzerinde oluşturuldu (`train: 1.260.508 [%60,00]`, `val: 420.265 [%20,00]`, `test: 420.041 [%20,00]`).
  - `verify_no_group_leakage`: **`0` grup sızıntısı**.
  - **Pilot Oturum İzolasyonu (Madde 18):** Çarşamba pilotunda incelenen `1.101` oturum grubundan test aralığına düşen `109` grup `val` kümesine taşındı → **`pilot_inspected_flows_in_weekly_test = 0`**. Yalnızca Çarşamba'da bulunan saldırı ailelerinin (`DoS Hulk/GoldenEye/slowloris/Slowhttptest`) daha önce görülmemiş `35.399` Çarşamba akışı bağımsız test değerlendirmesinde korundu (`reports/ip1/weekly_class_distribution.csv`).

---

## 5. TÜBİTAK 2209-A Başarı Ölçütleri (S1–S5) Kapanış Denetimi

| Kod | Ölçüt (2209-A İP1 Satırı) | Hedef | Haftalık Gerçekleşen | Durum |
|---|---|---|---|---|
| **S1** | Çıkarıcı yapılandırması | ≥ 2 (orijinal + Engelen düzeltilmiş) | `2` sabit Docker imajı (`9d91f721` + `bdd9644`), tam haftalık provenance | **KARŞILANDI** |
| **B ↔ DistriNet** | Engelleyici teknik kontrol | ≤ %1 satır; her özellik ≥ %99 | 5/5 gün geçti (`≤ %0,081` satır; min `%99,77` tekil; min `%99,70` birlikte) | **KARŞILANDI** |
| **S2** | Akış eşleşme oranı (B→A) | ≥ %90,00 | **%98,08** haftalık (günlük min `%96,71` – maks `%99,73`) | **KARŞILANDI** |
| **S3** | Paket düzeyinde doğrulanmış akış | ≥ 1.000, tabakalı | **5.254** doğrulanmış çift (`1.575` tarafsız test) + `250` appendix | **KARŞILANDI** |
| **S4** | Özellik sözleşmesi | Belgelenmiş, repoda sürümlü | `contracts/feature_contract.yaml` `v1.0.0` + `weekly_feature_verifiability_matrix.csv` | **KARŞILANDI** |
| **S5** | Sızıntısız veri bölme manifestosu | Oturum+zaman bütünlüğü, 0 sızıntı | `weekly_split_manifest.csv.gz` (`2.083.032` grup, `0` sızıntı, `0` pilot-görülen test) | **KARŞILANDI** |

**Sonuç:** İP1 kapanış ölçütlerinin tamamı karşılanmıştır. İP2 (hata enjeksiyonu ve referans model eğitimi) ekip/danışman kapanış onayına kadar başlatılmamıştır.
