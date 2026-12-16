# İP2 Etiket Politikası Karşılaştırma ve Uyuşmazlık Raporu (`P1-WTMC2021` vs `P1-CNS2022`)

- **Tarih:** 16 Aralık 2026
- **Bağlayıcı Sözleşme:** `contracts/label_contract.yaml` (`v2.0.0`)
- **Dayanak Denetim Dosyaları:**
  - `reports/ip2/ip2_label_disagreement_audit.csv`
  - `reports/ip2/ip2_label_disagreement_audit_summary.json`
  - `reports/ip2/ip2_label_policy_split_comparison.csv`
- **İP1 Veri Bütünlüğü:** `data/processed/weekly/weekly_b_centric_dataset.parquet` (`2.100.814` akış), ham PCAP dosyaları, çıkarıcı çıktıları ve `data/splits/weekly_split_manifest.csv.gz` **hiçbir şekilde değiştirilmemiştir**. Tüm etiket dönüşümleri yalnızca sürümlü İP2 etiketleme katmanında (`src/sezgi/ip2/labels.py`) uygulanmaktadır.

---

## 1. İki Etiket Protokolünün Tanımı

| Protokol | Durum | Etiket Kaynağı | Attempted Kuralı | Eşleşmeyen / Belirsiz Politika | Kapsanan Akış |
|---|---|---|---|---|---:|
| **`P1-CNS2022`** | **Ana Deney Protokolü Adayı** (Revize Seçenek B) | DistriNet CNS 2022 referans CSV (`data/raw/{monday..friday}/*.csv`) | `Attempted → Benign` | **Sessiz varsayılan yok:** `unmatched_no_cns` ve `ambiguous_conflict` açıkça dışlanır | **2.099.109** (`%99,919`) |
| **`P1-WTMC2021`** | **Karşılaştırma Protokolü** (Seçenek A) | İP1 deterministik WTMC 2021 kuralları (`src/sezgi/ip1/label.py`) | `Attempted → Benign` | Uygulanmaz (tam İP1 kapsamı) | **2.100.814** (`%100,000`) |

Her iki politikada da model girdisi olarak kesinlikle yasaklı olan provenance alanları ayrı tutulur:
`label_wtmc2021`, `label_cns2022`, `label_source`, `label_disagreement`, `label_match_status`, `attack_family`, `is_attempted`, `attack_context_original`, `behavior_type`.

---

## 2. Mikrosaniye Düzeyinde Eşleme Güvenilirliği

Önceki kaba `(day, flow_id, occurrence)` eşleştirmesinde 316 anahtarda (`5.458` satır) sayı uyuşmazlığı bulunmaktaydı. İP2 v2.0.0 etiketleme katmanında eşleme anahtarı **`(day, flow_id, start_epoch_us)`** (mikrosaniye hassasiyetinde tam zaman damgası) olarak sıkılaştırılmıştır.

| `label_match_status` | Akış Sayısı | Oran | `P1-CNS2022` Politikası |
|---|---:|---:|---|
| `matched_exact` (1-to-1) | **2.099.099** | %99,9184 | Dahil (`label_source = distrinet_cns2022_exact`) |
| `matched_multi_consistent` (çoklu, %100 aynı CNS etiketi) | **10** | %0,0005 | Dahil (`label_source = distrinet_cns2022_exact`) |
| `ambiguous_conflict` (aynı anahtarda çelişkili CNS etiketi) | **0** | %0,0000 | Dışlanır (sıfır vaka) |
| `unmatched_no_cns` (CNS 2022'de karşılığı yok) | **1.705** | %0,0812 | **Dışlanır (sessiz varsayılan atanmaz)** |
| **Toplam İP1 Haftalık Veri Kümesi** | **2.100.814** | **%100,0000** | **2.099.109 dahil / 1.705 dışlandı** |

### Eşleşmeyen `1.705` Akışın (`unmatched_no_cns`) Dağılımı
- **Bölme bazında:** `train: 582` (`%0,046`), `val_select: 109` (`%0,052`), `val_calib: 444` (`%0,211`), `test: 570` (`%0,136`).
- **Gün ve sınıf bazında başlıca gruplar (`ip2_label_disagreement_audit.csv`):**
  - `thursday / val / Benign`: 488
  - `friday / test / Benign`: 456
  - `monday / train / Benign`: 219
  - `wednesday / train / Benign`: 122
  - `wednesday / train / DoS Hulk`: 70
  - `friday / train / PortScan`: 68
  - `thursday / test / Benign`: 50
  - `tuesday / train / Benign`: 49
  - Kalan 183 akış: `friday/val-test PortScan` (63), `friday DDoS` (45), `wednesday DoS/Attempted` (75).
- Bu 1.705 akışın dışlanması, haftalık `train / val / test` oturum bütünlüğünü bozmaz (`session_overlap = 0`) ve hiçbir nadir sınıfın desteğini sıfıra düşürmez.

---

## 3. Tüm Eşleşen Akışlardaki Sistematik Etiket Uyuşmazlıkları (`71.926` Akış)

Eşleşen `2.099.109` akışta `P1-WTMC2021` ile `P1-CNS2022` hedef sınıfları **`2.027.183` akışta (%96,5735)** birebir örtüşmekte, **`71.926` akışta (%3,4265)** ayrışmaktadır:

| Gün | Bölme | WTMC2021 (P1) | CNS2022 Ham Etiket (`Attempted Cat`) | CNS2022 (P1) | Akış Sayısı | Uyuşmazlık Oranı Payı |
|---|---|---|---|---|---:|---:|
| `thursday` | `val` | `Benign` | `Infiltration - Portscan` (`-1`) | **`PortScan`** | **71.657** *(71.649 exact + 8 multi)* | **%99,626** |
| `wednesday` | `train` | `DoS` (`DoS slowloris`) | `DoS Slowloris - Attempted` (`5`) | `Benign` | 138 | %0,192 |
| `thursday` | `train/val/test` | `WebAttack` (`Brute Force`) | `Web Attack - Brute Force - Attempted` (`4, 2`) | `Benign` | 78 | %0,108 |
| `tuesday` | `train/val/test` | `BruteForce/Patator` (`SSH/FTP`) | `SSH/FTP-Patator - Attempted` (`3, 2`) | `Benign` | 20 | %0,028 |
| `friday` | `train/val` | `PortScan` | `BENIGN` (`-1`) | `Benign` | 11 | %0,015 |
| `thursday` | `train/test` | `WebAttack` (`XSS`) | `Web Attack - XSS / SQLi - Attempted` (`2`) | `Benign` | 8 | %0,011 |
| `thursday` | `val` | `Benign` | `Infiltration` (`-1`) | `Infiltration` | 4 | %0,006 |
| `wednesday` | `train/val/test` | `DoS` (`slowloris/Hulk/Slowhttptest`) | `*- Attempted` (`2, 4`) veya `BENIGN` | `Benign` | 8 | %0,011 |
| `friday` | `train/test` | `Bot` | `BENIGN` (`-1`) | `Benign` | 2 | %0,003 |

**Sistematik Bulgular:**
1. Uyuşmazlıkların **%99,63'ü (`71.657 / 71.926`)** tek bir belgelendirilmiş CNS 2022 düzeltmesinden kaynaklanmaktadır: Perşembe günündeki `Infiltration - Portscan` akışları WTMC 2021 pencere kurallarında `Benign` kalmıştır.
2. Kalan **%0,37 (`269` akış)** esas olarak CNS 2022'nin uygulama-katmanı `Attempted Category 2, 3, 4, 5` ince ayırımlarından (özellikle `DoS Slowloris - Attempted`: 138, `Web Attack - Brute Force - Attempted`: 78) oluşmaktadır.
3. Yalnızca Perşembe'deki `71.657` akış seçilerek yamalanmamış; CNS 2022'nin yayımlanmış tüm 5 günlük referans etiketleri tutarlı bir protokol olarak uygulanmıştır.

---

## 4. `Infiltration - Portscan` Eşleme Gerekçesi

- **Kanonik Aile (`attack_family`):** `PortScan`
- **Davranış Türü (`behavior_type`):** `PortScan`
- **Orijinal Kampanya Bağlamı (`attack_context_original`):** `Infiltration`
- **Bilimsel Gerekçe:** Akış-tabanlı NIDS (CICFlowMeter 76 kanonik davranışsal özelliği) yalnızca paket-akış düzeyindeki ağ davranışını (kısa süre, SYN/RST tarama imzası, düşük ileri/geri yük) görür; uç nokta ele geçirme tarihçesini gözlemez. Perşembe'deki `Infiltration - Portscan` akışları, ele geçirilmiş iç makineden yapılan port taramasıdır ve Cuma `PortScan` akışlarıyla aynı davranışsal dağılıma sahiptir. Nitekim WTMC 2021 altında yalnızca Cuma `PortScan` görerek eğitilen XGBoost/RF/LR modelleri, Perşembe'deki bu akışlara yüksek olasılıkla `Attack / PortScan` tahmini üretmiştir. `attack_context_original = "Infiltration"` alanının ayrı saklanmasıyla senaryo bağlamı kaybolmamaktadır.

---

## 5. Veri Sızıntısı, Split Bütünlüğü ve `(day, attack_family)` vs Global Kronolojik Ayrım

### 5.1 Haftalık Split ve Oturum Bütünlüğü (`P1-CNS2022`)
- `weekly_split` üyelikleri (`train / val / test`) **hiç değiştirilmemiştir**.
- `session_overlap_train_val = 0`, `session_overlap_val_select_calib = 0`, `session_overlap_dev_test = 0`.
- `Heartbleed` (`train: 11`, `val_select: 0`, `val_calib: 0`, `test: 0`) her iki politikada da aynıdır ve `zero_test_support=true` olarak korunur.

### 5.2 `(day, attack_family)` Katmanlı Ayrım vs Global Kronolojik Ayrım
| `val` Ayrım Şeması | `val_select` Sıfır-Destekli Sınıflar | `val_calib` Sıfır-Destekli Sınıflar | Oturum Örtüşmesi |
|---|---|---|---:|
| **Global Kronolojik (`day`-only)** | `DDoS (0)`, `Infiltration (0)`, `Heartbleed (0)` | `WebAttack (0)`, `Bot (0)`, `Heartbleed (0)` | 0 |
| **`(day, attack_family)` Katmanlı (Mevcut `ip2_val_partition.parquet`)** | Yalnızca `Heartbleed (0)` | Yalnızca `Heartbleed (0)` | 0 |

### 5.3 Kritik Gözlem: `P1-CNS2022` Altında `val_calib` Sınıf Ön-Olasılığı (Prior) Kayması
`ip2_label_policy_split_comparison.csv` denetimi kritik bir yapısal gerçeği ortaya çıkarmıştır:
- Perşembe'deki `71.657` `Infiltration - Portscan` akışının **tamamı** İP1 haftalık bölmesinde `weekly_split == "val"` içindedir (`train: 0`, `test: 0`).
- Mevcut `ip2_val_partition.parquet` (WTMC 2021 etiketleriyle kurulmuş) korunduğunda, bu `71.657` akışın tamamı `val_calib`'e düşmektedir:
  - `train`: `Benign 999.898` / `Attack 260.028` → **Attack oranı `%20,64`**
  - `val_select`: `Benign 166.613` / `Attack 43.408` → **Attack oranı `%20,67`**
  - `val_calib`: `Benign 94.618` / `Attack 115.073` (`PortScan: 87.558`) → **Attack oranı `%54,88`**
  - `test`: `Benign 332.887` / `Attack 86.584` → **Attack oranı `%20,64`**
- `val` içi `P1-CNS2022` ile yeniden katmanlansa bile (`stratified_cns_rebuilt`, haftalık split sabit kalarak) `val_select` ve `val_calib` her biri `%37,8` Attack oranına sahip olur; yani haftalık split gereği Perşembe `Infiltration - Portscan` akışları yalnızca `val`'da yer aldığı için **`val_calib` ile `train/test` arasında doğal bir prior kayması (class-prior shift)** mevcuttur!
- Bu gözlem, *"etiket düzeltmesi kalibrasyonu otomatik olarak çözer"* varsayımının neden test edilmeden kabul edilmemesi gerektiğini doğrulamaktadır (ölçümlü sonuçlar `reports/ip2/ip2_calibration_report.md` belgesindedir).

---

## 6. Geliştirme-Verisi Pilot Özeti (`seed=42`, `without_ports`, `test` Erişimi = 0)

Aşağıdaki özet, **yalnızca geliştirme verisi** (`val_select` ham model performansı ve `val_calib` üzerinde oturum-ayrık 5-fold GroupKFold OOF kalibrasyon değerlendirmesi) kullanılarak ölçülmüştür; `test` kümesine hiçbir şekilde erişilmemiştir:

| Politika | Görev | Model | `val_select` Ham Birincil F1 | `val_calib` OOF Ham F1 | `val_calib` OOF Seçilen Kalibratör | Seçilen Yöntem OOF F1 | Seçilen Yöntem OOF Brier | Seçilen Yöntem OOF Log Loss | `is_calibrated` |
|---|---|---|---:|---:|---|---:|---:|---:|---|
| `P1-WTMC2021` | `binary` | LR | 0.9931 | 0.7649 | `identity` | 0.7649 | 0.1986 | 2.2829 | **False** |
| `P1-WTMC2021` | `binary` | RF | 0.9999 | 0.7775 | `isotonic` | 0.9036 | 0.0497 | 0.1458 | True |
| `P1-WTMC2021` | `binary` | XGB | 0.9999 | 0.7775 | `isotonic` | 0.8976 | 0.0486 | 0.1404 | True |
| `P1-WTMC2021` | `multiclass` | LR | 0.6389 | 0.5444 | `ovr_platt` | 0.5536 | 0.1735 | 0.2716 | True |
| `P1-WTMC2021` | `multiclass` | RF | 0.9741 | 0.9195 | `temperature_scaling` | 0.9195 | 0.2439 | 0.3848 | True |
| `P1-WTMC2021` | `multiclass` | XGB | 0.9957 | 0.8611 | `ovr_platt` | 0.9331 | 0.1155 | 0.1713 | True |
| **`P1-CNS2022`** | `binary` | LR | 0.9929 | **0.8361** | `isotonic` | **0.8365** | **0.1188** | **0.3687** | **True** |
| **`P1-CNS2022`** | `binary` | RF | 0.9999 | 0.7218 | `isotonic` | **0.9879** | **0.0109** | **0.0481** | **True** |
| **`P1-CNS2022`** | `binary` | XGB | 0.9999 | 0.7998 | `isotonic` | **0.9920** | **0.0068** | **0.0284** | **True** |
| **`P1-CNS2022`** | `multiclass` | LR | **0.6569** | **0.6052** | `ovr_platt` | **0.6580** | 0.2624 | 0.4216 | **True** |
| **`P1-CNS2022`** | `multiclass` | RF | 0.9741 | 0.8340 | `ovr_platt` | **0.9610** | **0.0251** | **0.0579** | **True** |
| **`P1-CNS2022`** | `multiclass` | XGB | **0.9991** | **0.9615** | `ovr_platt` | **0.9618** | **0.0247** | **0.0504** | **True** |

**Ana Çıkarım:** `P1-CNS2022`, `val_calib` üzerindeki kalibrasyon kalitesini (`Brier`, `ECE`, `Log Loss`) ve çok sınıflı `val_select` / `val_calib` performansını `P1-WTMC2021`'e kıyasla dramatik biçimde iyileştirmektedir (ör. `binary XGB` OOF Brier `0.0486 → 0.0068`, `multiclass XGB` OOF Brier `0.1155 → 0.0247`, `binary LR` çöküşü ortadan kalkarak kalibre edilebilir hâle gelmiştir). Ancak `val_calib`'deki `%54,88` Attack ön-olasılığı (prior) kaymasının normal `%20,6` prior'a sahip `val_select` / `test` bölmelerine aktarımı `reports/ip2/ip2_calibration_report.md` belgesinde ayrıca kritik olarak incelenmektedir.
