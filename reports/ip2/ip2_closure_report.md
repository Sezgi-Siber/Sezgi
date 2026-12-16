# İP2 Bilimsel Kapanış Raporu (`ip2_closure_report.md`)

- **Proje:** SEZGİ — Özellik Güvenilirliği Farkında Ağ Saldırı Tespiti (TÜBİTAK 2209-A)
- **Tarih:** 16 Aralık 2026
- **Branch:** `ip2` *(Henüz `main` ile birleştirilmedi — ekip/danışman onayı beklenmektedir)*
- **Bağlayıcı Bilimsel Referans:** `2209/2209A_SON_YUKLENECEK.pdf`
- **Bağlayıcı Sözleşmeler & Kararlar:** `contracts/feature_contract.yaml` (`v1.0.0`), `contracts/label_contract.yaml` (`v2.1.0`), `configs/ip2.yaml` (`v2.0.0`, SHA-256: `015156eeef9779f8ff2791c8a84dab9a85bc32c16cbee7a3ef08bc4e487b2e44`), `D-IP2-1..D-IP2-9`.
- **Veri Kümesi Provenance:** `cicids2017_weekly_b_centric_v1.0` (`weekly_b_centric_dataset.parquet`, SHA-256: `b22d322ba9ea23cadd8611e8ad50b9def822369f3ebc4911545836d3434e4fd8`); `Extractor B = GintsEngelen/CICFlowMeter@bdd9644d446a962dde63e44fc960d5523cf5a8f3`.
- **İP1 Değişmezliği:** İP1 kodları (`src/sezgi/ip1/`), raporları (`reports/ip1/`), özellik sözleşmesi (`contracts/feature_contract.yaml`), ham PCAP dosyaları ve haftalık bölme manifestosu (`data/splits/weekly_split_manifest.csv.gz`) **0 değişiklikle** korunmuştur.

---

## 1. TÜBİTAK 2209-A İP2 Başarı Ölçütleri Denetim Tablosu

| Ölçüt | 2209-A / Onaylı Karar Hedefi | Gerçekleşen Sonuç | Durum |
|---|---|---|---|
| **Kütüphane Birim Testleri** | %100 başarılı (`pytest`) | **98 / 98 geçti** (`40` İP1 + `58` İP2, 0 hata, 0 uyarı) | **KARŞILANDI** |
| **Hata Taksonomisi & Enjeksiyon Matrisi** | `E1, E3, E4, E5` × 4 oran × 3 şiddet × 2 mod × 2 arity × 5 seed = **960 benzersiz senaryo**; `E2/E6` yalnızca gözlemsel | **960/960 benzersiz senaryo** üretildi; `E2/E6` enjeksiyon çağrısı `ValueError` ile engelli ve ayrı gözlemsel raporda (`ip2_observational_e2_e6_report.md`) | **KARŞILANDI** |
| **Ana Referans Modeller (D-IP2-7)** | `P1-CNS2022`: 3 algoritma × 5 seed × 2 görev × 2 port seti = **60 model** | **60 / 60 model** eğitildi, paketlendi (`models/ip2/P1-CNS2022/`, `61,45 MB`) ve test edildi | **KARŞILANDI** |
| **Karşılaştırma Protokolü (D-IP2-7)** | `P1-WTMC2021`: 3 algoritma × 5 seed × 2 görev × `without_ports` = **30 model** (aynı `2.099.109` exact-matched akış) | **30 / 30 model** eğitildi, paketlendi (`models/ip2/P1-WTMC2021/`, `40,86 MB`) ve test edildi | **KARŞILANDI** |
| **Kalibrasyon Politikası (D-IP2-8 K2)** | Mevcut `ip2_val_partition.parquet` sabit; `LR` = `identity` (`is_calibrated=False`); `RF/XGB` = `val_calib` 5-fold OOF + `val_select` aktarım kapısı | `P1-CNS2022`'de `LR 20/20 identity`, `RF/XGB 40/40 calibrated`; `P1-WTMC2021`'de `30/30` aktarım kapısıyla `identity` | **KARŞILANDI** |
| **EXP-2D Hata Enjeksiyonu (D-IP2-9)** | `P1-CNS2022` `without_ports` **30 model × 960 senaryo = 28.800 inference** | **28.800 / 28.800 inference** tamamlandı (`0` yetersiz havuz) | **KARŞILANDI** |
| **EXP-2E Kontrol Alt Kümesi (Karar 1)** | `567` `verified_clean` yüksek güvenilirlikli kontrol alt kümesi ayrı raporu | **5.760 inference** (`6 model × 960 senaryo`) tamamlandı; seçilim yanlılığı raporlandı | **KARŞILANDI** |
| **Nadir Sınıf Şeffaflığı (D-IP2-4)** | `Heartbleed` (`test_support=0`) açıkça işaretlenir; `macro_f1_supported` + `macro_f1_all9` birlikte raporlanır | Tüm 45 çok sınıflı modelde `uncalibratable_classes=Heartbleed`, iki Macro-F1 birlikte raporlandı | **KARŞILANDI** |

---

## 2. Ana Referans Model Sonuçları (`P1-CNS2022` — 60 Model, 5 Seed Ortalaması ± SS)

Kaynak: `reports/ip2/ip2_reference_models_cns2022.csv` (`test = 419.471` exact-matched akış; sabit seed'ler: `42, 123, 2026, 3407, 7777`).

### 2.1 İkili Sınıflandırma (`Benign` vs `Attack`)
| Özellik Seti | Model | Kalibrasyon (`is_cal`) | Macro-F1 (Ort ± SS) | Weighted-F1 | FPR | FNR | AUROC | AUPRC | Brier | ECE | Log Loss |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`without_ports` (77)** | Logistic Regression | `identity` (**False**) | 0.9783 ± 0.0000 | 0.9856 | 0.0160 | 0.0087 | 0.9970 | 0.9777 | 0.0114 | 0.0119 | 0.0907 |
| **`without_ports` (77)** | Random Forest | `isotonic` (**True**) | 0.9899 ± 0.0016 | 0.9933 | 0.0084 | 0.0003 | 0.9999 | 0.9997 | 0.0051 | 0.0094 | 0.0212 |
| **`without_ports` (77)** | **XGBoost** | `isotonic` (**True**) | **0.9928 ± 0.0026** | **0.9952** | **0.0060** | **0.0002** | **0.99996** | **0.9997** | 0.0065 | 0.0139 | 0.0297 |
| `with_ports` (79) | Logistic Regression | `identity` (**False**) | 0.9773 ± 0.0000 | 0.9850 | 0.0165 | 0.0099 | 0.9963 | 0.9731 | 0.0126 | 0.0130 | 0.1081 |
| `with_ports` (79) | Random Forest | `isotonic` (**True**) | 0.9913 ± 0.0035 | 0.9942 | 0.0072 | 0.0004 | 0.99996 | 0.9998 | 0.0048 | 0.0088 | 0.0180 |
| `with_ports` (79) | XGBoost | `isotonic` (**True**) | 0.9810 ± 0.0046 | 0.9874 | 0.0160 | 0.00002 | 0.99997 | 0.9998 | 0.0101 | 0.0157 | 0.0372 |

### 2.2 Dokuz Sınıflı Saldırı Ailesi (`Heartbleed`: `test_support = 0`, `uncalibratable`)
| Özellik Seti | Model | Kalibrasyon (`is_cal`) | `macro_f1_supported` (8 sınıf, Birincil) | `macro_f1_all9` (9 sınıf, `zero_div=0`) | Weighted-F1 | Brier (MC) | ECE | Log Loss |
|---|---|---|---:|---:|---:|---:|---:|---:|
| **`without_ports` (77)** | Logistic Regression | `identity` (**False**) | 0.6408 ± 0.0000 | 0.5696 | 0.9842 | 0.0280 | 0.0125 | 0.1113 |
| **`without_ports` (77)** | Random Forest | `ovr_platt` (4) / `temp_scaling` (1) (**True**) | 0.9371 ± 0.0252 | 0.8330 | 0.9907 | 0.0141 | 0.0098 | 0.0274 |
| **`without_ports` (77)** | **XGBoost** | `ovr_platt` (**True**) | **0.9856 ± 0.0043** | **0.8761** | **0.9979** | **0.0041** | **0.0063** | **0.0141** |
| `with_ports` (79) | Logistic Regression | `identity` (**False**) | 0.6484 ± 0.0000 | 0.5763 | 0.9874 | 0.0235 | 0.0105 | 0.1287 |
| `with_ports` (79) | Random Forest | `ovr_platt` (**True**) | 0.8970 ± 0.0133 | 0.7973 | 0.9902 | 0.0124 | 0.0073 | 0.0226 |
| `with_ports` (79) | XGBoost | `ovr_platt` (**True**) | 0.9739 ± 0.0051 | 0.8657 | 0.9971 | 0.0058 | 0.0064 | 0.0206 |

**Port Ablation Bulgusu (`without_ports` vs `with_ports`):** Port numaralarının eklenmesi, özellikle çok sınıflı `RF` (`0.9371 → 0.8970`), çok sınıflı `XGBoost` (`0.9856 → 0.9739`) ve ikili `XGBoost` (`0.9928 → 0.9810`, `FPR 0.0060 → 0.0160`) test genellemesini düşürmüştür. Bu bulgu, 2209-A'nın `without_ports` profilini ana davranışsal model kümesi olarak seçmesini ampirik olarak doğrulamaktadır.

---

## 3. Etiket Protokolü Karşılaştırması (`P1-CNS2022` vs `P1-WTMC2021` — 30 Model, `without_ports`)

Kaynak: `reports/ip2/ip2_reference_models_wtmc2021.csv` (birebir aynı `2.099.109` exact-matched akış ve aynı haftalık split üzerinde).

| Görev | Model | `P1-CNS2022` Test F1 | `P1-WTMC2021` Test F1 | `P1-CNS2022` Kalibrasyon (`is_cal`) | `P1-WTMC2021` Kalibrasyon (`is_cal`) |
|---|---|---:|---:|---|---|
| `binary` | LR | 0.9783 | 0.9780 | `identity` (False, K2 forced) | `identity` (False, K2 forced) |
| `binary` | RF | 0.9899 | 0.9959 | **`isotonic` (True — 5/5)** | `identity` (**False — 5/5 reddedildi**) |
| `binary` | XGB | 0.9928 | 0.9973 | **`isotonic` (True — 5/5)** | `identity` (**False — 5/5 reddedildi**) |
| `multiclass` | LR | **0.6408** | 0.6257 | `identity` (False, K2 forced) | `identity` (False, K2 forced) |
| `multiclass` | RF | 0.9371 | 0.9488 | **`ovr_platt / temp` (True — 5/5)** | `identity` (**False — 5/5 reddedildi**) |
| `multiclass` | XGB | **0.9856** | 0.9806 | **`ovr_platt` (True — 5/5)** | `identity` (**False — 5/5 reddedildi**) |

**Kritik Yorum:** `P1-WTMC2021`'de `RF` ve `XGBoost` modellerinin **tamamı (`20/20`)** K2 `val_select` aktarım kapısında Perşembe `Infiltration - Portscan` etiket çakışması nedeniyle kalibrasyon başarısızlığı yaşayıp `identity` (`is_calibrated=False`, ham skorlar) konumuna düşmüştür. `P1-CNS2022`'de ise `RF` ve `XGBoost` modellerinin **tamamı (`40/40`)** kapıyı geçerek gerçek kalibre olasılık (`is_calibrated=True`) üretebilmiş ve çok sınıflı `LR`/`XGBoost` Macro-F1'i yükselmiştir.

---

## 4. EXP-2D Kontrollü Hata Enjeksiyonu Sonuçları (30 Model × 960 Senaryo = 28.800 Inference)

Kaynak: `reports/ip2/ip2_exp2d_aggregated_summary.csv` ve `reports/ip2/ip2_exp2d_injection_summary.csv.gz` (`P1-CNS2022`, `without_ports`, `419.471` test akışı, `0` yetersiz havuz).

### 4.1 Hata Türü × Model Kırılganlığı (Enjekte Satırlarda Karar Değişimi ve Toplam $\Delta\text{Macro-F1}$)
| Görev | Model | `E1` Flip / $\Delta$F1 | `E3` Flip / $\Delta$F1 | `E4` Flip / $\Delta$F1 | `E5` Flip / $\Delta$F1 | Maks Flip (En Kötü Senaryo) |
|---|---|---:|---:|---:|---:|---:|
| `binary` | LR | `%4,74` / `-0.0060` | `%1,04` / `-0.0012` | `%7,09` / `-0.0092` | `%5,76` / `-0.0074` | `%27,75` (`E4`, $\Delta$F1 `-0.0793`) |
| `binary` | **RF** | `%5,94` / `-0.0076` | **`%15,01`** / `-0.0189` | **`%15,01`** / `-0.0191` | **`%23,96`** / **`-0.0287`** | **`%78,90`** (`E5`, $\Delta$F1 **`-0.1896`**) |
| `binary` | XGB | `%2,50` / `-0.0032` | `%1,03` / `-0.0013` | `%1,63` / `-0.0021` | `%1,39` / `-0.0018` | `%14,28` (`E1`, $\Delta$F1 `-0.0411`) |
| `multiclass` | LR | **`%12,71`** / `-0.0203` | `%2,97` / `-0.0090` | `%10,12` / `-0.0117` | **`%15,88`** / `-0.0123` | `%48,70` (`E5`, $\Delta$F1 `-0.0857`) |
| `multiclass` | **RF** | `%9,96` / `-0.0215` | **`%14,50`** / `-0.0129` | `%10,99` / `-0.0155` | **`%13,76`** / `-0.0138` | **`%80,12`** (`E3`, $\Delta$F1 **`-0.1540`**) |
| `multiclass` | XGB | `%6,56` / `-0.0206` | `%0,58` / `-0.0014` | `%1,66` / `-0.0039` | `%0,79` / `-0.0018` | `%14,42` (`E1`, $\Delta$F1 `-0.1260`) |

### 4.2 Fiziksel Tutarlı (`physically_consistent`) vs Ham (`raw`) Enjeksiyon Etkisi
| Görev | Hata Türü | `raw` Ort. Flip / $\Delta$F1 | `physically_consistent` Ort. Flip / $\Delta$F1 | Artış Katsayısı |
|---|---|---:|---:|---:|
| `binary` | `E1` | `%3,05` / `-0.0039` | **`%5,74` / `-0.0074`** | **1.88×** |
| `binary` | `E3` | `%5,20` / `-0.0065` | **`%6,19` / `-0.0077`** | **1.19×** |
| `binary` | `E4` | `%5,42` / `-0.0069` | **`%10,39` / `-0.0134`** | **1.92×** |
| `binary` | `E5` | `%7,98` / `-0.0099` | **`%12,76` / `-0.0154`** | **1.60×** |
| `multiclass` | `E1` | `%8,18` / `-0.0151` | **`%11,31` / `-0.0264`** | **1.38×** |
| `multiclass` | `E4` | `%4,62` / `-0.0072` | **`%10,56` / `-0.0135`** | **2.28×** |

**Temel Bilimsel Çıkarım:** Türetilmiş özelliklerin kök hatayla fiziksel olarak tutarlı güncellendiği (`physically_consistent`) hatalar, tüm hata türlerinde ham (`raw`) hatalardan **1,2× – 2,3× daha fazla karar değişimi ve F1 düşüşü** üretmektedir. Ayrıca `high` şiddetli bozulmalarda karar değişim oranı ortalama `%12,68` olup, enjeksiyon oranı (`%1 → %20`) ile toplam $\Delta\text{Macro-F1}$ doğrusal ölçeklenmektedir (`-0.0019 → -0.0348`).

---

## 5. EXP-2E Kontrol Alt Kümesi (`567 verified_clean`) ve Seçilim Yanlılığı Denetimi

Kaynak: `reports/ip2/ip2_verified_clean_control_report.csv.gz` (`6 model × 960 senaryo = 5.760 inference`).
- Yüksek güvenilirlikli `567` akışlık alt kümede `E5` yüksek oran/multi kombinasyonlarında **30 senaryoda** uygun havuz yetersizliği (`eligible_pool_insufficient = True`) açıkça kayıt altına alınmıştır.
- Tam test kümesi (`419.471` akış) ile karşılaştırıldığında belirgin **seçilim yanlılığı** gözlenmiştir (ör. `binary LR` temiz F1 `0.9783 → 0.7533`, `binary RF E5` flip oranı `%23,96 → %4,88`, `binary XGB E3` flip oranı `%1,03 → %9,07`). Bu bulgu, **Karar 1'in** (yalnızca `567` satırla sınırlı kalmayıp tam veri üzerinde özellik-düzeyinde maskeleme + kontrol alt kümesi birlikte yürütme yaklaşımının) bilimsel gerekliliğini doğrulamaktadır.

---

## 6. Hesaplama Süreleri ve Depolama Özeti (Ayrı Raporlama)

| Aşama | Kapsam | Ölçülen Süre | Depolama |
|---|---|---:|---:|
| **Ana Model Eğitimi (`P1-CNS2022`)** | 60 model (eğitim + K2 kalibrasyon + test eval) | **66,3 dk** (`3.977 s`) | **61,45 MB** (`models/ip2/P1-CNS2022/`) |
| **Karşılaştırma Eğitimi (`P1-WTMC2021`)** | 30 model (eğitim + K2 kalibrasyon + test eval) | **36,0 dk** (`2.158 s`) | **40,86 MB** (`models/ip2/P1-WTMC2021/`) |
| **EXP-2D Enjeksiyon Üretimi** | 960 benzersiz senaryo (`419.471` test akışı) | **3,4 dk** (`201,1 s`) | On-the-fly (0 GB matris) |
| **EXP-2D Model Inference** | 28.800 model-senaryo değerlendirmesi (30 model) | **38,8 dk** (`2.329,4 s`) | **1,60 MB** (`ip2_exp2d_injection_summary.csv.gz`) |
| **EXP-2D Toplam Duvar Saati** | Yükleme + üretim + inference + CSV yazımı | **45,3 dk** (`2.717,3 s`) | — |
| **EXP-2E Kontrol Alt Kümesi** | 5.760 inference (`567` akış × 6 model × 960) | **1,6 dk** (`96 s`) | **0,15 MB** (`ip2_verified_clean_control_report.csv.gz`) |

---

## 7. Metodolojik Sınırlılıklar ve İP3/İP4 Devir Notları

1. **Keşifsel Pilot Test İncelemesi (D-IP2-6):** İlk `P1-WTMC2021` pilotundaki 6 modelin `test` metriklerinin incelenmiş olması metodolojik sınırlılık olarak korunmaktadır; revize pilot ve K2 kararları `test` verisine bakmadan geliştirme verisinde alınmıştır.
2. **Nadir Sınıf (`Heartbleed`):** `test_support = 0` (`train: 11`) kabul edilmiş veri kümesi sınırlılığıdır; oturum bütünlüğü korunmuş, desteklenmeyen iddia yapılmamıştır.
3. **Eşleşmeyen `1.705` Akış (`%0,081`):** `P1-CNS2022` ana protokolünde sessiz varsayılan atanmadan dışlanmıştır; İP1 ve ham WTMC 2021 kayıtlarında korunmaktadır.
4. **İP3 ve İP4 Hazırlığı:** 60 `P1-CNS2022` sürümlü model paketi (`preprocessor.joblib`, `model.joblib`/`model.ubj`, `calibrator.joblib`, `bundle_manifest.json`) sabit karar eşikleri ve provenans hash'leriyle İP3 (konformal özellik tutarlılık katmanı — saldırı olasılığı kalibrasyonundan bağımsız) ve İP4 (KKS / SHAP ön elemesi / karar değişimi vs yanlış sınıflandırma) için doğrudan tüketilmeye hazırdır.
