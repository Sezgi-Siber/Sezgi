# İP2 Bilimsel Kapanış Raporu (`ip2_closure_report.md`)

- **Proje:** SEZGİ — Özellik Güvenilirliği Farkında Ağ Saldırı Tespiti (TÜBİTAK 2209-A)
- **Tarih:** 16 Aralık 2026 *(Seçenek A — Hafif Ayrıştırma ve Kümelenmiş İstatistiksel Denetim Güncellemesi)*
- **Branch:** `ip2` *(Henüz `main` ile birleştirilmedi — ekip/danışman onayı beklenmektedir)*
- **Bağlayıcı Bilimsel Referans:** `2209/2209A_SON_YUKLENECEK.pdf`
- **Bağlayıcı Sözleşmeler & Kararlar:** `contracts/feature_contract.yaml` (`v1.0.0`), `contracts/label_contract.yaml` (`v2.1.0`), `configs/ip2.yaml` (`v2.0.0`, SHA-256: `015156eeef9779f8ff2791c8a84dab9a85bc32c16cbee7a3ef08bc4e487b2e44`), `D-IP2-1..D-IP2-9` + Seçenek A Ayrıştırma Tamamlaması.
- **Veri Kümesi Provenance:** `cicids2017_weekly_b_centric_v1.0` (`weekly_b_centric_dataset.parquet`, SHA-256: `b22d322ba9ea23cadd8611e8ad50b9def822369f3ebc4911545836d3434e4fd8`); `Extractor B = GintsEngelen/CICFlowMeter@bdd9644d446a962dde63e44fc960d5523cf5a8f3`.
- **İP1 Değişmezliği:** İP1 kodları (`src/sezgi/ip1/`), raporları (`reports/ip1/`), özellik sözleşmesi (`contracts/feature_contract.yaml`), ham PCAP dosyaları ve haftalık bölme manifestosu (`data/splits/weekly_split_manifest.csv.gz`) **0 değişiklikle** korunmuştur.
- **Destekleyici Denetim Raporları:**
  - `reports/ip2/ip2_final_scientific_audit.md` (bağımsız bilimsel denetim)
  - `reports/ip2/ip2_raw_calibration_control_report.md` & `reports/ip2/ip2_raw_calibration_control.csv` (`86.400` 3-kol ayrıştırma kontrolü)
  - `reports/ip2/ip2_clustered_statistical_audit.md` (oturum-kümelenmiş bootstrap, Holm düzeltmesi, `EXP-2E n=105`, 11 kayıtlık uzlaştırma)

---

## 1. TÜBİTAK 2209-A İP2 Başarı Ölçütleri Denetim Tablosu

| Ölçüt | 2209-A / Onaylı Karar Hedefi | Gerçekleşen Sonuç | Durum |
|---|---|---|---|
| **Kütüphane Birim Testleri** | %100 başarılı (`pytest`) | **104 / 104 geçti** (`40` İP1 + `64` İP2 — 3 RAW/CAL + 3 istatistiksel denetim testi dahil, 0 hata) | **KARŞILANDI** |
| **Hata Taksonomisi & Enjeksiyon Matrisi** | `E1, E3, E4, E5` × 4 oran × 3 şiddet × 2 mod × 2 arity × 5 seed = **960 benzersiz senaryo**; `E2/E6` yalnızca gözlemsel | **960/960 benzersiz senaryo** üretildi; `E2/E6` enjeksiyon çağrısı `ValueError` ile engelli ve `ip2_observational_e2_e6_report.md` belgesinde raporlandı | **KARŞILANDI** |
| **Ana Referans Modeller (D-IP2-7)** | `P1-CNS2022`: 3 algoritma × 5 seed × 2 görev × 2 port seti = **60 model** | **60 / 60 model** eğitildi, paketlendi (`models/ip2/P1-CNS2022/`, `61,45 MB`) ve sabit tutuldu | **KARŞILANDI** |
| **Karşılaştırma Protokolü (D-IP2-7)** | `P1-WTMC2021`: 3 algoritma × 5 seed × 2 görev × `without_ports` = **30 model** (aynı `2.099.109` exact-matched akış) | **30 / 30 model** eğitildi, paketlendi (`models/ip2/P1-WTMC2021/`, `40,86 MB`) ve sabit tutuldu | **KARŞILANDI** |
| **Kalibrasyon Politikası (D-IP2-8 K2)** | Mevcut `ip2_val_partition.parquet` sabit; `LR` = `identity` (`is_calibrated=False`); `RF/XGB` = `val_calib` 5-fold OOF + `val_select` aktarım kapısı | `P1-CNS2022`'de `LR 20/20 identity`, `RF/XGB 40/40 calibrated`; `P1-WTMC2021`'de `30/30` `identity`. Prior kayması etkisi Seçenek A ile tamamen ayrıştırıldı | **KARŞILANDI** |
| **EXP-2D + RAW/CAL Ayrıştırma Kontrolü** | `30` sabit model × `960` senaryo (`28.800` EXP-2D) + `3` karar kolu (`RAW`, `CAL-DEFAULT`, `CAL-MAPPED` = `86.400` kol) + tie-break doğrulaması | **28.800/28.800 EXP-2D** korundu + **86.400/86.400 RAW/CAL** (`max |diff| = 0.000e+00`) + tie-break **`0 / 8.808.885`** uyuşmazlık | **KARŞILANDI** |
| **İstatistiksel Güvenilirlik (Seçenek A)** | Oturum-kümelenmiş bootstrap (`416.006` oturum), hiyerarşik bloklama, %95 GA, Holm düzeltmesi, seed dökümü | `ip2_clustered_statistical_audit.md` tamamlandı (`B=10.000` kesin Multinomial küme-bootstrap + Holm) | **KARŞILANDI** |
| **EXP-2E Kontrol Alt Kümesi (Karar 1)** | `567` `verified_clean` korunur + `n=105 test-only` ayrı raporlanır (bağımsız genel test sunulmadan) | `567` (`5.760` inf.) korundu + `n=105 test-only` (`17.280` 3-kol) ayrı raporlandı, seçilim yanlılığı belgelendi | **KARŞILANDI** |
| **Nadir Sınıf & Sayısal Uzlaştırma** | `Heartbleed` (`test_support=0`) işaretlenir; `71.657` vs `71.668` 11 kayıtlık fark uzlaştırılır | Tüm 45 çok sınıflı modelde iki Macro-F1 raporlandı; `71.657 + (6 + 4 + 1) = 71.668` tek tabloda kapatıldı | **KARŞILANDI** |

---

## 2. Ana Referans Model Sonuçları (`P1-CNS2022` — 60 Model, 5 Seed Ortalaması ± SS)

Kaynaklar: `reports/ip2/ip2_reference_models_cns2022.csv` (`test = 419.471` exact-matched akış, `416.006` benzersiz oturum; sabit seed'ler: `42, 123, 2026, 3407, 7777`) ve `reports/ip2/ip2_raw_calibration_control.csv` (`without_ports` ham `RAW` referansları).

### 2.1 İkili Sınıflandırma (`Benign` vs `Attack`)
| Özellik Seti | Model | Kalibrasyon (`is_cal`) | K2 Test Macro-F1 (`CAL-DEF`) | Ham `RAW` Test F1 (`t=0.50`) | K2 FPR / FNR | AUROC | AUPRC | Brier | ECE | Log Loss |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **`without_ports` (77)** | Logistic Regression | `identity` (**False**) | 0.9783 ± 0.0000 | 0.9783 | 0.0160 / 0.0087 | 0.9970 | 0.9777 | 0.0114 | 0.0119 | 0.0907 |
| **`without_ports` (77)** | Random Forest | `isotonic` (**True***) | 0.9899 ± 0.0016 | **0.9956** | 0.0084 / 0.0003 | 0.9999 | 0.9997 | 0.0051 | 0.0094 | 0.0212 |
| **`without_ports` (77)** | **XGBoost** | `isotonic` (**True***) | **0.9928 ± 0.0026** | **0.9970** | **0.0060 / 0.0002** | **0.99996** | **0.9997** | 0.0065 | 0.0139 | 0.0297 |
| `with_ports` (79) | Logistic Regression | `identity` (**False**) | 0.9773 ± 0.0000 | — | 0.0165 / 0.0099 | 0.9963 | 0.9731 | 0.0126 | 0.0130 | 0.1081 |
| `with_ports` (79) | Random Forest | `isotonic` (**True***) | 0.9913 ± 0.0035 | — | 0.0072 / 0.0004 | 0.99996 | 0.9998 | 0.0048 | 0.0088 | 0.0180 |
| `with_ports` (79) | XGBoost | `isotonic` (**True***) | 0.9810 ± 0.0046 | — | 0.0160 / 0.00002 | 0.99997 | 0.9998 | 0.0101 | 0.0157 | 0.0372 |

*\*İkili `isotonic` kalibratörleri `val_calib`'deki `%54,88` saldırı ön-olasılığı (prior) kayması nedeniyle efektif ham eşiği `0.0179–0.0373` (RF) ve `0.0003–0.0038` (XGB) bandına çekmiştir; ham `RAW` F1 (`0.9956 / 0.9970`) ve ECE (`0.0019`) K2-kalibreli sürümlerden daha iyidir.*

### 2.2 Dokuz Sınıflı Saldırı Ailesi (`Heartbleed`: `test_support = 0`, `uncalibratable`)
| Özellik Seti | Model | Kalibrasyon (`is_cal`) | K2 `macro_f1_supported` (8 sınıf, Birincil) | Ham `RAW` `macro_f1_supported` | K2 `macro_f1_all9` (`zero_div=0`) | Weighted-F1 | Brier (MC) | ECE | Log Loss |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| **`without_ports` (77)** | Logistic Regression | `identity` (**False**) | 0.6408 ± 0.0000 | 0.6408 | 0.5696 | 0.9842 | 0.0280 | 0.0125 | 0.1113 |
| **`without_ports` (77)** | Random Forest | `ovr_platt` (4) / `temp` (1) (**True**) | 0.9371 ± 0.0252 | **0.9667** | 0.8330 | 0.9907 | 0.0141 | 0.0098 | 0.0274 |
| **`without_ports` (77)** | **XGBoost** | `ovr_platt` (**True**) | **0.9856 ± 0.0043** | **0.9853** | **0.8761** | **0.9979** | **0.0041** | **0.0063** | **0.0141** |
| `with_ports` (79) | Logistic Regression | `identity` (**False**) | 0.6484 ± 0.0000 | — | 0.5763 | 0.9874 | 0.0235 | 0.0105 | 0.1287 |
| `with_ports` (79) | Random Forest | `ovr_platt` (**True**) | 0.8970 ± 0.0133 | — | 0.7973 | 0.9902 | 0.0124 | 0.0073 | 0.0226 |
| `with_ports` (79) | XGBoost | `ovr_platt` (**True**) | 0.9739 ± 0.0051 | — | 0.8657 | 0.9971 | 0.0058 | 0.0064 | 0.0206 |

**Port Ablation Bulgusu (Oturum-Kümelenmiş Bootstrap + Holm Güncellemesi):** Port eklemesinin tüm modellerde evrensel düşüş ürettiği iddiası düzeltilmiştir. Katı oturum-kümelenmiş bootstrap ($B=10.000$) + Holm düzeltmesinden yalnızca **`binary XGBoost`** (5/5 seed güçlü negatif: `-0.0052 .. -0.0172`, tümü $p_{\text{Holm}}=0.0030$, `FPR 0.0060 → 0.0160`) ve **`binary LR`** (küçük `-0.0010`, $p_{\text{Holm}}=0.0030$) geçmektedir. `binary RF`'de işaret seed'e göre kararsızdır (`3 neg / 2 pos`), `multiclass LR`'de küçük pozitif (`+0.0076`) yönlüdür; `multiclass RF` (`-0.0401`, özellikle `Bot 0.836 → 0.420`) ve `multiclass XGB` (`-0.0116`, `WebAttack 0.971 → 0.828`) 5/5 seed'de tutarlı negatif yönlü nokta tahmini vermekte ancak nadir sınıf oturum desteği darlığı (`Infiltration: 6, WebAttack: 18`) nedeniyle tekil-tohum oturum güven aralıkları genişleyip $m=30$ Holm altında anlamlılığa ulaşmamaktadır. Bu nedenle `without_ports` ana profili, özellikle `binary XGBoost` kanıtı ve ağaç modellerinde tutarlı port-ezberleme yönelimi gerekçesiyle korunmaktadır.

---

## 3. Etiket Protokolü Karşılaştırması ve Sayısal Uzlaştırma (`P1-CNS2022` vs `P1-WTMC2021`)

Kaynaklar: `reports/ip2/ip2_reference_models_wtmc2021.csv` ve `reports/ip2/ip2_clustered_statistical_audit.md` (Bölüm 3 & 8).

- **Tek Kaynak Sayısal Uzlaştırma (`2.100.814` İP1 Akışı):** `2.099.109` eşleşen (`2.099.099 matched_exact + 10 matched_multi_consistent`, `0 ambiguous_conflict`) + `1.705 unmatched_no_cns` (`%0,081`). Toplam `71.926` P1 etiket uyuşmazlığının 4-bölme dağılımı: `train: 208 (%0,0165)`, `val_select: 11 (%0,0052)`, **`val_calib: 71.668 (%34,178)`**, `test: 39 (%0,0093)`.
- **`val_calib` İçindeki `71.657` vs `71.668` (11 Kayıtlık Fark):** `71.657` Perşembe `Benign → Infiltration - Portscan` (`Benign → PortScan`) olayına ek olarak `6` Perşembe `Web Attack - Brute Force → Attempted` (`WebAttack → Benign`), `4` Perşembe `Benign → Infiltration` (`Benign → Infiltration`) ve `1` Salı `SSH-Patator → Attempted` (`BruteForce/Patator → Benign`) olmak üzere tam `11` kayıt (`71.657 + 6 + 4 + 1 = 71.668`) mevcuttur.
- **Doğru Bilimsel Yorum (Desteklenen vs Desteklenmeyen İddia):** *"P1-CNS2022 genel model doğruluğunu evrensel olarak artırır"* iddiası **desteklenmemektedir** (`train`'in `%99,983`'ü ve `test`'in `%99,991`'i değişmemiştir; ham `binary RF/XGB` test F1'i özdeştir `0.9956–0.9973`). **`P1-CNS2022`'nin istatistiksel olarak kanıtlanmış iki somut katkısı vardır:**
  1. `val_calib`'deki Perşembe `Infiltration - Portscan` etiket çelişkisini çözerek `RF/XGB` modellerinin K2 `val_select` aktarım kapısını geçmesini sağlamıştır (`P1-WTMC2021`: `0/20` geçti → `P1-CNS2022`: `40/40` geçti).
  2. Ortak iyileştirilmiş `P1-CNS2022` test referansında değerlendirildiğinde (`seed=42`, oturum-kümelenmiş bootstrap $B=1.000$), `WTMC2021` ile eğitilmiş çok sınıflı `RF` (`0.9119` vs `RAW CNS 0.9763`, `+0.0644`, $p_{\text{Holm}}=0.024$) ve `XGBoost` (`0.9362` vs `0.9933`, `+0.0571`, $p_{\text{Holm}}=0.024$) modelleri `train`'deki `52` `WebAttack-Attempted` kaydını gerçek saldırı öğrenip `test`'teki `19` `Attempted` akışta yanlış pozitif ürettikleri için belirgin biçimde geride kalmaktadır.

---

## 4. EXP-2D Hata Enjeksiyonu ve RAW / CAL-DEFAULT / CAL-MAPPED Ayrıştırması

Kaynaklar: Korunan `reports/ip2/ip2_exp2d_injection_summary.csv.gz` (`28.800` satır) + `reports/ip2/ip2_raw_calibration_control.csv` / `_full.csv.gz` (`86.400` kol-satırı; `CAL-DEFAULT` ile `EXP-2D` arasındaki fark `max |diff| = 0.000e+00`). *(Not: Eşik eşleme kolu `p_cal ≥ g(0.50)`, izotonik plato eşitlikleri nedeniyle ham sınırı tam korumadığı için **`CAL-MAPPED`** olarak adlandırılmıştır; kesin karar koruması için tie-break kuralı Bölüm 4.2'de belgelenmiştir.)*

### 4.1 Üç Karar Mekanizmasında Model Kırılganlığı Ayrıştırması (960 Senaryo × 5 Seed Ortalaması)

| Görev | Model | Karar Kolu | Temiz F1 | Enjekte Flip | $\Delta$Macro-F1 | $\Delta$FPR / $\Delta$FNR | Kırılganlık Kaynağı Ayrıştırması |
|---|---|---|---:|---:|---:|---:|---|
| `binary` | **LR** | `RAW = CAL-DEF = CAL-MAPPED` | `0.9783` | **`%4,66`** | `-0.0060` | `+0.0012 / +0.0140` | **Ham en kırılgan model** (`E4: %7,09`, `E5: %5,76`, FNR baskın) |
| `binary` | RF | `CAL-DEFAULT` ($t=0.50$) | `0.9899` | `%14,98` | `-0.0186` | `+0.0169 / 0.0000` | Prior-kaymalı `isotonic` (`p_raw≥0.018–0.037`) amplifikasyonu |
| `binary` | **RF** | **`RAW`** ($t=0.50$) / `CAL-MAPPED` | **`0.9956`** / `0.9958` | **`%2,21`** / `%1,88` | `-0.0031` / `-0.0026` | `+0.0001 / +0.0091` | **%85,2'si (E3/E4/E5'te %93–99'u) kalibrasyon kaynaklı!** Ham tehdit: `E1 (%6,58)` |
| `binary` | XGB | `CAL-DEFAULT` ($t=0.50$) | `0.9928` | `%1,64` | `-0.0021` | `+0.0013 / +0.0019` | Düşük eşik `E1` FNR'sini maskeler, `E3/E4/E5` FPR'sini 3–11× artırır |
| `binary` | **XGB** | **`RAW`** ($t=0.50$) / `CAL-MAPPED` | **`0.9970`** / `0.9970` | **`%1,87`** / `%1,79` | `-0.0026` / `-0.0025` | `+0.0002 / +0.0072` | **Ham en dayanıklı ağaç**, ancak **`E1` ham duyarlılığı `%6,49` (RF ile özdeş!)** |
| `multiclass` | **LR** | `RAW = CAL-DEF = CAL-MAPPED` | `0.6408` | **`%10,42`** | `-0.0133` | — | **Ham en kırılgan model** (`E5: %15,88`, `E1: %12,71`, `E4: %10,12`) |
| `multiclass` | RF | `CAL-DEFAULT` (`4 ovr, 1 temp`) | `0.9371` | `%12,30` | `-0.0159` | — | `s7777` (`temp`) `%2,44` sabit; 4 `ovr_platt` seed `%14,77` (5,4×) |
| `multiclass` | **RF** | **`RAW = CAL-MAPPED`** | **`0.9667`** | **`%2,68`** | `-0.0109` | — | **%78,2'si `ovr_platt` argmax kayması!** 5-seed dar aralık: `%2,44–%2,77` |
| `multiclass` | XGB | `CAL-DEFAULT` / **`RAW`** | `0.9856` / `0.9853` | `%2,40` / **`%2,11`** | `-0.0069` / `-0.0070` | — | `ovr_platt` kayması minimal (`+0,28 pp`); 1 numaralı tehdit `E1 (%6,59)` |

### 4.2 Ayrıştırma ve Kümelenmiş İstatistik Sonrası Kesinleşen Ana Bulgular

1. **Gerçek Ham Mimari Kırılganlık Sıralaması:** Kalibrasyon karıştırıcısı arındırıldığında (`RAW` ve `CAL-MAPPED`), önceki `RF >> LR > XGB` görüntüsü tamamen tersine dönmüş; gerçek ham sıralama her iki görevde **`LR > RF ≈ XGB`** olarak kesinleşmiştir (`binary RAW`: `%4,66 > %2,21 ≈ %1,87`; `multiclass RAW`: `%10,42 > %2,68 ≈ %2,11`). Hiyerarşik yapısal-blok ($n=48$, Holm $m=72$) testinde `RAW` kolunda `RF − XGB` farkı `E1/E4/E5`'te anlamsızlaşmış ($p_{\text{Holm}}=1.000$), `binary E3` ve `multiclass E4`'te RF hafifçe daha dayanıklı çıkmıştır; `LR > RF/XGB` ise güçlü biçimde korunmuştur ($p_{\text{Holm}} \le 0.018$).
2. **İki Bağımsız Bilimsel Katkı ve Kesin Tie-Break Doğrulaması:**
   - **Katkı A (Mimari Duyarlılık):** Ağaç tabanlı NIDS modellerinde (`RF`, `XGBoost`) kalibrasyondan bağımsız **1 numaralı çıkarıcı hatası `E1` (akış yönü / başlangıç paketi atama hatası)** olup her iki modelde neredeyse özdeş `%6,5–%6,6` karar değişimi ve `+2,8%` FNR (saldırı kaçırma) üretmektedir. Doğrusal `LR` ise `E4` (ölçekleme) ve `E5` (şema) hatalarında aşırı kırılgandır.
   - **Katkı B (Prior-Kaymalı Kalibrasyon Amplifikasyonu & Tie-Break):** Gerçek sistemlerde kalibrasyon bölmesinde sınıf ön-olasılığı kayması (`val_calib %54,88` vs `test %20,64`) olduğunda, `isotonic` ve `ovr_platt` gibi karar-sınırı-bükücü kalibratörler çıkarıcı hatalarının karar değişim oranını oturum-kümelenmiş $p_{\text{Holm}}=0.0064$ ile **5×–106×** büyütmektedir (`temperature_scaling` ise argmax'ı `%100` korumaktadır). İzotonik kalibrasyonda basit `CAL-MAPPED` ($p_{\text{cal}} \ge g(0.50)$) kuralı geniş düz platolar (`0,19–0,99`) nedeniyle toplam `7.361` akışta (`1.126` temiz + `6.235` enjekte) `RAW`'dan ayrılır; kesin karar koruması gerektiğinde **`(p_cal > g(0.50)) veya (p_cal = g(0.50) ve p_raw ≥ 0.50)`** tie-break kuralı 15 sabit ikili model ve **`8.808.885` olasılık değerlendirmesinde `0` uyuşmazlıkla (`%100` özdeşlik)** doğrulanmıştır (`predict_binary_cal_preserved_tiebreak`).
3. **`physically_consistent > raw` Etkisi Kalibrasyonsuz Kol'da Daha da Güçlenmiştir:** `RAW` kolunda `E4` (`binary` **11,3×**, `multiclass` **6,7×**), `E3` (`3,2×–4,2×`), `E1` (`1,07×–1,36×`) ve `E5` (`1,19×–1,96×`) oranında artış gözlenmiştir. Hiyerarşik yapısal bloklamada ($n=24$, Holm $m=48$) `RAW` kolunda **17/24** `(görev × model × hata)` hücresi Holm-anlamlıdır (`E4` 6/6, `E1` 5/6, `E3` 5/6, `multiclass XGB` 4/4). Granüler istisnalar şeffafça belgelenmiştir: `binary RAW XGB E1` (fark yok, $p_{\text{Holm}}=1.000$), `E5 medium` (yayılım zinciri yok → `E5` tekdüze olmayan `medium < low < high` semantik şema sırası), `multiclass LR E5 high` (ters yönlü).
4. **Oran & Havuz Şeffaflığı:** `E3/E4/E5`'te `realized_rate` tam uyumludur (`max |diff| ≤ 1.1e-6`); `E1`'de simetrik/küçük-tamsayı akışlarda no-op elemesi nedeniyle `%2,8–%3,1` göreceli sapma şeffafça `realized_rate` sütununda kayıtlıdır.

---

## 5. EXP-2E Kontrol Alt Kümesi (`567 verified_clean` ve `n=105 test-only` Ayrımı)

Kaynaklar: Korunan `reports/ip2/ip2_verified_clean_control_report.csv.gz` (`567` satır, `5.760` inf.) ve `reports/ip2/ip2_clustered_statistical_audit.md` Bölüm 7 (`n=105 test-only`, `17.280` 3-kol inf.).
- **Orijinal `567 verified_clean` Alt Kümesi (Değiştirilmedi):** `%37,6 train (213)`, `%37,6 val_calib (213 — 182'si Perşembe Infiltration-Portscan)`, `%6,3 val_select (36)`, `%18,5 test (105)`; `%34,7 error_enriched (197)`; yalnızca 2 sınıf (`PortScan: 494 [%87,1]`, `Benign: 73 [%12,9]`, diğer 7 sınıf `0`).
- **Ayrıştırılan `n=105 test-only` Alt Kümesi:** `105/105` benzersiz oturum, `PortScan: 94 (%89,5)`, `Benign: 11 (%10,5)`, `Friday: 102 (%97,1) + Thursday: 3 (%2,9)`, `101 unbiased + 4 error_enriched`, **`60 / 960` senaryoda havuz yetersizliği**. `val_calib` karışımı temizlenince `binary LR` temiz F1 `0.7533 → 0.9735` düzelmiş; `binary RF`'de `CAL-DEFAULT (%3,67)` vs `RAW (%1,33)` / `CAL-MAPPED (%0,20)` ayrımı `%100 dpkt`-temiz test akışlarında dahi doğrulanmıştır.
- **Kesin Yorum Sınırı:** Ne `567` ne de `n=105` alt kümesi **bağımsız genel test veya çok sınıflı genel model performansı olarak sunulmayacaktır**; her ikisi yalnızca dar kapsamlı yüksek-güvenilirlikli dahili kontrol ve **Karar 1 (özellik-düzeyinde maskeleme)** zorunluluğunun ampirik kanıtıdır.

---

## 6. Hesaplama Süreleri ve Depolama Özeti (Ayrı Raporlama)

| Aşama | Kapsam | Ölçülen Süre | Depolama |
|---|---|---:|---:|
| **Ana Model Eğitimi (`P1-CNS2022`)** | 60 model (eğitim + K2 kalibrasyon + test eval) | **66,3 dk** (`3.977 s`) | **61,45 MB** (`models/ip2/P1-CNS2022/`) |
| **Karşılaştırma Eğitimi (`P1-WTMC2021`)** | 30 model (eğitim + K2 kalibrasyon + test eval) | **36,0 dk** (`2.158 s`) | **40,86 MB** (`models/ip2/P1-WTMC2021/`) |
| **EXP-2D (K2 Sabit Arşiv)** | 28.800 inf. (`3,4 dk` üretim + `38,8 dk` inf.) | **45,3 dk** (`2.717 s`) | **1,60 MB** (`ip2_exp2d_injection_summary.csv.gz`) |
| **RAW/CAL 3-Kol Ayrıştırma Kontrolü** | 86.400 kol (`3,3 dk` üretim + `38,2 dk` tek-geçiş inf.) | **50,5 dk** (`3.030 s`) | **0,76 MB** özet + **7,17 MB** tam `.csv.gz` |
| **Oturum-Kümelenmiş Bootstrap & `EXP-2E n=105`** | $B=1.000/10.000$ küme bootstrap + `17.280` `n=105` kol | **9,9 dk** (`440 s + 153 s`) | `ip2_clustered_statistical_audit.md` |
| **EXP-2E (`567 verified_clean` Arşivi)** | 5.760 inference (`567` akış × 6 model × 960) | **1,6 dk** (`96 s`) | **0,15 MB** (`ip2_verified_clean_control_report.csv.gz`) |

---

## 7. Metodolojik Sınırlılıklar

1. **Keşifsel Pilot Test İncelemesi (`D-IP2-6`):** İlk `P1-WTMC2021` pilotundaki 6 modelin `test` metriklerinin bir kez incelenmiş olması nedeniyle iç `test` bölmesi *"tek-tur keşifsel denetim sonrası dondurulmuş iç test bölmesi"* olarak raporlanır; tam kör (blind) dış geçerlilik 2209-A **İP6 (`CSE-CIC-IDS2018`)** aşamasında sağlanacaktır.
2. **Nadir Sınıf Desteği:** `Heartbleed (test=0)`, `Infiltration (test=6)`, `WebAttack (test=18)`, `Bot (test=146)` düşük oturum sayısı nedeniyle çok sınıflı `macro_f1_supported` oturum-bootstrap aralıklarını genişletmektedir.
3. **`val_calib` Prior Kayması (`%54,88` Attack):** Perşembe `71.657` `Infiltration - Portscan` akışının tamamının `val_calib` içine düşmesi kalibrasyon-kırılganlık etkileşimi üretmiştir; Seçenek A ile tamamen ölçülmüş ve ayrıştırılmıştır.
4. **Eşleşmeyen `1.705` Akış (`%0,081`):** `P1-CNS2022`'den sessiz varsayılan atanmadan dışlanmış, İP1/WTMC2021 kayıtlarında korunmuştur.

---

## 8. Bilimsel Kapanış Değerlendirmesi: `Conditional Go` → `Go` Yükseltme Kararı ve İP3/İP4 Devir Kuralları

### 8.1 Kapanış Hükmü: **`GO` (İP2 Bilimsel Kapanışa ve İP3 Tasarımına Hazır)**

Önceki bağımsız bilimsel denetimde (`ip2_final_scientific_audit.md`) **`Conditional Go`** verilmesine neden olan tüm açık bilimsel riskler ve engelleyiciler, mevcut 90 model yeniden eğitilmeden ve hiçbir önceki veri/deney çıktısı bozulmadan **Seçenek A** kapsamında tamamen çözülmüştür:

| `Conditional Go` Engelleyicisi | Seçenek A Kapatma Kanıtı | Durum |
|---|---|---|
| **1. RF kırılganlığı ile `val_calib` prior-kaymalı kalibrasyonun karışması** | 86.400 kol-satırlık (`RAW`, `CAL-DEFAULT`, `CAL-MAPPED`) deneyde `max \|diff\| = 0.000e+00` ile ayrıştırıldı + kesin tie-break kuralı `0 / 8.808.885` uyuşmazlıkla doğrulandı: ikili RF'de `%85,2` (`E3/E4/E5`: `%93–99`), çok sınıflı RF'de `%78,2` kalibrasyon kaynaklı; gerçek ham sıralama `LR > RF ≈ XGB` ve 1 numaralı ham ağaç tehdidi `E1` olarak kanıtlandı. | **KAPATILDI** |
| **2. `n=28.800` sözde-tekrarlamalı $p$-değerleri ve çoklu test kontrolü eksikliği** | `416.006` benzersiz oturum üzerinde kesin Multinomial oturum-kümelenmiş bootstrap ($B=10.000/1.000$) + hiyerarşik yapısal senaryo bloklaması + Holm-Bonferroni düzeltmesi uygulandı; hangi iddiaların korunduğu, hangilerinin düştüğü/işaret değiştirdiği şeffafça belgelendi. | **KAPATILDI** |
| **3. `EXP-2E` (`567`) `train/val` karışımının belirsizliği** | `567` arşivi bozulmadan `n=105 test-only` (`94 PortScan, 11 Benign`) 3-kol denetimi ayrı raporlandı ve bağımsız genel test olmadığı açıkça sınırlandı. | **KAPATILDI** |
| **4. `71.657` vs `71.668` 11 satırlık uzlaştırma boşluğu** | Resmî `attach_four_way_split()` üzerinden tam 11 satır (`6 Web Brute Force Attempted + 4 Infiltration + 1 SSH-Patator Attempted`) ve `2.100.814` akışın tamamı tek kaynak tabloda uzlaştırıldı. | **KAPATILDI** |
| **5. Önceki kapanış raporundaki 5 aşırı genelleme** | Port ablasyonu, CNS2022 doğruluğu, RF kırılganlığı, EXP-2E ve E5 şiddet monotonluğu ifadelerinin tamamı bu kapanış raporunda kalibre edildi. | **KAPATILDI** |

Bu kanıtlarla **İP2, `Conditional Go` seviyesinden `Go` seviyesine yükseltilmiştir.** *(Not: `ip2 → main` merge işlemi ve İP3 implementasyonu, ekip ve danışman onayı alınmadan başlatılmayacaktır.)*

### 8.2 İP3 ve İP4 İçin Bağlayıcı Devir Kuralları

1. **İP3 (Konformal Özellik Güvenilirliği Katmanı):**
   - İP3, saldırı olasılıklarını ($P(y \mid x)$) değil, koşullu özellik regresyon artıklarını ($s_j(x)$) kalibre edecektir; dolayısıyla saldırı kalibrasyonundan tamamen bağımsızdır.
   - Ancak `val_calib` içindeki `71.657` Perşembe `Infiltration - Portscan` akışının oluşturabileceği **kovaryat kayması (covariate shift)** nedeniyle, İP3 tasarımında gün ve saldırı ailesi bazlı **grup-koşullu konformal kapsam (group-conditional coverage)** denetimi baştan zorunlu kontrol maddesi olarak tanımlanacaktır.
2. **İP4 (KKS, Birleşik Risk Skoru ve B0–B5 Karşılaştırması — Önerilen `D-IP2-10` Kuralı):**
   - İP4'te sabit model, sabit ön işleme ve sabit karar eşiği kullanılacağından, çıkarıcı-hatası duyarlılığının prior-kaymalı eşik bükülmesiyle tekrar karışmaması için İP4 birincil değerlendirmelerinde **karar-sınırı-koruyucu çıkarım kolu (`RAW`, çok sınıflıda `temperature_scaling` veya ikili izotonikte kesin tie-break kuralı `(p_cal > g(0.50)) ∨ (p_cal = g(0.50) ∧ p_raw ≥ 0.50)`)** esas alınacak; prior-kaymalı `CAL-DEFAULT` (`isotonic`/`ovr_platt`) yalnızca *"prior-kaymalı kalibrasyon stres testi"* olarak ayrı raporlanacaktır.
   - Aynı akışın temiz ve bozulmuş sürümlerindeki **karar değişimi (decision flip)** ile **gerçek yanlış sınıflandırma (misclassification)** sonuç değişkenleri ayrı tutulmaya devam edecektir.
