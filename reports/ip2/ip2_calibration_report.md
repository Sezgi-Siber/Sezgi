# İP2 Olasılık Kalibrasyonu ve Geliştirme-Verisi Pilot Raporu (`ip2_calibration_report.md`)

- **Tarih:** 16 Aralık 2026
- **Kapsam:** `seed=42`, `without_ports` (77 özellik), 6 referans model (`LR`, `RF`, `XGBoost` × `binary`, `multiclass`) × 2 etiket protokolü (`P1-WTMC2021` vs `P1-CNS2022`) = **12 model / 36 kalibrasyon adayı**.
- **Veri Sızıntısı Güvencesi:** `test_set_accessed = false`. Tüm hiperparametre seçimleri `val_select` üzerinde, tüm kalibrasyon eğitim ve yöntem karşılaştırmaları `val_calib` üzerinde **oturum-ayrık 5-fold `GroupKFold(groups=weekly_group_id)` out-of-fold (OOF) cross-fitting** ile yapılmıştır. Ek olarak `val_calib` üzerinde eğitilen kalibratörlerin normal sınıf ön-olasılığına (`%20,6` Attack) sahip `val_select` üzerindeki transfer davranışı da yine `test` kümesine hiç dokunmadan ölçülmüştür.
- **Dayanak Veri Dosyaları:**
  - `reports/ip2/ip2_calibration_comparison.csv` (36 aday × tüm OOF metrikler)
  - `reports/ip2/ip2_calibration_val_select_transfer.csv` (`val_calib → val_select` transfer denetimi)
  - `reports/ip2/ip2_calibration_reliability_bins.json` (15-bin reliability diagram verileri)
  - `reports/ip2/ip2_revised_pilot_summary.json`

---

## 1. İkili Modellerde Kalibrasyon Karşılaştırması (`val_calib` 5-Fold Oturum-Ayrık OOF)

| Politika | Model | Yöntem | `is_calibrated` | OOF Brier | OOF ECE | OOF Log Loss | OOF Macro-F1 (`t=0.5`) | OOF Macro-F1 (`t_pres`) | AUROC | AUPRC | FPR (`t=0.5`) | FNR (`t=0.5`) | Karar Uyumu (`t=0.5`) | Karar Uyumu (`t_pres`) | `t_pres` | Seçildi? |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `P1-WTMC2021` | LR | `identity` | **False** | 0.1986 | 0.2000 | 2.2829 | 0.7649 | 0.7649 | 0.8940 | 0.6567 | 0.2508 | 0.0035 | 1.0000 | 1.0000 | 0.5000 | **Evet** |
| `P1-WTMC2021` | LR | `platt` | True | 0.1092 | 0.0690 | 0.3103 | 0.7065 | 0.7649 | 0.8864 | 0.5681 | 0.1253 | 0.4582 | 0.8065 | 1.0000 | 0.1099 | Hayır |
| `P1-WTMC2021` | LR | `isotonic` | True | 0.0906 | 0.0007 | 0.2596 | 0.6790 | 0.7641 | 0.9063 | 0.6631 | 0.0128 | 0.6975 | 0.6677 | 0.9990 | 0.0600 | Hayır |
| `P1-WTMC2021` | RF | `identity` | **False** | 0.1123 | 0.1677 | 1.0495 | 0.7775 | 0.7775 | 0.9292 | 0.7090 | 0.2357 | 0.0001 | 1.0000 | 1.0000 | 0.5000 | Hayır |
| `P1-WTMC2021` | RF | `platt` | True | 0.0760 | 0.1014 | 0.2264 | 0.7630 | 0.7775 | 0.9292 | 0.6926 | 0.0882 | 0.3970 | 0.8010 | 1.0000 | 0.0710 | Hayır |
| `P1-WTMC2021` | RF | `isotonic` | True | 0.0497 | 0.0001 | 0.1458 | 0.9036 | 0.7700 | 0.9639 | 0.8213 | 0.0889 | 0.0009 | 0.8834 | 0.9922 | 0.0005 | **Evet** |
| `P1-WTMC2021` | XGB | `identity` | **False** | 0.1723 | 0.1856 | 1.4326 | 0.7775 | 0.7775 | 0.9499 | 0.8060 | 0.2357 | 0.0000 | 1.0000 | 1.0000 | 0.5000 | Hayır |
| `P1-WTMC2021` | XGB | `platt` | True | 0.0635 | 0.0672 | 0.1891 | 0.8893 | 0.7775 | 0.9499 | 0.8077 | 0.0889 | 0.0463 | 0.8740 | 1.0000 | 0.0093 | Hayır |
| `P1-WTMC2021` | XGB | `isotonic` | True | 0.0486 | 0.0002 | 0.1404 | 0.8976 | 0.6659 | 0.9705 | 0.8689 | 0.0891 | 0.0197 | 0.8796 | 0.8787 | 0.0002 | **Evet** |
| **`P1-CNS2022`** | LR | `identity` | **False** | 0.1629 | 0.1619 | 4.3416 | 0.8361 | 0.8361 | 0.8613 | 0.9065 | 0.0227 | 0.2794 | 1.0000 | 1.0000 | 0.5000 | Hayır |
| **`P1-CNS2022`** | LR | `platt` | True | 0.1510 | 0.1249 | 0.4544 | 0.7597 | 0.8361 | 0.8140 | 0.8810 | 0.2000 | 0.2728 | 0.9164 | 1.0000 | 0.7202 | Hayır |
| **`P1-CNS2022`** | LR | `isotonic` | True | **0.1188** | **0.0043** | **0.3687** | **0.8365** | 0.7628 | **0.8917** | **0.9234** | **0.0215** | 0.2797 | **0.9993** | 0.7653 | 0.3607 | **Evet** |
| **`P1-CNS2022`** | RF | `identity` | **False** | 0.1290 | 0.1860 | 0.3658 | 0.7218 | 0.7218 | 0.9936 | 0.9944 | 0.0009 | 0.4912 | 1.0000 | 1.0000 | 0.5000 | Hayır |
| **`P1-CNS2022`** | RF | `platt` | True | 0.0124 | 0.0090 | 0.0580 | 0.9870 | 0.7218 | 0.9937 | 0.9944 | 0.0237 | 0.0038 | 0.7222 | 1.0000 | 0.9801 | Hayır |
| **`P1-CNS2022`** | RF | `isotonic` | True | **0.0109** | **0.0002** | **0.0481** | **0.9879** | 0.8438 | **0.9960** | **0.9962** | **0.0200** | **0.0053** | 0.7247 | 0.8856 | 0.9966 | **Evet** |
| **`P1-CNS2022`** | XGB | `identity` | **False** | 0.1751 | 0.1902 | 0.8533 | 0.7998 | 0.7998 | 0.9985 | 0.9988 | 0.0009 | 0.3605 | 1.0000 | 1.0000 | 0.5000 | Hayır |
| **`P1-CNS2022`** | XGB | `platt` | True | 0.0126 | 0.0085 | 0.0519 | 0.9847 | 0.7998 | 0.9984 | 0.9987 | 0.0217 | 0.0097 | 0.7981 | 1.0000 | 0.9996 | Hayır |
| **`P1-CNS2022`** | XGB | `isotonic` | True | **0.0068** | **0.00004** | **0.0284** | **0.9920** | 0.9255 | **0.9987** | **0.9988** | **0.0037** | **0.0114** | 0.8072 | 0.8759 | 0.9975 | **Evet** |

---

## 2. Çok Sınıflı Modellerde Kalibrasyon Karşılaştırması (`val_calib` 5-Fold Oturum-Ayrık OOF)

> **Not:** Tüm çok sınıflı modellerde `Heartbleed` (`val_calib` desteği = `0`) `uncalibratable_classes = ["Heartbleed"]` olarak açıkça işaretlenmiştir.

| Politika | Model | Yöntem | `is_calibrated` | OOF Brier (MC) | OOF ECE | OOF Log Loss | OOF Macro-F1 (Supported, 8) | OOF Macro-F1 (All 9) | OOF Weighted-F1 | Ham ile Karar Uyumu | Seçildi? |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `P1-WTMC2021` | LR | `identity` | **False** | 0.4401 | 0.2175 | 4.0173 | 0.5444 | 0.4839 | 0.8242 | 1.0000 | Hayır |
| `P1-WTMC2021` | LR | `temperature_scaling` | True | 0.3845 | 0.1535 | 0.8851 | 0.5444 | 0.4839 | 0.8242 | 1.0000 | Hayır |
| `P1-WTMC2021` | LR | `ovr_platt` | True | 0.1735 | 0.1542 | 0.2716 | 0.5536 | 0.4921 | 0.8866 | 0.6993 | **Evet** |
| `P1-WTMC2021` | RF | `identity` | **False** | 0.2162 | 0.1631 | 0.9306 | 0.9195 | 0.8173 | 0.9341 | 1.0000 | Hayır |
| `P1-WTMC2021` | RF | `temperature_scaling` | True | 0.2439 | 0.2004 | 0.3848 | 0.9195 | 0.8173 | 0.9341 | 1.0000 | **Evet** |
| `P1-WTMC2021` | RF | `ovr_platt` | True | 0.0845 | 0.0486 | 0.1266 | 0.7573 | 0.6732 | 0.9353 | 0.9888 | Hayır *(F1 kısıtı)* |
| `P1-WTMC2021` | XGB | `identity` | **False** | 0.6718 | 0.3389 | 2.6427 | 0.8611 | 0.7654 | 0.7291 | 1.0000 | Hayır |
| `P1-WTMC2021` | XGB | `temperature_scaling` | True | 0.4592 | 0.1830 | 0.8917 | 0.8611 | 0.7654 | 0.7291 | 1.0000 | Hayır |
| `P1-WTMC2021` | XGB | `ovr_platt` | True | 0.1155 | 0.1036 | 0.1713 | 0.9331 | 0.8294 | 0.9164 | 0.7011 | **Evet** |
| **`P1-CNS2022`** | LR | `identity` | **False** | 0.3354 | 0.1662 | 5.5093 | 0.6052 | 0.5379 | 0.8247 | 1.0000 | Hayır |
| **`P1-CNS2022`** | LR | `temperature_scaling` | True | 0.3538 | 0.1814 | 0.9074 | 0.6052 | 0.5379 | 0.8247 | 1.0000 | Hayır |
| **`P1-CNS2022`** | LR | `ovr_platt` | True | **0.2624** | **0.0534** | **0.4216** | **0.6580** | **0.5849** | **0.8260** | 0.9880 | **Evet** |
| **`P1-CNS2022`** | RF | `identity` | **False** | 0.1779 | 0.1478 | 0.3555 | 0.8340 | 0.7413 | 0.7048 | 1.0000 | Hayır |
| **`P1-CNS2022`** | RF | `temperature_scaling` | True | 0.1598 | 0.1269 | 0.2658 | 0.8340 | 0.7413 | 0.7048 | 1.0000 | Hayır |
| **`P1-CNS2022`** | RF | `ovr_platt` | True | **0.0251** | **0.0127** | **0.0579** | **0.9610** | **0.8542** | **0.9860** | 0.7300 | **Evet** |
| **`P1-CNS2022`** | XGB | `identity` | **False** | **0.0235** | **0.0092** | 0.0857 | 0.9615 | 0.8547 | 0.9847 | 1.0000 | Hayır |
| **`P1-CNS2022`** | XGB | `temperature_scaling` | True | 0.0239 | 0.0241 | 0.0687 | 0.9615 | 0.8547 | 0.9847 | 1.0000 | Hayır |
| **`P1-CNS2022`** | XGB | `ovr_platt` | True | 0.0247 | 0.0121 | **0.0504** | **0.9618** | **0.8549** | **0.9857** | **0.9990** | **Evet** |

---

## 3. Kritik Geliştirme-Verisi Transfer Denetimi (`val_calib → val_select`) ve Prior Kayması Bulgusu

`val_calib` (`P1-CNS2022` altında Attack oranı **`%54,88`** — Perşembe'deki `71.657` `Infiltration - Portscan` akışının tamamının `val_calib`'e düşmesi nedeniyle) ile `train / val_select / test` (Attack oranı **`%20,64–%20,67`**) arasında **yapısal sınıf ön-olasılığı (prior) kayması** vardır. Etiket değişikliğinin kalibrasyonu otomatik olarak kusursuzlaştıracağını varsaymadan, `val_calib`'de eğitilen kalibratörlerin `val_select` üzerindeki transferi ölçülmüştür (`reports/ip2/ip2_calibration_val_select_transfer.csv`):

| Politika | Görev | Model | `identity` (`val_select` F1 / ECE / LL) | `platt` veya `temp_scaling` (`val_select` F1 / ECE / LL) | `isotonic` veya `ovr_platt` (`val_select` F1 / ECE / LL) |
|---|---|---|---:|---:|---:|
| `P1-WTMC2021` | `binary` | LR | 0.9931 / 0.0077 / 0.0186 | 0.8229 / 0.1172 / 0.1765 *(FNR=0.459)* | **0.6873 / 0.0894 / 0.1366** *(FNR=0.703 ÇÖKÜŞ)* |
| `P1-WTMC2021` | `binary` | RF | 0.9999 / 0.0004 / 0.0005 | 0.8563 / 0.0725 / 0.0954 *(FNR=0.386)* | 0.9999 / 0.0484 / 0.0577 |
| `P1-WTMC2021` | `binary` | XGB | 0.9999 / 0.0001 / 0.0001 | 0.9782 / 0.0632 / 0.0788 | 0.9925 / 0.0394 / 0.0493 |
| **`P1-CNS2022`** | `binary` | LR | 0.9929 / **0.0071** / **0.0181** | 0.8321 / 0.2600 / 0.3336 *(FPR=0.168)* | **0.9944** / 0.1989 / 0.2385 *(FPR=0.004, FNR=0.003)* |
| **`P1-CNS2022`** | `binary` | RF | 0.9999 / **0.0004** / **0.0005** | 0.9943 / 0.0061 / 0.0097 | **0.9974** / **0.0047** / **0.0065** *(FPR=0.002, FNR=0.000)* |
| **`P1-CNS2022`** | `binary` | XGB | 0.9999 / **0.0001** / **0.0002** | 0.9950 / 0.0096 / 0.0138 | **0.9989** / **0.0087** / **0.0128** *(FPR=0.001, FNR=0.000)* |
| **`P1-CNS2022`** | `multiclass` | LR | 0.6569 / **0.0062** / **0.0322** | 0.6569 / 0.2109 / 0.2671 | **0.7236** / 0.2013 / 0.2547 |
| **`P1-CNS2022`** | `multiclass` | RF | 0.9741 / **0.0006** / **0.0008** | 0.9741 / 0.0078 / 0.0086 | **0.9890** / **0.0064** / 0.0103 |
| **`P1-CNS2022`** | `multiclass` | XGB | 0.9991 / **0.0000** / **0.0003** | **0.9991** / **0.0014** / **0.0017** | **0.9991** / 0.0069 / 0.0073 |

### Bu Ölçümden Çıkan 4 Kritik Bilimsel Ders
1. **`P1-CNS2022`, `P1-WTMC2021` çöküşünü tamamen gidermektedir:** `binary LR + isotonic` F1'i `0.6873 → 0.9944` (FNR `0.7026 → 0.0026`), `binary XGB + isotonic` ECE'si `0.0394 → 0.0087`, `multiclass XGB + temperature_scaling` ECE'si `0.1687 → 0.0014`, `multiclass RF + ovr_platt` F1'i `0.7954 → 0.9890` olarak iyileşmiştir.
2. **Ancak etiket düzeltmesi tek başına `val_calib` prior kaymasını yok etmez:** `P1-CNS2022` altında dahi, `val_calib`'deki `%54,88` Attack oranı (`val_select` ve `test`'te `%20,64`) nedeniyle `val_calib` üzerinde eğitilen `isotonic`/`platt`/`ovr_platt` kalibratörleri **özellikle LR'de** `val_select`'e aktarıldığında ECE'yi `0.0071 → 0.1989` (`binary`) ve `0.0062 → 0.2013` (`multiclass`) düzeyine çıkarmaktadır.
3. **RF ve XGBoost'ta `P1-CNS2022` kalibrasyonu son derece sağlıklıdır:** `binary RF/XGB + isotonic` (`val_select` ECE `0.0047 / 0.0087`, F1 `0.9974 / 0.9989`, FNR `0.0000`), `multiclass XGB + temperature_scaling` (`val_select` ECE `0.0014`, F1 `0.9991`) ve `multiclass RF + ovr_platt` (`val_select` ECE `0.0064`, F1 `0.9890`) hem olasılık kalitesi hem karar doğruluğu açısından yüksek kararlılık göstermektedir.
4. **Karar eşiği vs olasılık kalibrasyonu ayrımı:**
   - Monotonik bir kalibratör $g(\cdot)$ uygulandığında ham eşik $t_{\text{raw}} = 0.5$'in kalibre edilmiş olasılık uzayındaki karar-koruyucu karşılığı $t_{\text{pres}} = g(0.5)$'tir.
   - `P1-WTMC2021` altında `t_pres` `0.0002–0.11` arasına çökmüş (çünkü `val_calib` üst olasılıkları ezilmiştir); `P1-CNS2022` altında ise `RF/XGB` için `t_pres ≈ 0.997`'ye çıkmıştır (çünkü `val_calib` Attack prior'ı yüksek olduğu için düşük ham skorlar yukarı çekilmiştir).
   - `Platt` sigmoid'inde $g$ kesinlikle artan olduğundan `decision_agreement_preserving_threshold = 1.0000` (kararlar `%100` korunur); `Isotonic` parçalı-sabit (düz platolu) olduğundan eşit olasılık bloklarında hafif karar değişimi görülebilir.
   - Çok sınıflıda `temperature_scaling` (`argmax`'ı korur) `decision_agreement = 1.0000` sağlar; `ovr_platt` ise sınıf bazlı ölçekleme yaptığı için argmax kararlarını değiştirebilir (ör. `P1-CNS2022` `multiclass RF`'de `val_select` F1'i `0.9741 → 0.9890` artırmıştır).

---

## 4. Reliability Diagram Bulguları (`ip2_calibration_reliability_bins.json`)

15 eşit aralıklı olasılık kutusu (`[0, 1]`) incelendiğinde:
- **`P1-WTMC2021` (`identity`):** `[0.933, 1.000]` üst kutusunda ham modeller `%99+` güven üretmesine karşın WTMC 2021 etiketleri Perşembe `Infiltration - Portscan` akışlarını `Benign` saydığı için ampirik doğruluk `%50–%65` civarına düşmekte ve `ECE = 0.16–0.34` oluşmaktadır.
- **`P1-CNS2022` (`identity`):** Üst kutularda (`[0.933, 1.000]`) ampirik doğruluk `%99+`'a düzelmekte; ancak RF/XGB'nin `train`'de hiç görmediği Perşembe `Infiltration - Portscan` akışlarının bir kısmına `[0.067, 0.467]` alt/orta kutularında skor vermesi nedeniyle bu orta kutularda ampirik saldırı oranı yükselmektedir. `Isotonic` / `OvR Platt` `val_calib` OOF'de bu kutuları `ECE < 0.013` düzeyine indirgemektedir.

---

## 5. Keşifsel Pilot ve Metodolojik Sınırlılık Kaydı (D-IP2-6)

- **Keşifsel Pilot Şeffaflığı:** İlk aşamada `P1-WTMC2021` (`seed=42`, `without_ports`) ile eğitilen 6 modelin (`models/ip2/{binary,multiclass}/without_ports/*/seed_42/`) `test` metrikleri incelenmiş ve Perşembe `Infiltration - Portscan` kalibrasyon çöküşü bu keşifsel incelemede saptanmıştır. Bu 6 koşu **keşifsel pilot** olarak işaretlenmiştir; `test` kümesinin bir kez incelenmiş olması projenin metodolojik sınırlılıklar bölümünde açıkça raporlanacaktır.
- **Revize Pilot Temizliği:** Bu rapordaki tüm `P1-WTMC2021` vs `P1-CNS2022` karşılaştırmaları ve kalibrasyon değerlendirmeleri **yalnızca geliştirme verisinde (`train`, `val_select`, `val_calib`)** yürütülmüş, `test` kümesine **hiç erişilmemiştir**.
- **İP3 Konformal Kalibrasyon Bağımsızlığı:** Bu rapordaki olasılık kalibrasyonu yalnızca saldırı sınıfı olasılıklarına ($P(y \mid x)$) ilişkindir. İP3 konformal kalibrasyonu koşullu özellik tutarlılık artıklarını ($s_j(x)$) kalibre edecektir; dolayısıyla `P1-CNS2022` geçişi İP3 konformal kapsam garantisini otomatik olarak sağlamaz, İP3'te ayrıca doğrulanacaktır.

---

## 6. Tam Ölçekli Koşu (60 Model / 960 Senaryo) Öncesi Karar Önerileri

1. **Ana Etiket Protokolü:** **`P1-CNS2022`** ana deney protokolü olarak kabul edilmeli; **`P1-WTMC2021`** karşılaştırma/duyarlılık protokolü olarak (en az `seed=42, without_ports` 6 modelde veya ekip onayına göre 15 modelde) korunmalıdır.
2. **Kalibrasyon & `val_calib` Prior Kayması Politikası (2 Seçenek):**
   - **Seçenek K1 (Önerilen — `val_calib` Yeniden Katmanlama + LR Guard):** Haftalık `train/val/test` üyeliklerine **hiç dokunmadan** yalnızca `val` içindeki `val_select`/`val_calib` ayrımını `P1-CNS2022` `(day, attack_family)` ile dengeli kurmak (`stratified_cns_rebuilt`, her iki yarı `%37,8` Attack — `val_calib`'deki `%54,9` yığılmayı azaltır), VE her modelin `calibrator` seçiminde **`val_calib` OOF + `val_select` transfer tutarlılığını** birlikte denetleyerek `val_select` ECE'sini bozan kalibratörler yerine `identity` (`is_calibrated=False` açık bayrağıyla) veya `temperature_scaling` seçmek.
   - **Seçenek K2 (Mevcut `ip2_val_partition.parquet` + Sabit Kalibrasyon Kuralı):** Mevcut `ip2_val_partition.parquet` sabit tutulur; `RF` ve `XGB` için ikilide `isotonic`, çok sınıflıda `temperature_scaling` (veya `ovr_platt`), `LR` için `identity` (`is_calibrated=False`, ham skor olduğu açıkça raporlanarak) sabitlenir.
