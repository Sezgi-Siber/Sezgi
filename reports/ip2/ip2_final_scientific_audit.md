# İP2 Bağımsız Bilimsel Sonuç Denetimi Raporu (`ip2_final_scientific_audit.md`)

> [!NOTE]
> **Seçenek A Sonrası Kapanış Güncellemesi (16 Aralık 2026):** Bu belge, Seçenek A öncesindeki `HEAD = a3243a8` (`98/98` test, `Conditional Go`) tarihsel bağımsız denetim anlık görüntüsünü değiştirmeden korur. Önerilen **Seçenek A** tamamlaması (`104/104` test) gerçekleştirilmiş olup güncel, bağlayıcı sonuçlar aşağıdaki kapanış paketinde yer almaktadır:
> - **3-Kol Ayrıştırma (`RAW` / `CAL-DEFAULT` / `CAL-MAPPED`) & Kesin Tie-Break Doğrulaması (`0 / 8.808.885`):** `reports/ip2/ip2_raw_calibration_control_report.md`
> - **Oturum-Kümelenmiş Bootstrap + Holm Düzeltmesi, `EXP-2E (n=105)` ve `71.657` vs `71.668` 11 Kayıtlık Uzlaştırma:** `reports/ip2/ip2_clustered_statistical_audit.md` *(Bu belgenin Bölüm 2.3, 3.3 ve 3.4'ündeki ön $df=4$ / $n=960$ $p$-değerlerinin yerini alır.)*
> - **Nihai `Go` Kapanış Hükmü ve İP3/İP4 Devir Kuralları:** `reports/ip2/ip2_closure_report.md`

- **Denetim Tarihi:** 16 Aralık 2026
- **Denetlenen Sürüm:** `ip2` branch (`HEAD = a3243a8`, `origin/ip2` ile senkronize)
- **Denetim Kapsamı:** Mevcut kod, model paketleri (`90` model), `EXP-2D` (`28.800` inference), `EXP-2E` (`5.760` inference), etiket/bölme denetim çıktıları ve İP2 kapanış belgeleri üzerinde **salt-okunur, bağımsız bilimsel sonuç denetimi**. Hiçbir mevcut kod, model, veri kümesi veya deney çıktısı değiştirilmemiştir.
- **Bağlayıcı Referanslar:** `2209/2209A_SON_YUKLENECEK.pdf`, `docs/design/ip2_design.md`, `contracts/label_contract.yaml` (`v2.1.0`), `configs/ip2.yaml` (`v2.0.0`), Karar 1–2 ve `D-IP2-1..D-IP2-9`.

---

## Yönetici Özeti ve Kapanış Hükmü

**Genel Kapanış Hükmü: KOŞULLU HAZIR (Conditional Go — İki Kritik Metodolojik Bulgu Açıkça Ele Alınmadan Kesin Kapanış / Makale İddiası Yapılmamalıdır)**

İP2, yazılım mühendisliği, tekrarlanabilirlik, birim testleri (`98/98` başarılı), İP1 değişmezliği (`0` değişiklik) ve TÜBİTAK 2209-A iş paketi teslimatları (90 model, 960 senaryo, 28.800 EXP-2D + 5.760 EXP-2E inference) açısından **tamamlanmıştır**. Ancak bu bağımsız bilimsel denetim, mevcut `ip2_closure_report.md` özetinin doğrudan makaleye/İP4'e taşınması hâlinde ciddi yorum hatalarına yol açacak **dört yüksek etkili bilimsel bulgu** tespit etmiştir:

1. **KRİTİK BULGU 1 — `val_calib` Prior Kayması Kaynaklı Eşik Bükülmesi (Confounder):** Perşembe günündeki `71.657` `Infiltration - Portscan` akışının **%100'ü** `val_calib` içinde yer almaktadır (`train: 0`, `val_select: 0`, `test: 0`). Bu durum `P1-CNS2022` altında `val_calib` saldırı oranını `%20,71 → %54,88`'e çıkarmış; bunun üzerine eğitilen `isotonic` (ikili) ve `ovr_platt` (çok sınıflı) kalibratörleri **efektif ham karar eşiğini `0.5000`'den `0.0179–0.0373` (RF) ve `0.0003–0.0038` (XGBoost) düzeyine indirmiştir**. Sonuç olarak:
   - `P1-CNS2022` `binary RF/XGB` test `FPR` ve `ECE` değerleri kendi kalibresiz (`RAW`) sürümlerine ve `P1-WTMC2021` `identity` modellerine kıyasla **bozulmuştur** (`RF seed=42` RAW `ECE 0.0019` → K2 CAL `0.0090`; `FPR 0.0019 → 0.0067`).
   - Daha da önemlisi, `EXP-2D`'de gözlenen yüksek Random Forest kırılganlığının (ör. `binary RF E5` `%23,96` flip) **ezici çoğunluğu RF'nin ham ağaç kararından değil, `p_raw >= 0.018–0.037` eşiğini üreten `val_calib`-kaymalı kalibratörden** kaynaklanmaktadır (`seed=42` teşhisinde `binary RF E3/E4/E5` `RAW flip = %0,04–%0,26` iken `CAL flip = %11,64–%48,30` — **151×–287× artış**; `multiclass RF` içinde `temperature_scaling` seçilen tek seed `s7777` `flip = %2,44` verirken `ovr_platt` seçilen 4 seed `%12,47–%16,90` vermiştir).
2. **KRİTİK BULGU 2 — `P1-CNS2022` ile `P1-WTMC2021` Eğitim/Test Neredeyse Özdeştir:** `2.099.109` eşleşmiş akışta gerçek etiket değişikliği `train`'de yalnızca **`208` satır (`%0,0165`)**, `val_select`'te **`11` satır (`%0,0052`)**, `test`'te **`39` satır (`%0,0093`)** düzeyindedir; buna karşılık `val_calib`'de **`71.668` satır (`%34,18`)** değişmiştir. `test`'teki 39 değişikliğin 19'u `WebAttack` (`37 → 18`, `-%51,4`) nadir sınıfındadır. Dolayısıyla *"CNS2022 etiketleri genel model doğruluğunu artırır"* iddiası **desteklenmemektedir**.
3. **KRİTİK BULGU 3 — `EXP-2E` (`567 verified_clean`) Hem Bölme Karışımı Hem Şiddetli Sınıf Seçilim Yanlılığı İçerir:** `567` akışın `%37,6`'sı (`213`) **`train`**, `%37,6`'sı (`213`) **`val_calib`** (`182`'si Perşembe `Infiltration - Portscan`), `%6,3`'ü (`36`) `val_select`, yalnızca **`%18,5`'i (`105`) `test`** akışıdır; `197`'si `error_enriched` örneklemden gelir; ve yalnızca **2 sınıf** içerir (**`PortScan: 494 [%87,1]`**, **`Benign: 73 [%12,9]`**, diğer 7 saldırı ailesi **`0`**). Bağımsız test performansı veya çok sınıflı genel sağlamlık kanıtı olarak **kullanılamaz**.
4. **BULGU 4 — Port Ablation ve `E5` Şiddet Monotonluğu Nüansları:** Port eklemenin performansı düşürmesi `binary XGBoost` (`p=0.0083`), `multiclass XGBoost` (`p=0.0086`) ve `multiclass RF` (`p=0.0164`) için 5/5 seed'de istatistiksel olarak tutarlıdır; ancak `binary RF`'de anlamsızdır (`+0.0014`, `p=0.5555`), `multiclass LR`'de ise küçük pozitif (`+0.0076`) yönlüdür. Ayrıca `E5` enjeksiyonunda `medium < low < high` (tekdüze olmayan şiddet sırası) ve `E1`'de `%2,8–%3,1` göreceli oran sapması gözlenmiştir.

---

## 1. Etiket ve Veri Bölmesi Denetimi

### 1.1 `P1-CNS2022` vs `P1-WTMC2021` Gerçek Etiket Değişikliklerinin 4-Bölme Dağılımı

Aynı `2.099.109` exact-matched (`(day, flow_id, start_epoch_us)`) akış ve aynı sabit `data/splits/ip2_val_partition.parquet` bölmesi üzerinde yapılan tam sayısal denetim:

| Bölme (`four_way_split`) | Toplam Eşleşmiş Akış | Çok Sınıflı / İkili Etiket Farkı (`n`) | Fark Oranı | `P1-WTMC2021` Attack (`n` / `%`) | `P1-CNS2022` Attack (`n` / `%`) | Başlıca Değişiklik İçeriği |
|---|---:|---:|---:|---:|---:|---|
| **`train`** | 1.259.926 | **208** | **%0,0165** | 260.236 (%20,65) | 260.028 (%20,64) | `DoS → Benign` (142), `WebAttack → Benign` (52), `PortScan → Benign` (10), `Patator → Benign` (3), `Bot → Benign` (1) |
| **`val_select`** | 210.021 | **11** | **%0,0052** | 43.419 (%20,67) | 43.408 (%20,67) | `WebAttack → Benign` (9), `PortScan → Benign` (1), `DoS → Benign` (1) |
| **`val_calib`** | 209.691 | **71.668** | **%34,1779** | 43.419 (%20,71) | **115.073 (%54,88)** | **`Benign → PortScan` (`Infiltration - Portscan`: 71.657)**, `WebAttack → Benign` (6), `Benign → Infiltration` (4), `Patator → Benign` (1) |
| **`test`** | 419.471 | **39** | **%0,0093** | 86.623 (%20,65) | 86.584 (%20,64) | `WebAttack → Benign` (19), `Patator → Benign` (16), `DoS → Benign` (3), `Bot → Benign` (1) |
| **Toplam** | **2.099.109** | **71.926** | **%3,4265** | 433.697 (%20,66) | 505.093 (%24,06) | `%99,626` tek olay (`Infiltration - Portscan`, yalnızca `val_calib`) |

#### Nadir Sınıf Etkisi (`WebAttack` ve `Infiltration`)
Eşleşmiş `2.099.109` akışta genel oran `%0,01`'in altında olsa da, nadir sınıflarda göreli değişim çok yüksektir:
- **`WebAttack`:** `train` `116 → 64` (**-%44,8**), `val_select` `18 → 9` (**-%50,0**), `val_calib` `19 → 13` (**-%31,6**), `test` `37 → 18` (**-%51,4**).
- **`Infiltration`:** `val_calib` `3 → 7` (+4 akış), `train` (`20`) ve `test` (`6`) değişmez.
- **`Heartbleed`:** Tüm bölmelerde değişmez (`train: 11`, `val_select: 0`, `val_calib: 0`, `test: 0`).

### 1.2 `71.657` `Infiltration - Portscan` Akışının Tamamının `val_calib` İçinde Olmasının Sonuçlara Etkisi

Bu `71.657` akış (`64.723` benzersiz oturum) İP1 haftalık kronolojik bölmesinde Perşembe gününün `val` penceresine, `ip2_val_partition.parquet` içinde de %100 oranında `val_calib` yarısına düşmüştür (`train: 0`, `val_select: 0`, `test: 0`). Bunun sonuçlara **üç zincirleme etkisi** olmuştur:

1. **Çift Yönlü Dağılım Kayması (`Prior Shift` + `Unseen Sub-Domain Shift`):**
   - `P1-CNS2022` altında `val_calib` Attack oranı `%54,88`'dir (`train`, `val_select` ve `test` ise `%20,64–%20,67` → **2,66× prior farkı**).
   - Ek olarak, modeller `train`'de Perşembe iç-ağ tarama (`Infiltration - Portscan`) dağılımını hiç görmemiştir; dolayısıyla RF/XGB bu akışların önemli bir bölümüne düşük ama sıfır olmayan ham olasılıklar (`0.02–0.40`) üretmektedir.
2. **Kalibratörlerin Efektif Karar Eşiğini Aşırı Aşağı Çekmesi (Sayısal İspat):**
   `models/ip2/P1-CNS2022/binary/without_ports/` altındaki kayıtlı `isotonic` kalibratörleri üzerinde `p_cal(p_raw) >= 0.50` koşulunun ham olasılık uzayındaki karşılığı ölçülmüştür:
   - **`binary random_forest` (`isotonic`, 5 seed):** Efektif ham eşik `0.5000` yerine **`p_raw >= 0.0179 – 0.0373`** (`s42: 0.0373`, `s123: 0.0299`, `s2026: 0.0320`, `s3407: 0.0179`, `s7777: 0.0253`).
   - **`binary xgboost` (`isotonic`, 5 seed):** Efektif ham eşik `0.5000` yerine **`p_raw >= 0.0003 – 0.0038`** (`s42: 0.0038`, `s123: 0.0004`, `s2026: 0.0007`, `s3407: 0.0003`, `s7777: 0.0013`).
   - Bu bükülme, test kümesinde `FNR`'yi azaltırken (`RF: 0.0066 → 0.0004`) **`FPR`'yi 2×–3,5×** (`RF: 0.0019 → 0.0067`; `XGB: 0.0019 → 0.0038`) ve **`ECE`'yi 4,7×–5,8×** (`RF: 0.0019 → 0.0090`; `XGB: 0.0019 → 0.0110`) kötüleştirmiştir.
3. **EXP-2D Kırılganlık Ölçümlerine Doğrudan Karışması (Confounding):**
   Aynı eşik sıkışması, temiz `Benign` akışların küçük çıkarıcı gürültüsüyle (`p_raw: 0.000 → 0.04`) anında `Attack` sınırını aşmasına yol açmış ve EXP-2D'deki `RF` karar değişim oranlarını **5×–405×** şişirmiştir (ayrıntılar Bölüm 3.5).

### 1.3 Desteklenmeyen "CNS2022 Model Başarısını Artırır" İddiaları

`P1-CNS2022` ve `P1-WTMC2021` (`without_ports`, 5 seed eşleştirilmiş karşılaştırma) sonuçları ayrıştırıldığında (`seed=42` ham vs K2-kalibreli kontrol dahil):

| Görev | Model | `P1-CNS2022` (K2) − `P1-WTMC2021` (K2) $\Delta$F1 | Paired $t$ ($p$) | `P1-CNS2022` `s42` **RAW** vs **K2 CAL** Test F1 / ECE | Doğru Bilimsel Yorum |
|---|---|---:|---:|---|---|
| `binary` | LR | `+0.0003 ± 0.0000` | `12.99 (0.0002)` | İkisi de `identity` (`0.9783` vs `0.9780`) | Pratik olarak farksız (`+%0,03`). |
| `binary` | RF | **`-0.0060 ± 0.0014`** | `-9.67 (0.0006)` | RAW `0.9956 / 0.0019` → CAL `0.9918 / 0.0090` | **Ham performans özdeş** (`0.9956` vs `0.9959`); `-0.0060` düşüş tamamen `val_calib` prior-kaymalı `isotonic` kaynaklıdır (`dFPR = +0.0066`). |
| `binary` | XGB | **`-0.0045 ± 0.0027`** | `-3.83 (0.0186)` | RAW `0.9969 / 0.0019` → CAL `0.9954 / 0.0110` | **Ham performans özdeş** (`0.9969` vs `0.9973`); `-0.0045` düşüş ve `+0.0122` ECE artışı `isotonic` prior kaymasındandır. |
| `multiclass` | LR | `+0.0151 ± 0.0000` | `n/a` (std=0) | İkisi de `identity` (`0.6408` vs `0.6257`) | `BruteForce/Patator` (`0.889 → 0.955`) ve `Bot` (`0.083 → 0.154`) artışı; mutlak performans hâlâ zayıf (`0.64`). |
| `multiclass` | RF | `-0.0117 ± 0.0149` | `-1.75 (0.1550)` | RAW `0.9763 / 0.0021` → CAL `0.9324 / 0.0090` | İstatistiksel olarak anlamsız; RAW CNS (`0.9763`) yüksekken `ovr_platt` (`4/5` seed) `Bot`/`PortScan` F1'ini düşürmüştür. |
| `multiclass` | XGB | `+0.0049 ± 0.0086` | `1.28 (0.2688)` | RAW `0.9931 / 0.0019` → CAL `0.9933 / 0.0059` | İstatistiksel olarak **anlamsız (`p=0.269`)**; `WebAttack` F1'inin `0.911 (n=37) → 0.971 (n=18)` yükselmesi 19 `Attempted` akışın `Benign`'e çekilmesinden kaynaklanır. |

**Sonuç:** *"P1-CNS2022 model başarısını genel olarak artırır"* iddiası **desteklenmez**. `P1-CNS2022`'nin gerçek ve desteklenen faydası, **`val_calib`'deki Perşembe `Infiltration - Portscan` etiket çelişkisini gidererek post-hoc kalibratörlerin `val_select` aktarım kapısından geçebilmesini sağlamasıdır** (`P1-WTMC2021`'de `0/20` RF/XGB modeli geçerken, `P1-CNS2022`'de `40/40` geçmiştir) — ancak bu geçiş dahi `val_calib`'deki `%54,88` prior kaymasını ortadan kaldırmamıştır.

### 1.4 `1.705` Eşleşmeyen Akışın (`unmatched_no_cns`) Etkisi

- **Toplam oran:** `1.705 / 2.100.814 = %0,0812` (`train: 582 [%0,046]`, `val_select: 109 [%0,052]`, `val_calib: 444 [%0,211]`, `test: 570 [%0,136]`).
- **Sınıf bileşimi (WTMC2021 P1):** `Benign: 1.425 (%83,6)`, `PortScan: 131 (%7,7)`, `DoS: 104 (%6,1)`, `DDoS: 45 (%2,6)`. Nadir sınıflardan (`WebAttack`, `Bot`, `Infiltration`, `Heartbleed`, `BruteForce/Patator`) **0 akış** dışlanmıştır.
- **Karşılaştırma güvencesi:** D-IP2-7 gereği hem `P1-CNS2022` hem `P1-WTMC2021` karşılaştırma modelleri aynı `2.099.109` eşleşmiş akış üzerinde eğitilip test edildiği için, bu `1.705` akış iki protokol arasında herhangi bir örneklem yanlılığı yaratmamaktadır. Etkisi `%0,1`'in altındadır ve sessiz varsayılan atanmadığı için metodolojik olarak temizdir.

---

## 2. 90 Referans Modelin İstatistiksel Denetimi

Kaynaklar: `reports/ip2/ip2_reference_models_cns2022.csv` (`60` model), `reports/ip2/ip2_reference_models_wtmc2021.csv` (`30` model) ve `reports/ip2/confusion_matrices/` (`90` JSON).

### 2.1 İkili Sınıflandırma — Tam 5-Seed Dökümü (45 Model)

| Politika | Özellik Seti | Model | Kalibrasyon (`is_cal`) | 5-Seed Test Macro-F1 (`s42, s123, s2026, s3407, s7777`) | Ort ± SS [Min, Maks] | FPR (Ort ± SS) | FNR (Ort ± SS) | AUROC | AUPRC | Brier | ECE | Log Loss |
|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `P1-CNS2022` | `without_ports` | LR | `identity` (0/5) | `0.9783, 0.9783, 0.9783, 0.9783, 0.9783` | `0.9783 ± 0.0000` `[0.9783, 0.9783]` | `0.0160 ± 0.0000` | `0.00871 ± 0.00000` | `0.99696` | `0.97771` | `0.0114` | `0.0119` | `0.0907` |
| `P1-CNS2022` | `without_ports` | RF | `isotonic` (5/5) | `0.9918, 0.9896, 0.9905, 0.9874, 0.9902` | `0.9899 ± 0.0016` `[0.9874, 0.9918]` | `0.0084 ± 0.0014` | `0.00031 ± 0.00005` | `0.99991` | `0.99973` | `0.0051` | `0.0094` | `0.0212` |
| `P1-CNS2022` | `without_ports` | XGB | `isotonic` (5/5) | `0.9954, 0.9917, 0.9936, 0.9887, 0.9945` | **`0.9928 ± 0.0026`** `[0.9887, 0.9954]` | `0.0060 ± 0.0022` | `0.00021 ± 0.00006` | `0.99996` | `0.99974` | `0.0065` | `0.0139` | `0.0297` |
| `P1-CNS2022` | `with_ports` | LR | `identity` (0/5) | `0.9773, 0.9773, 0.9773, 0.9773, 0.9773` | `0.9773 ± 0.0000` `[0.9773, 0.9773]` | `0.0165 ± 0.0000` | `0.00990 ± 0.00000` | `0.99633` | `0.97309` | `0.0126` | `0.0130` | `0.1081` |
| `P1-CNS2022` | `with_ports` | RF | `isotonic` (5/5) | `0.9911, 0.9881, 0.9910, 0.9971, 0.9890` | `0.9913 ± 0.0035` `[0.9881, 0.9971]` | `0.0072 ± 0.0031` | `0.00037 ± 0.00050` | `0.99996` | `0.99980` | `0.0048` | `0.0088` | `0.0180` |
| `P1-CNS2022` | `with_ports` | XGB | `isotonic` (5/5) | `0.9875, 0.9802, 0.9764, 0.9836, 0.9773` | `0.9810 ± 0.0046` `[0.9764, 0.9875]` | `0.0160 ± 0.0039` | `0.00002 ± 0.00001` | `0.99997` | `0.99981` | `0.0101` | `0.0157` | `0.0372` |
| `P1-WTMC2021` | `without_ports` | LR | `identity` (0/5) | `0.9780, 0.9780, 0.9780, 0.9781, 0.9781` | `0.9780 ± 0.0000` `[0.9780, 0.9781]` | `0.0162 ± 0.0000` | `0.00888 ± 0.00003` | `0.99688` | `0.97722` | `0.0116` | `0.0126` | `0.0920` |
| `P1-WTMC2021` | `without_ports` | RF | `identity` (0/5) | `0.9968, 0.9957, 0.9957, 0.9958, 0.9957` | `0.9959 ± 0.0005` `[0.9957, 0.9968]` | `0.0018 ± 0.0003` | `0.00617 ± 0.00019` | `0.99994` | `0.99987` | `0.0014` | `0.0019` | `0.0048` |
| `P1-WTMC2021` | `without_ports` | XGB | `identity` (0/5) | `0.9973, 0.9973, 0.9973, 0.9973, 0.9973` | `0.9973 ± 0.0000` `[0.9973, 0.9973]` | `0.0019 ± 0.0000` | `0.00118 ± 0.00003` | `0.99999` | `0.99996` | `0.0016` | `0.0016` | `0.0062` |

> **Seed Determinizmi Notu:** `LogisticRegression(solver="lbfgs")` konveks optimizasyon kullandığından 5 seed'in tamamında özdeş (`std = 0.0000`) sonuç üretmektedir; bu beklenen matematiksel davranıştır.

### 2.2 Dokuz Sınıflı Sınıflandırma — Tam 5-Seed Dökümü (45 Model; `Heartbleed`: `test_support = 0`)

| Politika | Özellik Seti | Model | Kalibrasyon (`is_cal`) | 5-Seed `macro_f1_supported` (`s42..s7777`) | Supported Ort ± SS [Min, Maks] | `macro_f1_all9` (Ort ± SS) | Weighted-F1 | Brier (MC) | ECE | Log Loss |
|---|---|---|---|---|---:|---:|---:|---:|---:|---:|
| `P1-CNS2022` | `without_ports` | LR | `identity` (0/5) | `0.6408, 0.6408, 0.6408, 0.6408, 0.6408` | `0.6408 ± 0.0000` `[0.6408, 0.6408]` | `0.5696 ± 0.0000` | `0.9842` | `0.0280` | `0.0125` | `0.1113` |
| `P1-CNS2022` | `without_ports` | RF | `ovr_platt` (4), `temp` (1) | `0.9324, 0.9407, 0.9301, 0.9064, 0.9761` | `0.9371 ± 0.0252` `[0.9064, 0.9761]` | `0.8330 ± 0.0224` | `0.9907` | `0.0141` | `0.0098` | `0.0274` |
| `P1-CNS2022` | `without_ports` | XGB | `ovr_platt` (5/5) | `0.9933, 0.9835, 0.9839, 0.9836, 0.9835` | **`0.9856 ± 0.0043`** `[0.9835, 0.9933]` | **`0.8761 ± 0.0038`** | **`0.9979`** | **`0.0041`** | **`0.0063`** | **`0.0141`** |
| `P1-CNS2022` | `with_ports` | LR | `identity` (0/5) | `0.6484, 0.6484, 0.6484, 0.6484, 0.6484` | `0.6484 ± 0.0000` `[0.6484, 0.6484]` | `0.5763 ± 0.0000` | `0.9874` | `0.0235` | `0.0105` | `0.1287` |
| `P1-CNS2022` | `with_ports` | RF | `ovr_platt` (5/5) | `0.9167, 0.8925, 0.8874, 0.8845, 0.9039` | `0.8970 ± 0.0133` `[0.8845, 0.9167]` | `0.7973 ± 0.0118` | `0.9902` | `0.0124` | `0.0073` | `0.0226` |
| `P1-CNS2022` | `with_ports` | XGB | `ovr_platt` (5/5) | `0.9771, 0.9801, 0.9748, 0.9676, 0.9700` | `0.9739 ± 0.0051` `[0.9676, 0.9801]` | `0.8657 ± 0.0045` | `0.9971` | `0.0058` | `0.0064` | `0.0206` |
| `P1-WTMC2021` | `without_ports` | LR | `identity` (0/5) | `0.6257, 0.6257, 0.6257, 0.6257, 0.6257` | `0.6257 ± 0.0000` `[0.6257, 0.6257]` | `0.5562 ± 0.0000` | `0.9808` | `0.0400` | `0.0163` | `0.1545` |
| `P1-WTMC2021` | `without_ports` | RF | `identity` (0/5) | `0.9440, 0.9435, 0.9433, 0.9414, 0.9717` | `0.9488 ± 0.0128` `[0.9414, 0.9717]` | `0.8434 ± 0.0114` | `0.9971` | `0.0028` | `0.0018` | `0.0081` |
| `P1-WTMC2021` | `without_ports` | XGB | `identity` (0/5) | `0.9749, 0.9748, 0.9845, 0.9845, 0.9845` | `0.9806 ± 0.0053` `[0.9748, 0.9845]` | `0.8717 ± 0.0047` | `0.9974` | `0.0043` | `0.0022` | `0.0078` |

#### Sınıf Bazlı Çok Sınıflı Test F1 Kırılımı (`P1-CNS2022`, 5 Seed Ort ± SS)
- **`without_ports` LR:** `Benign(332.887)=0.988`, `DoS(34.230)=0.985`, `DDoS(19.011)=0.999`, `PortScan(31.799)=0.944`, `Patator(1.374)=0.955`; ancak nadir sınıflarda **çöküş**: `WebAttack(18)=0.018`, `Bot(146)=0.154`, `Infiltration(6)=0.081`.
- **`without_ports` RF:** `Benign=0.994`, `DoS=0.996`, `DDoS=0.999`, `PortScan=0.946±0.024`, `Patator=0.989`, `WebAttack=0.871±0.067`, **`Bot=0.836±0.191`** *(yüksek seed varyansı: `ovr_platt` vs `temp_scaling`)*, `Infiltration=0.866±0.063`.
- **`without_ports` XGBoost:** `Benign=0.999`, `DoS=0.998`, `DDoS=0.999`, `PortScan=0.989`, `Patator=0.989`, `WebAttack=0.971`, **`Bot=1.000`**, `Infiltration=0.938±0.034`.

### 2.3 Port Ablation (`with_ports − without_ports`, `P1-CNS2022`) İstatistiksel Tutarlılık Denetimi

| Görev | Model | $\Delta$Macro-F1 (Ort ± SS) | Negatif Seed | Paired $t$ ($p$, $df=4$) | $\Delta$Brier | $\Delta$ECE | $\Delta$Log Loss | Tutarlılık Hükmü |
|---|---|---:|---:|---:|---:|---:|---:|---|
| `binary` | LR | `-0.0010 ± 0.0000` | **5/5** | `n/a` (deterministik) | `+0.0012` | `+0.0010` | `+0.0174` | Küçük ama 5/5 deterministik düşüş |
| `binary` | RF | `+0.0014 ± 0.0047` | 3/5 | `+0.643 (p=0.5555)` | `-0.0004` | `-0.0006` | `-0.0032` | **İstatistiksel olarak anlamsız** (3 seed negatif, `s3407` `+0.0097` aykırı) |
| `binary` | XGB | **`-0.0118 ± 0.0054`** | **5/5** | **`-4.858 (p=0.0083)`** | `+0.0035` | `+0.0019` | `+0.0076` | **Güçlü ve tutarlı düşüş** (`FPR: 0.0060 → 0.0160`) |
| `multiclass` | LR | `+0.0076 ± 0.0000` | 0/5 | `n/a` (deterministik) | `-0.0044` | `-0.0021` | `+0.0174` | Küçük artış (`Bot 0.154→0.221`), ancak `Log Loss` kötüleşti |
| `multiclass` | RF | **`-0.0401 ± 0.0225`** | **5/5** | **`-3.981 (p=0.0164)`** | `-0.0017` | `-0.0025` | `-0.0048` | **Çok güçlü düşüş** (`Bot` sınıfı `0.836 → 0.420` çöktü!) |
| `multiclass` | XGB | **`-0.0116 ± 0.0054`** | **5/5** | **`-4.806 (p=0.0086)`** | `+0.0017` | `+0.0001` | `+0.0064` | **Güçlü ve tutarlı düşüş** (`WebAttack 0.971 → 0.828`) |

**Değerlendirme:** *"Port özellikleri her modelde performansı düşürür"* ifadesi **aşırı genellemedir** (`binary RF`'de fark anlamsız, `multiclass LR`'de küçük pozitif). **Desteklenen doğru ifade:** Port özelliklerinin eklenmesi, özellikle yüksek kapasiteli ağaç tabanlı modellerde (`binary XGB`, `multiclass RF`, `multiclass XGB`) **5/5 seed'de istatistiksel olarak anlamlı ($p < 0.02$) genelleme düşüşüne** yol açmakta; `multiclass RF`'de `Bot` sınıfını (`0.836 → 0.420`), `multiclass XGB`'de `WebAttack` sınıfını (`0.971 → 0.828`) oturum/ephemeral-port ezberlemesi yoluyla belirgin biçimde bozmaktadır.

---

## 3. EXP-2D Hata Enjeksiyonu Denetimi (`28.800` Inference)

Kaynak: `reports/ip2/ip2_exp2d_injection_summary.csv.gz` (`960` benzersiz senaryo × `30` `P1-CNS2022 without_ports` modeli; `419.471` test akışı).

### 3.1 Hata Türü × Görev × Algoritma Kırılımı (`Decision Flip Rate` vs $\Delta\text{Macro-F1}$ Ayrımı)

| Görev | Algoritma | Hata Türü | Enjekte Satırda Flip (Ort ± SS) | Tüm Testte Flip (Ort) | $\Delta\text{Macro-F1}$ (Ort ± SS) | En Kötü $\Delta\text{F1}$ | $\Delta\text{FPR}$ (Ort) | $\Delta\text{FNR}$ (Ort) |
|---|---|---|---:|---:|---:|---:|---:|---:|
| `binary` | LR (`identity`) | `E1` | `0.0474 ± 0.0553` | `0.0043` | `-0.0060 ± 0.0110` | `-0.0499` | `+0.0007` | **`+0.0163`** |
| `binary` | LR (`identity`) | `E3` | `0.0104 ± 0.0239` | `0.0009` | `-0.0012 ± 0.0040` | `-0.0257` | `+0.0001` | `+0.0034` |
| `binary` | LR (`identity`) | `E4` | `0.0709 ± 0.1005` | `0.0064` | `-0.0092 ± 0.0183` | `-0.0793` | `+0.0037` | **`+0.0156`** |
| `binary` | LR (`identity`) | `E5` | `0.0576 ± 0.0698` | `0.0052` | `-0.0074 ± 0.0132` | `-0.0649` | `+0.0004` | **`+0.0210`** |
| `binary` | RF (`isotonic`*) | `E1` | `0.0594 ± 0.0517` | `0.0053` | `-0.0076 ± 0.0102` | `-0.0699` | **`+0.0066`** | `+0.0000` |
| `binary` | RF (`isotonic`*) | `E3` | `0.1501 ± 0.1412` | `0.0135` | `-0.0189 ± 0.0259` | `-0.1670` | **`+0.0170`** | `-0.0000` |
| `binary` | RF (`isotonic`*) | `E4` | `0.1501 ± 0.0880` | `0.0135` | `-0.0191 ± 0.0202` | `-0.0853` | **`+0.0170`** | `+0.0000` |
| `binary` | RF (`isotonic`*) | `E5` | `0.2396 ± 0.2619` | `0.0216` | `-0.0287 ± 0.0439` | `-0.1896` | **`+0.0272`** | `-0.0000` |
| `binary` | XGB (`isotonic`*) | `E1` | `0.0250 ± 0.0370` | `0.0023` | `-0.0032 ± 0.0071` | `-0.0411` | `+0.0006` | **`+0.0077`** |
| `binary` | XGB (`isotonic`*) | `E3` | `0.0103 ± 0.0043` | `0.0009` | `-0.0013 ± 0.0013` | `-0.0054` | `+0.0011` | `+0.0000` |
| `binary` | XGB (`isotonic`*) | `E4` | `0.0163 ± 0.0085` | `0.0015` | `-0.0021 ± 0.0022` | `-0.0123` | `+0.0018` | `+0.0000` |
| `binary` | XGB (`isotonic`*) | `E5` | `0.0139 ± 0.0149` | `0.0013` | `-0.0018 ± 0.0036` | `-0.0296` | `+0.0015` | `+0.0001` |
| `multiclass` | LR (`identity`) | `E1 / E3 / E4 / E5` | `0.1271 / 0.0297 / 0.1012 / 0.1588` | `0.0114 / 0.0027 / 0.0091 / 0.0143` | `-0.0203 / -0.0090 / -0.0117 / -0.0123` | `-0.0980` (`E1`) | — | — |
| `multiclass` | RF (`ovr_platt`* / `temp`) | `E1 / E3 / E4 / E5` | `0.0996 / 0.1450 / 0.1099 / 0.1376` | `0.0089 / 0.0131 / 0.0099 / 0.0124` | `-0.0215 / -0.0129 / -0.0155 / -0.0138` | `-0.1540` (`E1`) | — | — |
| `multiclass` | XGB (`ovr_platt`*) | `E1 / E3 / E4 / E5` | `0.0656 / 0.0058 / 0.0166 / 0.0079` | `0.0059 / 0.0005 / 0.0015 / 0.0007` | `-0.0206 / -0.0014 / -0.0039 / -0.0018` | `-0.1260` (`E1`) | — | — |

*\*`val_calib` `%54,88` prior kaymasına maruz kalibratör etkisi için Bölüm 3.5'e bakınız.*

**`Decision Flip` vs `FNR / FPR` Yön Farkı (Kritik Güvenlik İçgörüsü):**
- **LR (`identity`)** tüm hata türlerinde ağırlıklı olarak **saldırıları kaçırmaktadır (`dFNR = +0.0034 .. +0.0210`, `dFPR = +0.0001 .. +0.0037`)** — yani hata altında *False Negative* (güvenlik körleşmesi) üretir.
- **XGBoost**, `E1` (yön atama) altında ağırlıklı olarak *False Negative* (`dFNR = +0.0077`) üretirken, `E3/E4/E5` altında düşük düzeyde *False Positive* (`dFPR = +0.0011 .. +0.0018`) üretir.
- **RF (`isotonic`)** ise `E1/E3/E4/E5`'in tamamında **neredeyse %100 *False Positive* (`dFPR = +0.0066 .. +0.0272`, `dFNR ≈ 0.0000`)** üretmektedir — bu tek-yönlü davranış doğrudan Bölüm 3.5'te açıklanan `p_raw >= 0.018–0.037` kalibrasyon eşik kaymasının parmak izidir!

### 3.2 Oran, Şiddet, Arite ve Seed Kırılımları

- **Enjeksiyon Oranı (`1%, 5%, 10%, 20%`):** Beklendiği üzere enjekte edilen satırlardaki koşullu flip oranı orandan bağımsız olarak sabittir (`E1 binary: 0.0442 / 0.0439 / 0.0439 / 0.0439`; `E5 binary: 0.1037 / 0.1037 / 0.1037 / 0.1037`), buna karşılık toplam $\Delta\text{Macro-F1}$ oranla neredeyse kusursuz doğrusal ölçeklenir (`E1 binary`: `-0.0006 → -0.0031 → -0.0063 → -0.0125`; `E4 binary`: `-0.0012 → -0.0058 → -0.0114 → -0.0223`).
- **Şiddet (`low, medium, high`) ve `E5` Tekdüzesizlik Bulgusu:**
  - `E1`, `E3`, `E4` beklenen tekdüze artışı (`low < medium < high`) gösterir (ör. `E4 binary`: `0.0237 → 0.0824 → 0.1311`; `E1 binary`: `0.0244 → 0.0328 → 0.0747`).
  - **`E5` İstisnası (`medium < low < high`):** `binary E5` (`low: 0.0785`, `medium: 0.0104`, `high: 0.2222`), `multiclass E5` (`low: 0.0614`, `medium: 0.0273`, `high: 0.2157`). **Kök Neden (`src/sezgi/ip2/injection/operators.py`):** `E5 low` yüksek öneme sahip `fwd_pkt_len_mean ↔ fwd_pkt_len_std` sütunlarını iki yönlü takas ederken (2 sütun mutasyonu), `E5 medium` yalnızca tek yönlü `fwd_header_len ← bwd_header_len` üzerine yazması (1 sütun mutasyonu, yakın büyüklükler) yapmaktadır. Dolayısıyla `E5` etiketleri nicel şiddet değil, **semantik şema hatası kategorisidir**.
- **Arite (`single` vs `multi`):** Tüm 8 `(görev × hata türü)` grubunda `multi > single` (`E1 binary: 0.0675 vs 0.0204 [3.3×]`; `E3 binary: 0.0782 vs 0.0357 [2.2×]`; `E5 binary: 0.1305 vs 0.0769 [1.7×]`; `E1 multiclass: 0.1421 vs 0.0527 [2.7×]`).
- **Seed Kararlılığı:**
  - **Enjeksiyon seed'leri (`42..7777`):** Son derece kararlı (`binary flip`: `0.07087 – 0.07099`, sapma `< %0,2`; `multiclass flip`: `0.08356 – 0.08388`).
  - **Model seed'leri (`42..7777`):** `LR` deterministik (`std = 0`), `XGBoost` çok kararlı (`binary flip: 0.0146–0.0198`; `multiclass flip: 0.0232–0.0264`). **Buna karşılık `RF`'de şiddetli seed varyansı vardır:** `binary RF` (`s42: 0.1196`, `s3407: 0.2121` — en düşük `p_raw >= 0.0179` kalibrasyon eşikli seed!) ve **`multiclass RF`** (`s42/s123/s2026/s3407 [ovr_platt]: 0.1247–0.1690` vs **`s7777 [temperature_scaling]: 0.0244`!**).

### 3.3 Aynı 960 Senaryo Üzerinde Eşleştirilmiş Model Karşılaştırması (Wilcoxon Testi)

Her senaryo için 5 model seed'inin ortalaması alınarak 960 eşleştirilmiş çift üzerinde:
- **İkili (`binary`):**
  - `RF vs XGBoost`: `RF` ortalama `+0.1334` daha yüksek flip (%87,4 senaryoda `RF > XGB`, Wilcoxon $p = 1.57 \times 10^{-137}$), $\Delta\text{F1}$ `-0.0165` daha kötü (%87,5 senaryoda).
  - `LR vs XGBoost`: `LR` `+0.0302` daha yüksek flip (%57,9 senaryoda, $p = 1.33 \times 10^{-23}$), ancak $\Delta\text{F1}$ yalnızca %49,4 senaryoda daha kötü (etki hata türüne bağlı).
  - `RF vs LR`: `RF` `+0.1032` daha yüksek flip (%79,0 senaryoda, $p = 1.84 \times 10^{-101}$).
- **Çok Sınıflı (`multiclass`):**
  - `RF vs XGBoost`: `+0.0991` (%89,4 senaryoda, $p = 7.23 \times 10^{-136}$).
  - `LR vs XGBoost`: `+0.0803` (%79,5 senaryoda, $p = 9.84 \times 10^{-131}$).
  - `RF vs LR`: `+0.0188` (%52,0 senaryoda, **$p = 0.197$ — istatistiksel olarak anlamsız!**).

### 3.4 `physically_consistent` vs `raw` Farkı ve Özellik Bağımlılık Kök Nedeni

Tüm 8 `(görev × hata türü)` eşleştirilmiş karşılaştırmasında `physically_consistent > raw` farkı son derece yüksek istatistiksel anlamlılık taşımaktadır:

| Görev | Hata Türü | `raw` Flip (Ort ± SS) | `phys_cons` Flip (Ort ± SS) | Eşleştirilmiş Fark | `pc > raw` Payı | Paired $t$ ($p$) | Baskın Yayılım Bağımlılık Zinciri (`propagation.py`) |
|---|---|---:|---:|---:|---:|---:|---|
| `binary` | `E1` | `0.0305 ± 0.0454` | `0.0574 ± 0.0521` | `+0.0269` | `%95,1` | `36.27 (1.2e-216)` | `tot_{fwd,bwd}_pkts, totlen_*` → `down_up_ratio, {fwd,bwd}_pkt_len_mean, pkt_len_mean, pkt_size_avg, flow/fwd/bwd_pkts_s, flow_byts_s` |
| `binary` | `E3` | `0.0520 ± 0.0996` | `0.0619 ± 0.1113` | `+0.0099` | `%74,9` | `19.15 (1.5e-74)` | `flow_duration → 0 / negatif` → `flow_byts_s, flow_pkts_s, fwd_pkts_s, bwd_pkts_s` (`Inf/NaN` yayılımı; `init_*_win_byts` yayılım üretmez `prop=nan`) |
| `binary` | `E4` | `0.0542 ± 0.0821` | `0.1039 ± 0.1000` | `+0.0497` | `%81,4` | `23.66 (5.4e-108)` | `flow_duration × c` ($10^{-1}, 10^{-3}, 10^{-6}$) → `{flow_byts_s, flow_pkts_s, fwd_pkts_s, bwd_pkts_s} / c` (ters ölçeklenme) |
| `binary` | `E5` | `0.0798 ± 0.1363` | `0.1276 ± 0.2204` | `+0.0478` | `%63,7` | `17.93 (2.8e-66)` | `E5 high` (`flow_duration ↔ totlen_fwd_pkts`, `tot_fwd_pkts ↔ flow_iat_mean`) → tüm hız + ortalama uzunluk + `down_up_ratio` (`flip = %24,4–%34,4`!) |
| `multiclass` | `E1 / E3 / E4 / E5` | `0.0818 / 0.0524 / 0.0462 / 0.0899` | `0.1131 / 0.0679 / 0.1056 / 0.1130` | `+0.031 / +0.016 / +0.059 / +0.023` | `%87,8 / %60,6 / %88,8 / %54,3` | tümü $p \le 1.3 \times 10^{-15}$ | Aynı deterministik hız/oran/ortalama-uzunluk zincirleri |

**Kök Neden Yorumu:** `raw` modda yalnızca 1–3 kök sütun değiştiğinde, ağaç ve doğrusal modeller bozulmamış türetilmiş sütunlardaki (`flow_byts_s`, `flow_pkts_s`, `fwd_pkt_len_mean`, `pkt_size_avg`, `down_up_ratio`) artıklık (redundancy) sayesinde doğru tahmini koruyabilmektedir. `physically_consistent` modda bu türetilmiş hız ve ortalama-uzunluk sütunları da kök hatayla eşzamanlı güncellendiğinde, modelin güvendiği tüm artıklı ipuçları bozulmakta ve karar değişimi 1,2×–2,3× artmaktadır.

### 3.5 Kritik Teşhis: EXP-2D Kırılganlığında Kalibrasyon Etkisinin Ayrıştırılması

`seed=42`, `P1-CNS2022`, `without_ports`, `rate=0.10, high, physically_consistent, single` üzerinde mevcut sabit model paketlerinin ham (`RAW`) vs kalibreli (`CAL`) karar değişimleri karşılaştırılmıştır:

| Görev | Model (Kalibratör) | `E1` RAW → CAL (Kat) | `E3` RAW → CAL (Kat) | `E4` RAW → CAL (Kat) | `E5` RAW → CAL (Kat) |
|---|---|---:|---:|---:|---:|
| `binary` | RF (`isotonic`, `p_raw≥0.0373`) | `0.0138 → 0.0901` (**6,6×**) | `0.0013 → 0.1981` (**151,1×**) | `0.0004 → 0.1164` (**287,2×**) | `0.0026 → 0.4830` (**184,2×**) |
| `binary` | XGB (`isotonic`, `p_raw≥0.0038`) | `0.0005 → 0.0020` (**4,5×**) | `0.0008 → 0.0112` (**13,8×**) | `0.0012 → 0.0121` (**10,4×**) | `0.0014 → 0.0126` (**9,0×**) |
| `multiclass` | RF (`ovr_platt`) | `0.0056 → 0.1635` (**29,4×**) | `0.0486 → 0.2549` (**5,3×**) | `0.0008 → 0.3089` (**404,9×**) | `0.0800 → 0.3664` (**4,6×**) |
| `multiclass` | XGB (`ovr_platt`) | `0.0017 → 0.0016` (0,97×) | `0.0024 → 0.0070` (3,0×) | `0.0029 → 0.0127` (4,4×) | `0.0030 → 0.0023` (0,77×) |

**Bu denetimin en önemli bulgusu:** Mevcut `EXP-2D` sonuçları **yalnızca ham model mimarisinin kırılganlığını değil**, `%54,88` Attack prior'lı `val_calib` üzerinde eğitilen `isotonic` ve `ovr_platt` kalibratörlerinin karar sınırını `p_raw ≈ 0` yakınına sıkıştırmasından doğan **kalibrasyon-amplifikasyonu etkisini** birlikte ölçmektedir. Ham (`RAW`) modellerin kendisi (özellikle `binary RF` ve `binary XGB`) çok daha düşük karar değişimi göstermektedir (`%0,04–%1,38`); ancak gerçek dünya dağıtımlarında prior kaymalı kalibrasyon uygulandığında çıkarıcı hatalarının etkisinin **iki basamaklı katlarla (10×–287×)** büyüyebildiği çarpıcı bir ampirik sonuç olarak ortaya çıkmıştır!

### 3.6 İstenen (`target_rate`) vs Gerçekleşen (`realized_rate`) Enjeksiyon Oranı Denetimi

- **`E3`, `E4`, `E5` (720 senaryo):** Tam uyum (`max |realized - target| <= 1.1 × 10^-6`, `eligible_pool_insufficient = 0`).
- **`E1` (240 senaryo):** `eligible_pool_insufficient = 0` olmakla birlikte, gerçekleşen oran hedeflenenin **%2,80 – %3,12 altında** kalmıştır (`0.01 → 0.009688..0.010001`, ort. `0.009942`; `0.20 → 0.194395..0.200000`, ort. `0.198846`).
  - **Kök Neden:** `E1` `single` modda (`tot_fwd_pkts / tot_bwd_pkts`, `totlen_fwd_pkts / totlen_bwd_pkts`) ileri ve geri değerleri birebir eşit olan simetrik akışlar (`xf == xb`) veya yuvarlama sonrası (`round((1-α)xf + αxb) == xf` düşük `α=0.25` şiddetinde küçük tamsayı paket sayıları) no-op doğrulama filtresiyle elenmektedir. Bu sapma `realized_rate` sütununda şeffafça kayıtlıdır ve gizlenmemiştir.
- **Karar 1 Maskeleme:** `E1` ve `E3`'te her senaryoda en fazla `34` `natural_b_error` ve `255` `needs_review` satırı (test kümesindeki bağımsız doğrulanmış akışlardan) temiz başlangıç havuzundan başarıyla hariç tutulmuştur.

---

## 4. EXP-2E Kontrol Alt Kümesi (`567 verified_clean`) Denetimi

Kaynaklar: `data/processed/weekly/weekly_verified_clean_reference.parquet` ve `reports/ip2/ip2_verified_clean_control_report.csv.gz`.

### 4.1 Yapısal Bileşim ve Seçilim Yanlılığı Tablosu

| Boyut | `567 verified_clean` Dağılımı | Tam `P1-CNS2022` Veri Kümesi (`2.099.109`) | Seçilim Yanlılığı Tespiti |
|---|---|---|---|
| **CNS2022 Eşleme** | `567/567` (`%100` `matched_exact`), `182` WTMC↔CNS uyuşmazlığı (`Infiltration - Portscan`) | `%99,92` eşleşmiş, `%3,43` uyuşmazlık | Uyumsuzluk oranı **%32,1** (tam kümenin ~9,4 katı) |
| **4-Bölme Dağılımı** | **`train: 213 (%37,6)`**, **`val_calib: 213 (%37,6)`**, `val_select: 36 (%6,3)`, **`test: 105 (%18,5)`** | `60 / 10 / 10 / 20` | **KRİTİK:** `%81,5`'i eğitim/doğrulama satırıdır; bağımsız test değildir! |
| **Örneklem Türü** | `unbiased: 370 (%65,3)`, **`error_enriched: 197 (%34,7)`** | — | Hata-zenginleştirilmiş İP1 örneklemi karışıktır (tarafsız değil) |
| **Sınıf Dağılımı (`P1-CNS2022`)** | **`PortScan: 494 (%87,1)`** (`312` Cuma + `182` Perşembe), **`Benign: 73 (%12,9)`**, diğer **7 aile = `0`** | Benign `%75,9`, DoS `%7,4`, PortScan `%11,0`, DDoS `%4,1`, diğer `%1,6` | **ŞİDDETLİ SINIF YANLILIĞI:** 9 sınıftan yalnızca 2'si mevcut; `test` parçasında (`n=105`) 94 PortScan + 11 Benign |
| **Gün & Oturum** | `Friday: 320`, `Thursday: 195` (**%90,8 Perş+Cuma**), `Wed: 20`, `Tue: 18`, `Mon: 14`; `567/567` tekil oturum | 5 gün dengeli | `test` parçasında (`n=105`) `Mon/Tue/Wed = 0`, `Fri = 102`, `Thu = 3` |
| **Kullanılabilir Özellik** | **66 / 66 doğrulanabilir özellik %100 `clean_verified`** (`0` `b_error`, `0` `needs_review`); `10` `non_verifiable` (`bulk/subflow`) | 66 doğrul. + 10 doğrul. olmayan | Yüksek özellik temizliği doğrulanmıştır |

### 4.2 `5.760` Inference Bileşimi ve Havuz Yetersizliği

- **Bileşim:** `6` sabit model (`P1-CNS2022`, `without_ports`, `seed=42`, `binary` + `multiclass` × `LR, RF, XGBoost`) × `960` benzersiz enjeksiyon senaryosu = **`5.760` inference** (`78,1 s`).
- **Havuz Yetersizliği (`180` satır = `30` benzersiz senaryo × `6` model):** Tamamı `E5 / low / single` (`fwd_pkt_len_mean ↔ fwd_pkt_len_std`, oran `%5, %10, %20`, `raw` ve `physically_consistent`). `567` akışın %87'si kısa tek/çift-paketli `PortScan` olduğu için yalnızca **`19` akışta** `fwd_pkt_len_mean != fwd_pkt_len_std` koşulu sağlanmış, dolayısıyla `%5 (28)`, `%10 (57)` ve `%20 (113)` hedeflerinde en fazla `19` satıra enjeksiyon yapılabilmiştir.
- **Neden `binary LR` `clean_f1 = 0.7533` Çıktı?** Bölme bazında ayrıştırıldığında: `train (n=213)` `F1 = 0.9797`, `val_select (n=36)` `F1 = 1.0000`, `test (n=105)` `F1 = 0.9735`; ancak **`val_calib (n=213, 208 Attack — 182'si Perşembe Infiltration - Portscan)` içinde `LR F1 = 0.4154` (`FNR = 0.4038`)** olduğu için tüm `567` satırın birleştirilmiş F1'i `0.7533`'e çekilmiştir.

### 4.3 `567 verified_clean` Alt Kümesi Hangi İddiaları Destekler / Destekleyemez?

- **Destekler:** (1) 66 doğrulanabilir özelliğin tamamının bağımsız `dpkt` ile %100 temiz olduğu kanıtlanmış akışlarda dahi sentetik çıkarıcı hatalarının model kararlarını değiştirdiğinin dahili kanıtı; (2) Extractor B'nin bilinen artık hatalarının (`init_bwd_win_byts`, `fwd_act_data_pkts`) tam-temiz filtrelemeyi tek tip kısa akışlara (`%87,1 PortScan`) sıkıştırdığının ve bu yüzden **Karar 1 (özellik-düzeyinde maskeleme)** yaklaşımının zorunluluğunun ampirik kanıtı.
- **Destekleyemez:** (1) Bağımsız genelleme veya test performansı iddiası (`%81,5` `train/val` satırı ve `%34,7` `error_enriched` içerir); (2) `DoS`, `DDoS`, `BruteForce`, `WebAttack`, `Bot`, `Infiltration`, `Heartbleed` sınıfları için herhangi bir çok sınıflı sağlamlık iddiası (`destek = 0`).

---

## 5. Test Kümesi, Genellenebilirlik ve İP6 Dış Doğrulama Gerekçesi

1. **Keşifsel Pilot Test İncelemesi Sınırı (`D-IP2-6`):** İlk `P1-WTMC2021` pilotundaki 6 modelin `test` metriklerinin incelenmesi sonucunda Perşembe `Infiltration - Portscan` problemi fark edilmiş ve ardından geliştirme-verisi temelli `P1-CNS2022` + `K2` revizyonuna gidilmiştir. Revize seçimler `test`'e bakmadan yapılmış olsa da, `test` kümesi proje yaşam döngüsünde bir kez gözlemlenmiş olduğu için artık "tamamen dokunulmamış (blind holdout)" kabul edilmemeli; **"tek-tur keşifsel denetim sonrası dondurulmuş iç test bölmesi"** olarak raporlanmalıdır.
2. **İç Veri Kümesi Yapısal Kısıtları (`CIC-IDS2017`):**
   - Tek kampüs test ortamı, tek hafta (5 iş günü), sabit saldırgan/kurban IP profilleri.
   - Nadir sınıflarda çok düşük veya sıfır test desteği: `Heartbleed (test=0)`, `Infiltration (test=6)`, `WebAttack (test=18)`, `Bot (test=146)`.
   - `Infiltration - Portscan` (`71.657` akış) yalnızca Perşembe `val_calib`'de bulunduğundan test kümesinde bu alt-tür hiç temsil edilmemektedir.
3. **İP6 Bağımsız Dış Doğrulama (`CSE-CIC-IDS2018`) Zorunluluğu:** Mevcut iç test sonuçları, aynı ağ topolojisi içindeki zamansal/oturum-ayrık genellemeyi ölçer; ancak farklı ağ mimarisine, farklı arka plan trafik dağılımına ve tamamen kör (blind) bir dış veri kümesine transfer edilebilirliği kanıtlamaz. 2209-A'daki İP6 (`CSE-CIC-IDS2018`) aşaması hem keşifsel pilot test incelemesi sınırlılığını telafi etmek hem de SEZGİ güvenilirlik katmanının (İP3–İP4) ortam-dışı geçerliliğini kanıtlamak için bilimsel olarak vazgeçilmezdir.

---

## 6. Desteklenen ve Desteklenmeyen Bilimsel İddialar

### 6.1 Güçlü Biçimde Desteklenen İddialar
1. **Çoklu-çıkarıcı / etiket tutarlılığı etkisi:** `WTMC2021` pencere kuralları ile `CNS2022` referans etiketleri arasındaki uyuşmazlığın `%99,63`'ü (`71.657/71.926`) Perşembe `Infiltration - Portscan` akışlarındadır ve tamamı `val_calib` içinde yer aldığı için `P1-WTMC2021` altında tüm post-hoc kalibratörler `val_select` aktarım kapısında başarısız olmaktadır (`0/20` RF/XGB geçti; `P1-CNS2022`'de `40/40` geçti).
2. **Fiziksel tutarlı hataların daha tehlikeli olması:** `physically_consistent` enjeksiyonlar, tüm 4 hata türünde (`E1, E3, E4, E5`) ve her iki görevde `raw` enjeksiyonlardan istatistiksel olarak anlamlı ($p \le 1.3 \times 10^{-15}$) ve 1,2×–2,3× daha yüksek karar değişimi ve F1 kaybı üretmektedir; bunun nedeni `flow_duration`, paket/bayt sayıları ve türetilmiş hız/ortalama-uzunluk özellikleri arasındaki deterministik bağımlılıkların artıklığı yok etmesidir.
3. **Ağaç tabanlı modellerde port ezberlemesi:** `with_ports` eklenmesi `binary XGB` (`p=0.0083`), `multiclass RF` (`p=0.0164`) ve `multiclass XGB` (`p=0.0086`) modellerinde 5/5 seed'de anlamlı test Macro-F1 düşüşüne yol açmaktadır.
4. **Prior-kaymalı post-hoc kalibrasyonun çıkarıcı hatalarını büyütmesi:** Kalibrasyon bölmesindeki `%54,88` Attack prior kayması altında eğitilen `isotonic`/`ovr_platt` kalibratörleri karar eşiğini ham olasılık uzayında `0.0003–0.0373` bandına çekerek çıkarıcı hatalarına karşı karar değişimini (özellikle RF'de) iki basamaklı katlarla (5×–405×) büyütmektedir.
5. **Özellik-düzeyinde maskeleme (Karar 1) gerekliliği:** Tamamen temiz `567 verified_clean` alt kümesi `%87,1 PortScan` ve yalnızca 2 sınıftan ibaret olup 7 saldırı ailesinde sıfır desteğe sahiptir; dolayısıyla İP2/İP3'te özellik-düzeyinde maskeleme zorunludur.

### 6.2 Desteklenmeyen (Rapordan/Makaleden Çıkarılması Gereken) İddialar
1. ~~*"P1-CNS2022 etiketleri referans modellerin genel test başarısını artırır."*~~ → **Yanlış.** `train`'de `%0,0165`, `test`'te `%0,0093` etiket değişir; ham RF/XGB test F1'i özdeştir, K2-kalibreli ikili RF/XGB'de ise prior kayması nedeniyle test F1 hafifçe düşmüş (`-0.0060 / -0.0045`) ve ECE artmıştır.
2. ~~*"Random Forest mimarisi doğası gereği XGBoost'tan 10–15× daha kırılgandır."*~~ → **Karıştırılmış (confounded) iddia.** Mevcut EXP-2D'deki 10–15× farkın büyük bölümü RF mimarisinden değil, `val_calib` `%54,88` prior'lı `isotonic`/`ovr_platt` kalibratörünün efektif eşiği `0.018–0.037`'ye indirmesinden kaynaklanmaktadır (`RAW RF` flip oranı `%0,04–%1,38`, `multiclass RF s7777 temperature_scaling` flip oranı `%2,44`).
3. ~~*"Port özellikleri tüm modellerde test performansını düşürür."*~~ → **Aşırı genelleme.** `binary RF`'de anlamsız (`p=0.56`), `multiclass LR`'de küçük pozitif (`+0.0076`).
4. ~~*"EXP-2E (`567 verified_clean`) bağımsız bir temiz test kontrolüdür."*~~ → **Yanlış.** `%81,5`'i `train/val` satırı, `%34,7`'si `error_enriched` ve `%87,1`'i `PortScan` sınıfıdır.
5. ~~*"E5 enjeksiyonunda model bozulması şiddetle tekdüze (`low < medium < high`) artar."*~~ → **Yanlış.** `E5` semantik şema kategorileri nedeniyle `medium < low < high` gözlenmiştir.

---

## 7. Makalede Kullanılabilecek Kalibre Edilmiş Sonuç İfadeleri

- **Referans Modeller (P1-CNS2022, `without_ports`, 5 seed):** *"Oturum ve zaman bütünlüğü korunan haftalık bölmede (`n_test = 419.471` mikrosaniye-eşleşmiş akış), ikili saldırı tespitinde XGBoost (`Macro-F1 = 0.9928 ± 0.0026`, `AUROC = 0.99996`, `FNR = 0.0002`), Random Forest (`0.9899 ± 0.0016`) ve kalibresiz Lojistik Regresyon'dan (`0.9783 ± 0.0000`) daha yüksek performans sergilemiştir. Dokuz sınıflı saldırı ailesi görevinde (test desteği sıfır olan `Heartbleed` hariç 8 destekli sınıf üzerinden `macro_f1_supported`), XGBoost (`0.9856 ± 0.0043`, `Weighted-F1 = 0.9979`) belirgin üstünlük sağlamış; Lojistik Regresyon ise nadir saldırı ailelerinde (`WebAttack: 0.018`, `Infiltration: 0.081`, `Bot: 0.154`) sınırlı kalarak `0.6408` ortalamasına ulaşmıştır."*
- **Port Ablation:** *"L4 port numaralarının (`src_port`, `dst_port`) eklenmesi, ağaç tabanlı yüksek kapasiteli modellerde beş rastgele tohumun tamamında istatistiksel olarak anlamlı test genelleme düşüşüne yol açmıştır (`binary XGBoost: ΔF1 = -0.0118, p = 0.0083`; `multiclass XGBoost: ΔF1 = -0.0116, p = 0.0086`; `multiclass RF: ΔF1 = -0.0401, p = 0.0164`, özellikle `Bot` F1 `0.836 → 0.420`). Bu bulgu, akış-tabanlı davranışsal NIDS modellerinde portsuz özellik profilinin (`without_ports`) birincil tercihini deneysel olarak desteklemektedir."*
- **Fiziksel Tutarlı Hata Enjeksiyonu:** *"28.800 model-senaryo değerlendirmesinde (30 sabit model × 960 deterministik senaryo), türetilmiş hız ve ortalama-uzunluk özelliklerinin deterministik bağımlılık grafiği üzerinden güncellendiği fiziksel tutarlı (`physically_consistent`) hatalar, tüm hata türlerinde (`E1, E3, E4, E5`) ham (`raw`) hatalardan istatistiksel olarak anlamlı ($p \le 1.3 \times 10^{-15}$) ve 1,2×–2,3× daha yüksek karar değişimi üretmiştir."*
- **Kalibrasyon Prior-Kayması ve Kırılganlık Etkileşimi:** *"Kalibrasyon alt kümesindeki sınıf ön-olasılığı kayması (`val_calib` saldırı oranı `%54,88` vs `train/test` `%20,64`), post-hoc `isotonic` ve `ovr_platt` kalibratörlerinin karar eşiğini ham olasılık uzayında aşırı aşağı çekmesine (`p_raw ≥ 0.0003–0.0373`) yol açarak hem test `FPR`'sini hem de çıkarıcı hataları altındaki karar değişim oranlarını belirgin biçimde büyütmüştür. Bu bulgu, NIDS dağıtımlarında özellik güvenilirliği denetiminin (İP3) yanı sıra prior-duyarlı kalibrasyonun önemini göstermektedir."*

---

## 8. İP3'e Geçiş Öncesi Öneriler ve Kapanış Aksiyon Seçenekleri

Mevcut İP2 kod tabanı ve 98/98 test paketi sağlamdır; ancak **İP4'te sabit model + sabit kalibratör + sabit karar eşiği kullanılacağı için**, İP2'yi kesin kapatıp İP3'e geçmeden önce ekip/danışman onayına sunulması gereken **iki somut seçenek** vardır:

1. **Seçenek A — Hafif ve Hızlı Bilimsel Tamamlama (Önerilen, ~45 dk ek çalışma, mevcut 90 model eğitilmeden):**
   - **A1 (Kalibrasyon-Etkisi Ayrıştırması):** Mevcut 30 eğitilmiş `P1-CNS2022` `without_ports` modelinin **ham (`RAW`) estimator'ları** (ve/veya karar sınırını koruyan `temperature_scaling` / `decision_preserving_threshold`) üzerinde EXP-2D'nin hafif bir eşleştirilmiş kontrol koşusunu (ör. `seed=42` 6 model × 960 senaryo = `~9 dk` veya 30 model × 960 = `~40 dk`) alarak *"ham model kırılganlığı"* ile *"prior-kaymalı kalibrasyon amplifikasyonu"* etkisini 960 senaryonun tamamında kesin biçimde ayrıştırmak.
   - **A2 (EXP-2E `test`-only ayrımı):** Mevcut `ip2_verified_clean_control_report.csv.gz` içinde yalnızca `test` parçasındaki `n=105` akışı ayrı özetleyerek `train/val` karışımını tamamen şeffaflaştırmak.
   - **A3 (`ip2_closure_report.md` güncellemesi):** Bu denetimdeki 5 desteklenmeyen iddiayı düzelten, `D-IP2-10` kararıyla İP4 sabit-model/sabit-eşik politikasını (`RAW / temperature_scaling` vs `K2 isotonic`) netleştiren nihai revizyonu ekleyip `ip2 → main` PR'ını açmak.
2. **Seçenek B — Mevcut Çıktıları Değiştirmeden Koşullu Kapanış ve İP3'e Geçiş:**
   - İP2 kod/model çıktıları mevcut hâliyle dondurulur; bu bağımsız denetim raporu (`ip2_final_scientific_audit.md`) İP2 kapanış paketinin ayrılmaz parçası olarak eklenir ve İP4 öncesinde sabit model kalibrasyon/eşik politikası (`decision_preserving_threshold` veya `temperature_scaling`) ayrıca karara bağlanır.
   - **İP3 İçin Özel Not:** İP3 konformal kalibrasyonu, saldırı sınıfı olasılıklarını ($P(y \mid x)$) değil, koşullu özellik regresyon artıklarını ($s_j(x)$) kalibre edecektir; dolayısıyla `val_calib`'deki Perşembe `Infiltration - Portscan` yoğunluğu İP3'te de **kovaryat kayması (covariate shift)** oluşturma potansiyeline sahiptir! İP3 tasarımında konformal kalibrasyonun gün/saldırı-ailesi alt gruplarındaki koşullu kapsamı (group-conditional coverage) baştan zorunlu denetim maddesi olarak eklenmelidir.
