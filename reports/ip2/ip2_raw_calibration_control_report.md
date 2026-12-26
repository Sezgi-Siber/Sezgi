# İP2 RAW vs CAL-DEFAULT vs CAL-MAPPED Ayrıştırma Kontrol Raporu (`ip2_raw_calibration_control_report.md`)

- **Tarih:** 16 Aralık 2026 *(İsimlendirme & Tie-Break Doğrulama Güncellemesi: `CAL-PRESERVED → CAL-MAPPED`, sayısal sonuçlar değiştirilmeden)*
- **Kapsam:** Mevcut 30 sabit `P1-CNS2022 without_ports` model paketi (`3 algoritma × 5 seed × 2 görev`, **sıfır yeniden eğitim**) × aynı **960 deterministik enjeksiyon senaryosu** × **3 karar mekanizması** (`RAW`, `CAL-DEFAULT`, `CAL-MAPPED`) = **86.400 kol değerlendirmesi** (`50,5 dk`: `3,3 dk` enjeksiyon üretimi + `38,2 dk` tek-geçiş model inference).
- **Birebir Tekrarlanabilirlik Doğrulaması:** `CAL-DEFAULT` kolu ile önceki `EXP-2D` arşivi (`ip2_exp2d_injection_summary.csv.gz`, 28.800 satır) arasındaki en büyük mutlak fark: **`max |flip_diff| = 0.000e+00`**, **`max |delta_f1_diff| = 0.000e+00`** (bit düzeyinde özdeş).
- **Veri Dosyaları:**
  - Özet CSV (Git'te sürümlü): `reports/ip2/ip2_raw_calibration_control.csv` (`2.160` satır, `0,76 MB`)
  - Tam 86.400 satırlık sıkıştırılmış arşiv: `reports/ip2/ip2_raw_calibration_control_full.csv.gz` (`7,17 MB`)
  - Süre, eşik ve tie-break doğrulama kaydı: `reports/ip2/ip2_raw_calibration_control_full_timing.json`

---

## 1. Üç Karar Mekanizmasının Tanımı, İzotonik Plato ve Kesin Tie-Break Kuralı

Üç kolda da aynı model paketleri, aynı 5 seed (`42, 123, 2026, 3407, 7777`), aynı 960 enjeksiyon senaryosu, aynı `419.471` `P1-CNS2022` test akışları ve aynı tek-geçiş ham olasılık matrisleri kullanılmıştır:
1. **`RAW`:** Ham model olasılığı $p_{\text{raw}}$ ve ikilide $t = 0.50$ (çok sınıflıda $\arg\max p_{\text{raw}}$).
2. **`CAL-DEFAULT`:** Mevcut K2 kalibratörü çıktısı $p_{\text{cal}} = g(p_{\text{raw}})$ ve ikilide $t = 0.50$ (çok sınıflıda $\arg\max p_{\text{cal}}$).
3. **`CAL-MAPPED`:** İkilide eşik eşleme kuralı $p_{\text{cal}} \ge t_{\text{cal}} = g(0.50)$ (daha önce `CAL-PRESERVED` olarak adlandırılmış olup, izotonik düz plato eşitlikleri nedeniyle ham $0.50$ karar sınırını tam korumadığı için **`CAL-MAPPED`** olarak yeniden adlandırılmıştır); çok sınıflıda argmax-koruyucu referans (`temperature_scaling` ve `identity` için `CAL-DEFAULT` ile özdeş; `ovr_platt` için $\arg\max p_{\text{raw}}$).

### 1.1 İkili İzotonik Kalibrasyonda Eşik Bükülmesi ve Düz Plato Eşitliği (`g(0.50)`)

`val_calib` bölmesindeki `%54,88` saldırı ön-olasılığı (prior) kayması nedeniyle `IsotonicRegression` her iki ağaç modelinde de $0.50$'yi üst platoya itmiş ve $p_{\text{cal}} \ge 0.50$ koşulunun efektif ham eşiğini sıfıra yaklaştırmıştır:

| Model | Seed | Kalibratör | $t_{\text{cal}} = g(0.50)$ | `CAL-DEFAULT` ($p_{\text{cal}} \ge 0.50$) Efektif Ham Eşiği | İzotonik Düz Plato Aralığı (`p_raw` aralığı @ $t_{\text{cal}}$) | Plato Genişliği | Temiz Testte Plato Eşitliği (`tie_clean`) | Enjekte Dilimde Ort. Plato Eşitliği (`tie_inj`) |
|---|---:|---|---:|---:|---|---:|---:|---:|
| LR | 5 seed | `identity` (`is_cal=False`) | `0.500000` | `0.5000` | `[0.5000, 0.5000]` | `0.0000` | `0` | `0.0` |
| RF | 42 | `isotonic` | `0.996648` | **`0.0373`** | `[0.4001, 0.9997]` | `0.5996` | `1.843` (5-seed ort.) | `3.581` (5-seed ort.) |
| RF | 123 | `isotonic` | `0.996732` | **`0.0299`** | `[0.4145, 0.9958]` | `0.5813` | — | — |
| RF | 2026 | `isotonic` | `0.996719` | **`0.0320`** | `[0.4195, 0.9986]` | `0.5791` | — | — |
| RF | 3407 | `isotonic` | `0.996726` | **`0.0179`** | `[0.4983, 0.6886]` | `0.1903` | — | — |
| RF | 7777 | `isotonic` | `0.995739` | **`0.0253`** | `[0.3881, 0.7595]` | `0.3714` | — | — |
| XGB | 42 | `isotonic` | `0.997467` | **`0.0038`** | `[0.0110, 0.9999]` | `0.9889` | `1.158` (5-seed ort.) | `835.2` (5-seed ort.) |
| XGB | 123 | `isotonic` | `0.995074` | **`0.0004`** | `[0.3232, 0.5272]` | `0.2040` | — | — |
| XGB | 2026 | `isotonic` | `0.996288` | **`0.0007`** | `[0.3118, 0.7115]` | `0.3997` | — | — |
| XGB | 3407 | `isotonic` | `0.997649` | **`0.0003`** | `[0.3556, 0.9999]` | `0.6443` | — | — |
| XGB | 7777 | `isotonic` | `0.972337` | **`0.0013`** | `[0.2998, 0.5057]` | `0.2059` | — | — |

**İzotonik Eşitlik (Tie) Mekanizması:** `IsotonicRegression` parçalı-sabit (basamaklı) bir fonksiyon olduğundan, $p_{\text{raw}} = 0.50$ noktası geniş bir düz platoya denk gelir (ör. `RF seed=42`'de `p_raw ∈ [0.4001, 0.9997]` aralığının tamamı aynı `0.996648` değerine eşlenir). Bu nedenle basit eşik eşleme kuralı **`CAL-MAPPED`** ($p_{\text{cal}} \ge t_{\text{cal}}$) uygulandığında `p_raw ∈ [0.4001, 0.5000)` bandındaki akışlar da plato eşitliği nedeniyle `Attack` sınıfında kalır; bu yüzden `CAL-MAPPED` kararları `RAW` ($p_{\text{raw}} \ge 0.50$) ile `%99+` örtüşmekle birlikte **tamamen özdeş değildir** (`binary RF` `RAW flip = 2.21%` vs `CAL-MAPPED = 1.88%`). `Platt` (katı artan sigmoid) veya `Temperature Scaling` bu plato eşitliği sorununu üretmez.

### 1.2 Kesin Karar Koruyucu Tie-Break Kuralı ve 8.808.885 Olasılık Üzerinde Doğrulama

Parçalı-sabit kalibratörlerde (`IsotonicRegression`) kalibre olasılıkları kullanırken ham $0.50$ karar sınırını **kesin (%100) biçimde korumak** gerektiğinde uygulanan resmi tie-break kuralı (`src/sezgi/ip2/raw_cal_control.py::predict_binary_cal_preserved_tiebreak`):

$$\hat{y}_{\text{tiebreak}} = \mathbb{I}\!\left[\big(p_{\text{cal}} > g(0.50)\big) \;\lor\; \big(p_{\text{cal}} = g(0.50) \;\land\; p_{\text{raw}} \ge 0.50\big)\right]$$

Monoton azalmayan her $g$ için matematiksel olarak $\hat{y}_{\text{tiebreak}} \equiv \mathbb{I}[p_{\text{raw}} \ge 0.50]$ özdeşliği geçerlidir. Bu kural mevcut **15 ikili sabit modelin tamamında** (`419.471` temiz test + `E1/E3/E4/E5` `rate=0.10, high, pc, single, seed=42` enjekte `167.788` akış = toplam **`8.808.885` olasılık değerlendirmesi**) yeniden eğitim yapılmadan doğrulanmıştır (`ip2_raw_calibration_control_full_timing.json`):

| Model | Seed | Kalibratör | Temiz Testte `CAL-MAPPED ≠ RAW` | Temiz Testte **Tie-Break ≠ RAW** | 4 Enjeksiyonda `CAL-MAPPED ≠ RAW` | 4 Enjeksiyonda **Tie-Break ≠ RAW** |
|---|---:|---|---:|---:|---:|---:|
| LR | 5 seed (`42..7777`) | `identity` | `0` | **`0`** | `0` | **`0`** |
| RF | `42 / 123 / 2026 / 3407 / 7777` | `isotonic` | `94 / 40 / 56 / 0 / 100` (`290`) | **`0 / 0 / 0 / 0 / 0`** | `618 / 358 / 893 / 2 / 1.823` (`3.694`) | **`0 / 0 / 0 / 0 / 0`** |
| XGB | `42 / 123 / 2026 / 3407 / 7777` | `isotonic` | `579 / 121 / 71 / 6 / 59` (`836`) | **`0 / 0 / 0 / 0 / 0`** | `1.526 / 502 / 53 / 281 / 179` (`2.541`) | **`0 / 0 / 0 / 0 / 0`** |
| **TOPLAM** | **15 sabit ikili model** | — | **`1.126` / `6.292.065`** | **`0` / `6.292.065`** | **`6.235` / `2.516.820`** | **`0` / `2.516.820`** |

**Doğrulama Sonucu:** `CAL-MAPPED` toplam `7.361` akışta (`1.126` temiz + `6.235` enjekte) izotonik plato eşitliği nedeniyle `RAW`'dan ayrılırken, tie-break kuralı **`0 / 8.808.885` uyuşmazlık** ile ham `RAW` karar sınırını bit düzeyinde korumuştur (`exact_raw_equivalence_verified = True`).

---

## 2. Model Kırılganlığı ile Kalibrasyon Etkisinin Kesin Ayrıştırılması (86.400 Değerlendirme)

### 2.1 Genel Özet (960 Senaryo × 5 Seed = 4.800 Değerlendirme / Satır)

| Görev | Model | Karar Kolu | Temiz F1 | Enjekte Flip (Ort ± SS) | $\Delta\text{Macro-F1}$ (Ort ± SS) | $\Delta\text{Precision}$ | $\Delta\text{Recall}$ | $\Delta\text{FPR}$ | $\Delta\text{FNR}$ |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| `binary` | LR | `RAW` = `CAL-DEF` = `CAL-MAPPED` | `0.9783` | **`0.0466 ± 0.0718`** | `-0.0060 ± 0.0131` | `-0.0050` | `-0.0140` | `+0.0012` | **`+0.0140`** |
| `binary` | **RF** | `CAL-DEFAULT` ($t=0.50$) | `0.9899` | **`0.1498 ± 0.1696`** | **`-0.0186 ± 0.0288`** | **`-0.0505`** | `+0.0000` | **`+0.0169`** | `-0.0000` |
| `binary` | **RF** | `CAL-MAPPED` ($t=g(0.5)$) | **`0.9958`** | **`0.0188 ± 0.0429`** | `-0.0026 ± 0.0081` | `-0.0006` | `-0.0075` | `+0.0001` | `+0.0075` |
| `binary` | **RF** | **`RAW`** ($t=0.50$) | **`0.9956`** | **`0.0221 ± 0.0483`** | `-0.0031 ± 0.0092` | `-0.0005` | `-0.0091` | `+0.0001` | `+0.0091` |
| `binary` | XGB | `CAL-DEFAULT` ($t=0.50$) | `0.9928` | `0.0164 ± 0.0219` | `-0.0021 ± 0.0042` | `-0.0046` | `-0.0019` | `+0.0013` | `+0.0019` |
| `binary` | XGB | `CAL-MAPPED` ($t=g(0.5)$) | **`0.9970`** | `0.0179 ± 0.0388` | `-0.0025 ± 0.0074` | `-0.0014` | `-0.0064` | `+0.0003` | `+0.0064` |
| `binary` | XGB | **`RAW`** ($t=0.50$) | **`0.9970`** | `0.0187 ± 0.0420` | `-0.0026 ± 0.0079` | `-0.0009` | `-0.0072` | `+0.0002` | `+0.0072` |
| `multiclass` | LR | `RAW` = `CAL-DEF` = `CAL-MAPPED` | `0.6408` | **`0.1042 ± 0.1243`** | `-0.0133 ± 0.0191` | `-0.0071` | `-0.0209` | — | — |
| `multiclass` | **RF** | `CAL-DEFAULT` (`4 ovr_platt, 1 temp`) | `0.9371` | **`0.1230 ± 0.1522`** | **`-0.0159 ± 0.0232`** | `-0.0101` | `-0.0176` | — | — |
| `multiclass` | **RF** | **`RAW` = `CAL-MAPPED`** | **`0.9667`** | **`0.0268 ± 0.0506`** | `-0.0109 ± 0.0205` | `-0.0005` | `-0.0176` | — | — |
| `multiclass` | XGB | `CAL-DEFAULT` (`5 ovr_platt`) | `0.9856` | `0.0240 ± 0.0419` | `-0.0069 ± 0.0180` | `-0.0028` | `-0.0092` | — | — |
| `multiclass` | XGB | **`RAW` = `CAL-MAPPED`** | `0.9853` | `0.0211 ± 0.0423` | `-0.0070 ± 0.0185` | `-0.0018` | `-0.0103` | — | — |

### 2.2 Üç Algoritma İçin Kırılganlık Ayrıştırması

1. **Random Forest — Kırılganlığın %78–%99'u Kalibrasyon Eşik Kaymasından Gelmektedir:**
   - **İkili (`binary`):** `CAL-DEFAULT`'taki `%14,98`'lik karar değişiminin **`%85,2`'si (`12,77` yüzde puan)** ham RF modelinden değil, `val_calib` prior-kaymalı `isotonic` kalibratörünün efektif eşiği `0.0179–0.0373`'e düşürmesinden kaynaklanmıştır! Hata türüne göre ayrıştırma çarpıcıdır:
     - `E3`: `RAW = %0,14` → `CAL-DEFAULT = %15,01` (**106× amplifikasyon — %99,1 kalibrasyon kaynaklı!**), `CAL-MAPPED = %0,09`.
     - `E4`: `RAW = %0,55` → `CAL-DEFAULT = %15,01` (**27× amplifikasyon — %96,3 kalibrasyon kaynaklı!**), `CAL-MAPPED = %0,59`.
     - `E5`: `RAW = %1,58` → `CAL-DEFAULT = %23,96` (**15× amplifikasyon — %93,4 kalibrasyon kaynaklı!**), `CAL-MAPPED = %0,46`.
     - `E1`: `RAW = %6,58` (`ΔFNR = +2,85%`, gerçek ham model duyarlılığı!) vs `CAL-DEFAULT = %5,94` (`ΔFPR = +0,66%`).
   - **Çok Sınıflı (`multiclass`):** `RAW` kolunda 5 seed son derece tutarlıdır (`s42..s7777`: `%2,71, %2,77, %2,73, %2,74, %2,44`; ort. **`%2,68`**). `seed=7777` **`temperature_scaling`** seçtiği için argmax'ı `%100` korumuş (`CAL-DEFAULT = RAW = %2,44`, `clean_f1 = 0.9761`). Buna karşılık **`ovr_platt`** seçilen 4 seed'de (`s42, s123, s2026, s3407`) `clean_f1` `0.9644 → 0.9274` düşmüş ve flip oranı **`%2,74 → %14,77` (5,4×)** yükselmiştir (`E3`: `%0,95 → %14,50`, `E4`: `%0,74 → %10,99`). Yani `multiclass RF`'deki kırılganlığın **`%78,2`'si `ovr_platt` argmax kaymasından** gelmektedir.
2. **XGBoost — Hem Ham Hem Kalibreli En Dayanıklı Model, Ancak `E1` Maskeleme Etkisi Önemli:**
   - **İkili (`binary`):** `RAW` (`%1,87`) ve `CAL-MAPPED` (`%1,79`) kollarında XGBoost son derece sağlamdır (`E3: %0,35`, `E4: %0,51`, `E5: %0,13`), ancak **`E1` (yön atama) hatasında `RAW = %6,49` (`ΔFNR = +2,81%`)** ile ham RF'ye (`%6,58`) neredeyse eşit duyarlılık gösterir! `CAL-DEFAULT`'ta `E1` flip'inin `%2,50` görünmesi, düşük eşik (`0.0003–0.0038`) nedeniyle saldırıların yanlışlıkla pozitif bölgede kalmasından (FNR maskelemesi) ileri gelmektedir; buna karşılık `E3/E4/E5`'te `CAL-DEFAULT` `FPR` üzerinden flip'i 3×–11× artırmıştır.
   - **Çok Sınıflı (`multiclass`):** `RAW` (`%2,11`) ile `CAL-DEFAULT` (`ovr_platt`, `%2,40`) neredeyse özdeştir; XGBoost'un yüksek güven marjı nedeniyle `ovr_platt` argmax'ı çok az (`+0,28` yüzde puan) kaydırmıştır. En büyük ham duyarlılık yine **`E1` (`%6,59`, `ΔF1 = -0.0212`)** altındadır.
3. **Logistic Regression — Kalibrasyondan Arındırıldığında Asıl En Kırılgan Ham Model:**
   - K2 politikası gereği `identity` (`is_calibrated=False`) olduğundan üç kol özdeştir.
   - Kalibrasyon karıştırıcısı temizlendiğinde (`RAW` ve `CAL-MAPPED` kolları), **gerçek ham model kırılganlık sıralaması** hem ikilide hem çok sınıflıda nettir:
     - **İkili (`RAW`):** **`LR (%4,66, ΔF1 -0.0060)` > `RF (%2,21, ΔF1 -0.0031)` > `XGBoost (%1,87, ΔF1 -0.0026)`**
     - **Çok Sınıflı (`RAW`):** **`LR (%10,42, ΔF1 -0.0133)` > `RF (%2,68, ΔF1 -0.0109)` > `XGBoost (%2,11, ΔF1 -0.0070)`**

---

## 3. Hata Türü, Şiddet ve `raw` vs `physically_consistent` Kırılımları (`RAW` Kolunda)

### 3.1 Hata Türü × Model (`RAW` Kolundaki Gerçek Mimari Duyarlılık)

| Görev | Hata Türü | LR `RAW` Flip / $\Delta$F1 | RF `RAW` Flip / $\Delta$F1 | XGB `RAW` Flip / $\Delta$F1 | En Duyarlı Hata Türü |
|---|---|---:|---:|---:|---|
| `binary` | `E1` (Yön) | `%4,74` / `-0.0060` | **`%6,58` / `-0.0094`** | **`%6,49` / `-0.0092`** | Ağaç modellerinde **1 numaralı ham tehdit (`ΔFNR +2,8%`)** |
| `binary` | `E3` (Artefakt) | `%1,04` / `-0.0012` | `%0,14` / `-0.0001` | `%0,35` / `-0.0005` | Ham ağaçlarda çok düşük (imputation + ağaç eşiği koruyor) |
| `binary` | `E4` (Ölçek) | **`%7,09` / `-0.0092`** | `%0,55` / `-0.0008` | `%0,51` / `-0.0007` | Doğrusal model (`StandardScaler`) ölçek kaymasına aşırı duyarlı |
| `binary` | `E5` (Şema) | **`%5,76` / `-0.0074`** | `%1,58` / `-0.0022` | `%0,13` / `-0.0002` | LR ve RF'de orta; ham XGB'de çok düşük |
| `multiclass` | `E1` (Yön) | **`%12,71` / `-0.0203`** | **`%6,64` / `-0.0225`** | **`%6,59` / `-0.0212`** | **Tüm 3 modelde en yüksek F1 kaybı!** |
| `multiclass` | `E3` (Artefakt) | `%2,97` / `-0.0090` | `%0,95` / `-0.0030` | `%0,40` / `-0.0006` | Düşük-orta |
| `multiclass` | `E4` (Ölçek) | **`%10,12` / `-0.0117`** | `%0,74` / `-0.0129` | `%1,02` / `-0.0050` | LR flip'te, RF nadir sınıf F1'de belirgin |
| `multiclass` | `E5` (Şema) | **`%15,88` / `-0.0123`** | `%2,38` / `-0.0053` | `%0,44` / `-0.0012` | LR'de en yüksek flip |

### 3.2 `physically_consistent` vs `raw` Etkisi Kalibrasyondan Bağımsız Olarak Daha da Güçlenmiştir!

Kalibrasyon artefaktından tamamen arındırılmış **`RAW`** ve **`CAL-MAPPED`** kollarında `physically_consistent` hataların `raw` hatalardan daha yüksek etki göstermesi **korunmuş, hatta `E3` ve `E4`'te çok daha keskinleşmiştir**:
- **`binary RAW`:** `E1: %5,73 → %6,15` (1,07×), `E3: %0,24 → %0,78` (**3,20×**), **`E4: %0,44 → %5,00` (11,33×!)**, **`E5: %1,68 → %3,30` (1,96×)**.
- **`multiclass RAW`:** `E1: %7,33 → %9,96` (**1,36×**, $\Delta\text{F1}: -0.0152 \to -0.0275$), `E3: %0,55 → %2,33` (**4,23×**), **`E4: %1,03 → %6,89` (6,69×!)**, `E5: %5,68 → %6,78` (1,19×).

### 3.3 Seed Bazlı Tutarlılık Özeti
- **`binary RF`:** `CAL-DEFAULT`'ta yüksek seed varyansı (`%11,96–%21,21`) varken, `RAW` (`%2,13–%2,37`) ve `CAL-MAPPED` (`%1,76–%2,14`) kollarında varyans **%95 oranında ortadan kalkmıştır**.
- **`multiclass RF`:** `CAL-DEFAULT`'ta `s7777` (`temperature_scaling: %2,44`) ile diğer 4 seed (`ovr_platt: %12,47–%16,90`) arasındaki 6 katlık uçurum, `RAW` kolunda tamamen kapanmıştır (`%2,44–%2,77`).
- **`binary/multiclass XGB` ve `LR`:** 5 seed'in tamamında dar ve tutarlı aralıktadır.
