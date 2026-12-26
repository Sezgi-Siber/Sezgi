# İP2 Oturum-Kümelenmiş İstatistiksel Güvenilirlik, `EXP-2E (n=105)` ve Sayısal Uzlaştırma Denetimi (`ip2_clustered_statistical_audit.md`)

- **Tarih:** 16 Aralık 2026
- **Kapsam:** Mevcut `90` sabit model paketi (**sıfır yeniden eğitim**), `reports/ip2/ip2_raw_calibration_control_full.csv.gz` (`86.400` kol-değerlendirmesi), `419.471` `P1-CNS2022` test akışı (`416.006` benzersiz oturum kümesi), `567` / `n=105` `verified_clean` alt kümesi ve `2.100.814` haftalık İP1 akışı üzerinde bağımsız istatistiksel güvenilirlik ve sayısal tutarlılık denetimi.
- **Uygulanan Yöntemler:**
  1. **Oturum-Kümelenmiş Bootstrap (`weekly_group_id`):** Her tekrarlamada akış satırları yerine **`416.006` benzersiz oturum kümesi** yerine koyarak örneklenmiştir (benzersiz küme vektörleri üzerinde **kesin Multinomial toplulaştırma — sıfır yaklaşım hatası**, ikili/EXP-2D için $B = 10.000$ [çözünürlük tabanı $2/(B+1) = 0.0002$], 9-sınıflı çok sınıflı için $B = 1.000$ [$0.0020$]).
  2. **Hiyerarşik Yapısal-Senaryo Eşleştirmesi:** `28.800` satır bağımsız kabul edilmemiş; 5 model seed'i × 5 enjeksiyon seed'i önce ortalanarak her yapısal senaryo `(error_type, target_rate, severity, mode, arity)` başına **tek bir eşleştirilmiş gözlem** ($n = 48$ model çiftleri için, $n = 24$ `physically_consistent vs raw` için) alınmış, Cohen $d_z$, %95 bootstrap güven aralığı ve Wilcoxon işaretli-sıra testi hesaplanmıştır.
  3. **Çoklu Karşılaştırma Düzeltmesi:** Her test ailesinde kesin adım-aşağı **Holm-Bonferroni** aile-bazlı hata oranı (FWER) düzeltmesi (`src/sezgi/ip2/statistical_audit.py`) uygulanmıştır.

---

## 1. Önceki `n=28.800` / `n=960` $p$-Değerlerindeki Bağımsız Gözlem Birimi Sorunu

Önceki denetimde (`ip2_final_scientific_audit.md`) raporlanan $p \le 10^{-100}$ düzeyindeki Wilcoxon ve eşleştirilmiş-$t$ değerleri **sözde-tekrarlama (pseudo-replication)** içermektedir; bunun üç yapısal nedeni vardır:
1. **Ortak Test Havuzu Bağımlılığı:** 960 senaryonun tamamı aynı `419.471` test akışı (`416.006` oturum) üzerinden örneklenmektedir; 4 oran × 5 enjeksiyon seed'i birbirinden bağımsız yeni popülasyonlar değildir.
2. **Oturum-İçi Korelasyon:** Aynı oturum kümesine (`weekly_group_id`) ait akışlar bağımsız değildir; bu nedenle akış-düzeyinde değil oturum-kümesi düzeyinde yeniden örnekleme gerekir.
3. **Çoklu Karşılaştırma ve Kalibrasyon Karıştırıcısı:** Onlarca karşılaştırma Holm düzeltmesi olmadan raporlanmış ve `CAL-DEFAULT` kolundaki prior-kaymalı eşik bükülmesi ham model farkı gibi istatistiksel olarak büyütülmüştür.

Aşağıdaki bölümlerde tüm ana bulgular **oturum-kümelenmiş bootstrap + hiyerarşik yapısal bloklama + Holm-Bonferroni** altında yeniden test edilmekte ve **hangi iddiaların korunduğu, hangilerinin düştüğü veya işaret değiştirdiği** açıkça raporlanmaktadır.

---

## 2. Aile 1 — Port Ablation (`with_ports − without_ports`, 30 Model Çifti, Seed Bazlı)

Test kümesi: `419.471` akış, `416.006` benzersiz oturum. İkili testlerde $B = 10.000$ (Holm $m=15$), çok sınıflı testlerde $B = 1.000$ (Holm $m=30$).

### 2.1 İkili Sınıflandırma (Oturum-Kümelenmiş Bootstrap $B = 10.000$, Holm $m = 15$)

| Model | Seed | `without_ports` F1 | `with_ports` F1 | Nokta Farkı ($\Delta$F1) | %95 Güven Aralığı | Ham $p$ | $p_{\text{Holm}}$ ($m=15$) | Yön & Karar |
|---|---:|---:|---:|---:|---|---:|---:|---|
| LR | 5 seed (özdeş) | `0.978309` | `0.977310` | `-0.000999` | `[-0.001197, -0.000803]` | `0.0002` | **`0.0030`** | 5/5 negatif (çok küçük ama kararlı) |
| RF | 42 | `0.991836` | `0.991080` | `-0.000756` | `[-0.000972, -0.000540]` | `0.0002` | `0.0030` | Negatif |
| RF | 123 | `0.989632` | `0.988095` | `-0.001537` | `[-0.001789, -0.001289]` | `0.0002` | `0.0030` | Negatif |
| RF | 2026 | `0.990495` | `0.991031` | **`+0.000536`** | `[+0.000353, +0.000712]` | `0.0002` | `0.0030` | **Pozitif (işaret ters!)** |
| RF | 3407 | `0.987368` | `0.997100` | **`+0.009732`** | `[+0.009298, +0.010175]` | `0.0002` | `0.0030` | **Pozitif (işaret ters!)** |
| RF | 7777 | `0.990197` | `0.989037` | `-0.001160` | `[-0.001382, -0.000940]` | `0.0002` | `0.0030` | Negatif (3/5 neg, 2/5 poz → **kararsız**) |
| **XGB** | **42** | `0.995378` | `0.987501` | **`-0.007877`** | `[-0.008348, -0.007406]` | `0.0002` | **`0.0030`** | **Güçlü negatif** |
| **XGB** | **123** | `0.991687` | `0.980231` | **`-0.011456`** | `[-0.012079, -0.010836]` | `0.0002` | **`0.0030`** | **Güçlü negatif** |
| **XGB** | **2026** | `0.993647` | `0.976444` | **`-0.017203`** | `[-0.017911, -0.016509]` | `0.0002` | **`0.0030`** | **Güçlü negatif** |
| **XGB** | **3407** | `0.988717` | `0.983555` | **`-0.005162`** | `[-0.005645, -0.004690]` | `0.0002` | **`0.0030`** | **Güçlü negatif** |
| **XGB** | **7777** | `0.994458` | `0.977305` | **`-0.017152`** | `[-0.017860, -0.016446]` | `0.0002` | **`0.0030`** | **5/5 Holm-anlamlı negatif!** |

### 2.2 Çok Sınıflı Sınıflandırma (Oturum-Kümelenmiş Bootstrap $B = 1.000$, Holm $m = 30$)

| Model | Seed | `without_ports` F1 | `with_ports` F1 | Nokta Farkı ($\Delta$F1) | %95 Güven Aralığı | Ham $p$ | $p_{\text{Holm}}$ ($m=30$) | Oturum-Kümelenmiş Hüküm |
|---|---:|---:|---:|---:|---|---:|---:|---|
| LR | 5 seed | `0.640785` | `0.648386` | `+0.007601` | `[+0.002537, +0.012225]` | `0.002–0.012` | `0.060–0.120` | Küçük pozitif yönlü; $m=30$ Holm altında eşikte |
| RF | 42 | `0.932366` | `0.916736` | `-0.015630` | `[-0.046878, +0.032436]` | `0.4156` | `1.0000` | GA sıfırı kapsar |
| RF | 123 | `0.940684` | `0.892530` | `-0.048154` | `[-0.066202, -0.014311]` | `0.0180` | `0.1439` | Ham $p<0.05$, Holm'da düşer |
| RF | 2026 | `0.930071` | `0.887353` | `-0.042718` | `[-0.093726, +0.004794]` | `0.0759` | `0.5315` | GA sıfırı kapsar |
| RF | 3407 | `0.906392` | `0.884453` | `-0.021938` | `[-0.082589, +0.036013]` | `0.7373` | `1.0000` | GA sıfırı kapsar |
| RF | 7777 | `0.976114` | `0.903885` | `-0.072229` | `[-0.120978, -0.028156]` | `0.0120` | `0.1199` | Ham $p<0.05$, Holm'da düşer |
| XGB | 42 | `0.993257` | `0.977076` | `-0.016181` | `[-0.031501, -0.004712]` | `0.0020` | `0.0599` | Ham $p<0.01$, $B=1.000$ tabanı |
| XGB | 123 | `0.983539` | `0.980117` | `-0.003422` | `[-0.026060, +0.027725]` | `0.8112` | `1.0000` | **GA sıfırı kapsar** |
| XGB | 2026 | `0.983874` | `0.974832` | `-0.009042` | `[-0.031384, +0.025334]` | `0.4835` | `1.0000` | **GA sıfırı kapsar** |
| XGB | 3407 | `0.983581` | `0.967644` | `-0.015937` | `[-0.040438, +0.015258]` | `0.2118` | `1.0000` | **GA sıfırı kapsar** |
| XGB | 7777 | `0.983545` | `0.970014` | `-0.013531` | `[-0.037388, +0.022801]` | `0.3556` | `1.0000` | **GA sıfırı kapsar** |

**Önemli Düzeltme (Önceki $df=4$ Seed $t$-Testi vs Oturum-Kümelenmiş Bootstrap):** Önceki denetimde 5 seed üzerindeki $t$-testi yalnızca eğitim tohumu varyansını dikkate aldığı için `multiclass RF` ($p=0.0164$) ve `multiclass XGB` ($p=0.0086$) anlamlı görünmüştür. Oturum-kümelenmiş bootstrap test-kümesi örnekleme belirsizliğini de (özellikle `Infiltration: n=6`, `WebAttack: n=18`, `Bot: n=146` nadir sınıfları) hesaba kattığında, **yalnızca `binary XGBoost` (5/5 seed, $-0.0052 \dots -0.0172$, $p_{\text{Holm}}=0.0030$) ve `binary LR` ($-0.0010$, $p_{\text{Holm}}=0.0030$) katı Holm düzeltmesinden geçmektedir**. Çok sınıflı `RF/XGB`'de 5/5 tohumda tutarlı negatif yönlü nokta tahmini (`-0.0401` / `-0.0116`) pratik olarak portsuz profili desteklese de, nadir sınıf desteği darlığı nedeniyle tekil-tohum oturum belirsizliği geniştir ve katı Holm anlamlılığı iddia edilmemelidir.

---

## 3. Aile 2 — Protokol Karşılaştırması (`P1-CNS2022` vs `P1-WTMC2021`, `seed=42`, $B = 1.000$, Holm $m = 12$)

İki protokolde eğitilmiş modeller **ortak `P1-CNS2022` test referansı** üzerinde (`416.006` oturum) karşılaştırıldığında:

| Görev | Model | CNS Kolu | CNS2022 F1 | WTMC2021 F1 (CNS GT) | Nokta Farkı | %95 GA | $p_{\text{Holm}}$ ($m=12$) | Bilimsel Yorum |
|---|---|---|---:|---:|---:|---|---:|---|
| `binary` | LR | `RAW` / `CAL` | `0.9783` | `0.9780` | `+0.0003` | `[+0.0001, +0.0004]` | `0.0240` | Pratik olarak ihmal edilebilir |
| `binary` | RF | `RAW` | `0.9956` | `0.9968` | `-0.0012` | `[-0.0013, -0.0010]` | `0.0240` | Ham modeller neredeyse özdeş |
| `binary` | RF | `CAL-DEFAULT` | `0.9918` | `0.9968` | **`-0.0049`** | `[-0.0053, -0.0045]` | `0.0240` | `val_calib` prior kayması kaybı |
| `binary` | XGB | `RAW` | `0.9969` | `0.9972` | `-0.0003` | `[-0.0004, -0.0002]` | `0.0240` | Ham modeller özdeş |
| `binary` | XGB | `CAL-DEFAULT` | `0.9954` | `0.9972` | `-0.0018` | `[-0.0020, -0.0016]` | `0.0240` | `val_calib` prior kayması kaybı |
| `multiclass` | LR | `RAW` / `CAL` | `0.6408` | `0.6247` | `+0.0160` | `[+0.0133, +0.0185]` | `0.0240` | Küçük artış, mutlak skor zayıf |
| `multiclass` | **RF** | **`RAW`** | **`0.9763`** | `0.9119` | **`+0.0644`** | **`[+0.0248, +0.1294]`** | **`0.0240`** | **WTMC modeli `WebAttack-Attempted` eğitim kirlenmesi nedeniyle CNS GT'de çöker!** |
| `multiclass` | RF | `CAL-DEFAULT` | `0.9324` | `0.9119` | `+0.0204` | `[-0.0277, +0.0855]` | **`0.4116`** | **`ovr_platt` kazancı yok eder (anlamsız!)** |
| `multiclass` | **XGB** | **`RAW` / `CAL`** | **`0.9931` / `0.9933`** | `0.9362` | **`+0.0569` / `+0.0571`** | **`[+0.0327, +0.0882]`** | **`0.0240`** | **Holm-anlamlı etiket tutarlılığı kazancı** |

**Kritik Ayrım:** Her model kendi protokolünün etiketinde değerlendirildiğinde genel doğruluk benzerdir (`0.9856` vs `0.9806`); ancak ortak iyileştirilmiş `CNS2022` değerlendirmesinde `WTMC2021` ile eğitilmiş modeller `train`'deki `52` adet `WebAttack-Attempted` akışını gerçek saldırı gibi öğrendikleri için `test`'teki `19` `WebAttack-Attempted` akışında yanlış pozitif üretmekte ve çok sınıflı `macro_f1_supported` skorunda **5,7–6,4 yüzde puan** (`p_Holm = 0.0240`) geride kalmaktadır.

---

## 4. Aile 3 — EXP-2D Hata Enjeksiyonu: Oturum-Kümelenmiş Bootstrap ($B = 10.000$) ve Hiyerarşik Yapısal Bloklama

### 4.1 Kalibrasyon Amplifikasyonu (`CAL-DEFAULT` / `CAL-MAPPED` − `RAW`, Oturum-Kümelenmiş $B = 10.000$, Holm $m = 32$)

Sabit referans senaryosu: `rate=0.10, high, physically_consistent, single, seed=42` (~`41.947` enjekte akış, oturum-kümelenmiş).

| Görev | Hata | Model | `CAL-DEFAULT − RAW` (95% GA) | $p_{\text{Holm}}$ | `CAL-MAPPED − RAW` (95% GA) | $p_{\text{Holm}}$ |
|---|---|---|---:|---:|---:|---:|
| `binary` | `E1` | RF | **`+0.0763`** `[+0.0733, +0.0793]` | **`0.0064`** | `-0.0136` `[-0.0147, -0.0124]` *(plato)* | `0.0064` |
| `binary` | `E3` | RF | **`+0.1967`** `[+0.1929, +0.2005]` | **`0.0064`** | `+0.00005` `[-0.0001, +0.0002]` | **`1.0000`** |
| `binary` | `E4` | RF | **`+0.1160`** `[+0.1129, +0.1191]` | **`0.0064`** | `+0.00022` `[+0.00005, +0.00038]` | **`0.1368`** |
| `binary` | `E5` | RF | **`+0.4804`** `[+0.4756, +0.4852]` | **`0.0064`** | `-0.00067` `[-0.0010, -0.0004]` | `0.0064` |
| `multiclass` | `E1` | RF | **`+0.1580`** `[+0.1544, +0.1615]` | **`0.0064`** | `0.0000` `[0.0000, 0.0000]` | **`1.0000`** |
| `multiclass` | `E3` | RF | **`+0.2063`** `[+0.2014, +0.2112]` | **`0.0064`** | `0.0000` `[0.0000, 0.0000]` | **`1.0000`** |
| `multiclass` | `E4` | RF | **`+0.3081`** `[+0.3037, +0.3126]` | **`0.0064`** | `0.0000` `[0.0000, 0.0000]` | **`1.0000`** |
| `multiclass` | `E5` | RF | **`+0.2864`** `[+0.2806, +0.2920]` | **`0.0064`** | `0.0000` `[0.0000, 0.0000]` | **`1.0000`** |
| `binary` | `E1/E3/E4/E5` | XGB | `+0.0016 / +0.0103 / +0.0109 / +0.0112` | **`0.0064`** | `+0.0004 (p=0.36) / +0.0083..+0.0107` *(geniş plato)* | `0.36 / 0.0064` |
| `multiclass` | `E1/E3/E4/E5` | XGB | `-0.00005 (p=1.0) / +0.0046 / +0.0098 / -0.0007 (p=0.06)` | `1.0 / 0.0064 / 0.0064 / 0.062` | `0.0000` (tümü) | **`1.0000`** |

**Hüküm:** `CAL-DEFAULT` kolunun RF kırılganlığını `+7,6` ila `+48,0` yüzde puan şişirmesi **8/8 hücrede oturum-kümelenmiş bootstrap + Holm ($p_{\text{Holm}} = 0.0064$) ile kesinleşmiştir**. `CAL-MAPPED` ($p_{\text{cal}} \ge g(0.50)$) uygulandığında bu şişme RF'de %99+ oranında yok olur (`binary XGB seed=42`'deki `+0,83–1,07 pp` kalıntı ise `p_raw ∈ [0.0110, 0.9999]` izotonik plato genişliğinden kaynaklanır; kesin karar koruyucu tie-break kuralı `[(p_cal > g(0.50)) ∨ (p_cal = g(0.50) ∧ p_raw ≥ 0.50)]` kullanıldığında bu kalıntı `0 / 8.808.885` uyuşmazlıkla sıfırlanır — bkz. `ip2_raw_calibration_control_report.md` Bölüm 1.2).

### 4.2 Eşleştirilmiş Model Karşılaştırması: Hiyerarşik Yapısal Senaryo Bloklaması ($n=48$ Yapısal Konfigürasyon / Hata Türü, Holm $m = 72$)

5 model seed'i × 5 enjeksiyon seed'i önce ortalanarak sözde-tekrarlama kaldırıldığında (`RAW` vs `CAL-DEFAULT` yan yana):

| Görev | Hata | Model Çifti | `CAL-DEFAULT` Fark [95% GA] / $d_z$ | `CAL-DEF` $p_{\text{Holm}}$ | **`RAW` Fark [95% GA] / $d_z$** | **`RAW` $p_{\text{Holm}}$** | Kalibrasyon Arındırılınca Ne Oldu? |
|---|---|---|---:|---:|---:|---:|---|
| `binary` | `E1` | `RF − XGB` | `+0.0344` `[+0.023, +0.045]` / `0.88` | `1.6e-5` | `+0.0008` `[+0.0002, +0.0015]` / `0.35` | **`1.0000`** | **ÇÖKTÜ (RF ≈ XGB)** |
| `binary` | `E3` | `RF − XGB` | `+0.1397` `[+0.109, +0.171]` / `1.26` | `1.9e-9` | **`-0.0021`** `[-0.0030, -0.0012]` / `-0.64` | **`0.0259`** | **İŞARET DEĞİŞTİRDİ (RF < XGB!)** |
| `binary` | `E4` | `RF − XGB` | `+0.1338` `[+0.112, +0.155]` / `1.79` | `5.1e-13` | `+0.0004` `[+0.0001, +0.0008]` / `0.31` | **`1.0000`** | **ÇÖKTÜ (RF ≈ XGB)** |
| `binary` | `E5` | `RF − XGB` | `+0.2257` `[+0.164, +0.291]` / `1.01` | `1.5e-6` | `+0.0145` `[+0.0032, +0.0291]` / `0.30` | **`1.0000`** | **ÇÖKTÜ (anlamsız)** |
| `binary` | `E4` | `LR − XGB` | `+0.0547` `[+0.029, +0.082]` / `0.57` | `1.0000` | **`+0.0658`** `[+0.0387, +0.0939]` / `0.65` | **`0.0175`** | **KORUNDU (LR > XGB)** |
| `binary` | `E5` | `LR − XGB` | `+0.0437` `[+0.028, +0.061]` / `0.76` | `1.2e-4` | **`+0.0563`** `[+0.0378, +0.0769]` / `0.82` | **`6.3e-7`** | **KORUNDU (LR > XGB)** |
| `binary` | `E3/E4/E5` | `RF − LR` | `+0.140 / +0.079 / +0.182` | `≤2.1e-6` | **`-0.009 / -0.065 / -0.042`** | **`≤0.0182`** | **İŞARET DEĞİŞTİRDİ (LR > RF!)** |
| `multiclass` | `E1` | `RF − XGB` | `+0.0340` `[+0.024, +0.044]` / `0.96` | `1.0e-5` | `+0.0005` `[+0.0001, +0.0010]` / `0.31` | **`1.0000`** | **ÇÖKTÜ (RF ≈ XGB)** |
| `multiclass` | `E3` | `RF − XGB` | `+0.1392` `[+0.096, +0.185]` / `0.87` | `3.3e-6` | `+0.0055` `[+0.0011, +0.0102]` / `0.33` | **`1.0000`** | **ÇÖKTÜ (anlamsız)** |
| `multiclass` | `E4` | `RF − XGB` | `+0.0933` `[+0.068, +0.120]` / `1.01` | `5.1e-13` | **`-0.0028`** `[-0.0044, -0.0014]` / `-0.54` | **`0.0039`** | **İŞARET DEĞİŞTİRDİ (RF < XGB!)** |
| `multiclass` | `E5` | `RF − XGB` | `+0.1297` `[+0.092, +0.171]` / `0.93` | `5.1e-13` | `+0.0194` `[+0.0078, +0.0340]` / `0.41` | **`1.0000`** | **ÇÖKTÜ (anlamsız)** |
| `multiclass` | `E1/E3/E4/E5` | `LR − XGB` | `+0.062 / +0.024 / +0.085 / +0.151` | `≤2.3e-5` | **`+0.061 / +0.026 / +0.091 / +0.154`** | **`≤8.7e-9`** | **4/4 KORUNDU (LR >> XGB)** |
| `multiclass` | `E1/E3/E4/E5` | `RF − LR` | `-0.028 / +0.115 / +0.009 / -0.021` | `0.003..1.0` | **`-0.061 / -0.020 / -0.094 / -0.135`** | **`≤1.9e-9`** | **4/4 KORUNDU (LR >> RF)** |

*(Tekil `rate=0.10, high, single, seed=42` oturum-kümelenmiş $B=10.000$ denetimi de aynı işaret değişimini doğrulamaktadır: `RF − LR`, `CAL-DEFAULT → RAW` geçişinde 8 hücrenin 5'inde `+6,3..+34,7 pp`'den `-0,35..-14,64 pp`'ye ters dönmüştür, tümü $p_{\text{Holm}} = 0.0096$.)*

### 4.3 `physically_consistent − raw` Modu: Hiyerarşik Bloklama ($n=24$, Holm $m=48$) & Oturum Bootstrap ($B=10.000$, Holm $m=48$)

`RAW` kolunda (kalibrasyon karıştırıcısı olmadan):

| Görev | Model | Hata | `raw` Ort. | `phys_cons` Ort. | Hiyerarşik Fark [95% GA] / $d_z$ | Hiyerarşik $p_{\text{Holm}}$ ($m=48$) | Oturum-Bootstrap (`high/single`) $p_{\text{Holm}}$ | Hüküm |
|---|---|---|---:|---:|---:|---:|---:|---|
| `binary` | LR | `E1` | `0.0421` | `0.0528` | `+0.0107` `[+0.0079, +0.0135]` / `1.48` | **`0.000006`** | **`0.0096`** | **KORUNDU** |
| `binary` | LR | `E3` | `0.0036` | `0.0173` | `+0.0137` `[+0.0038, +0.0268]` / `0.46` | **`0.0126`** | **`0.0096`** | **KORUNDU** |
| `binary` | LR | `E4` | `0.0035` | `0.1383` | **`+0.1348`** `[+0.0924, +0.1775]` / `1.26` | **`0.000006`** | **`0.0096`** | **ÇOK GÜÇLÜ KORUNDU** |
| `binary` | LR | `E5` | `0.0491` | `0.0661` | `+0.0170` `[+0.0055, +0.0310]` / `0.52` | `0.0541` | **`0.0096`** | Yüksek şiddette anlamlı, blok Holm'da sınırda |
| `binary` | RF | `E1` | `0.0648` | `0.0667` | `+0.0019` `[+0.0006, +0.0032]` / `0.55` | **`0.0143`** | **`0.0096`** | **KORUNDU** |
| `binary` | RF | `E3` | `0.0004` | `0.0025` | `+0.0021` `[+0.0007, +0.0038]` / `0.53` | `0.1956` | **`0.0096`** | Yalnızca yüksek şiddette belirgin |
| `binary` | RF | `E4` | `0.0049` | `0.0062` | `+0.0013` `[+0.0008, +0.0018]` / `1.09` | **`0.000006`** | **`0.0096`** | **KORUNDU** |
| `binary` | RF | `E5` | `0.0001` | `0.0315` | `+0.0314` `[+0.0086, +0.0608]` / `0.46` | `0.2144` | **`0.0096`** | `E5 high` güçlü (`+0,26 pp`), `E5 med` sıfır yayılım |
| `binary` | XGB | `E1` | `0.0649` | `0.0650` | `+0.0001` `[-0.0004, +0.0007]` / `0.11` | **`1.0000`** | **`1.0000`** | **ANLAMSIZ (`raw` zaten yeterli)** |
| `binary` | XGB | `E3` | `0.0034` | `0.0036` | `+0.0002` `[+0.0001, +0.0004]` / `0.75` | **`0.0072`** | `0.2424` | Küçük pozitif (24 blokta tutarlı) |
| `binary` | XGB | `E4` | `0.0048` | `0.0054` | `+0.0006` `[+0.0005, +0.0008]` / `1.51` | **`0.000006`** | **`0.0096`** | **KORUNDU** |
| `binary` | XGB | `E5` | `0.0012` | `0.0014` | `+0.0002` `[+0.0001, +0.0003]` / `0.61` | `0.1116` | **`0.0112`** | Yalnızca yüksek şiddette küçük pozitif |
| `multiclass` | LR | `E1/E3/E4` | `0.090/0.012/0.017` | `0.164/0.047/0.186` | **`+0.074 / +0.035 / +0.169`** | **`≤0.0143`** | **`0.0096`** | **3/3 GÜÇLÜ KORUNDU** |
| `multiclass` | LR | `E5` | `0.1698` | `0.1478` | **`-0.0220`** `[-0.0606, +0.0132]` | `1.0000` | **`0.0096` (TERS: `-0.223`)** | **İSTİSNA (`raw > pc` in `E5 high`)** |
| `multiclass` | RF | `E1/E3/E4` | `0.065/0.0004/0.006` | `0.068/0.019/0.009` | **`+0.003 / +0.018 / +0.002`** | **`≤0.0107`** | **`0.0096`** | **3/3 KORUNDU** |
| `multiclass` | RF | `E5` | `0.0001` | `0.0474` | `+0.0473` `[+0.0185, +0.0795]` | `0.2144` | **`0.0096` (`+8,0 pp`)** | `E5 high` güçlü, `E5 med` sıfır yayılım |
| `multiclass` | XGB | `E1/E3/E4/E5` | `0.065/0.004/0.008/0.0005` | `0.067/0.0042/0.013/0.0083` | **`+0.0023 / +0.0004 / +0.0047 / +0.0078`** | **`≤0.0213`** | **`0.0096`** | **4/4 TAMAMI KORUNDU!** |

---

## 5. Seed Bazlı Sonuç Dökümü (30 Model × 3 Kol, 960 Senaryo Ortalaması)

| Görev | Model | Kol | `s42` Flip / $\Delta$F1 | `s123` Flip / $\Delta$F1 | `s2026` Flip / $\Delta$F1 | `s3407` Flip / $\Delta$F1 | `s7777` Flip / $\Delta$F1 | 5-Seed Aralığı |
|---|---|---|---:|---:|---:|---:|---:|---|
| `binary` | LR | `RAW=CAL` | `0.0466 / -0.0060` | `0.0466 / -0.0060` | `0.0466 / -0.0060` | `0.0466 / -0.0060` | `0.0466 / -0.0060` | Deterministik (`std=0`) |
| `binary` | RF | `CAL-DEFAULT` | `0.1196 / -0.0150` | `0.1256 / -0.0158` | `0.1214 / -0.0152` | **`0.2121 / -0.0259`** | `0.1702 / -0.0210` | Çok geniş (`9,25 pp` yayılım!) |
| `binary` | RF | `CAL-MAPPED` | `0.0176 / -0.0024` | `0.0179 / -0.0025` | `0.0184 / -0.0026` | `0.0214 / -0.0030` | `0.0190 / -0.0026` | Çok dar (`0,38 pp`) |
| `binary` | **RF** | **`RAW`** | `0.0218 / -0.0031` | `0.0213 / -0.0030` | `0.0224 / -0.0031` | `0.0214 / -0.0030` | `0.0237 / -0.0033` | **Çok dar (`0,24 pp`!)** |
| `binary` | XGB | `CAL-DEFAULT` | `0.0147 / -0.0020` | `0.0198 / -0.0025` | `0.0168 / -0.0022` | `0.0160 / -0.0019` | `0.0146 / -0.0019` | Dar (`0,52 pp`) |
| `binary` | XGB | `CAL-MAPPED` | `0.0153 / -0.0021` | `0.0196 / -0.0028` | `0.0180 / -0.0025` | `0.0189 / -0.0027` | `0.0176 / -0.0025` | Dar (`0,43 pp`) |
| `binary` | **XGB** | **`RAW`** | `0.0187 / -0.0026` | `0.0191 / -0.0027` | `0.0186 / -0.0026` | `0.0187 / -0.0026` | `0.0185 / -0.0026` | **Ultra dar (`0,05 pp`!)** |
| `multiclass` | LR | `RAW=CAL` | `0.1042 / -0.0133` | `0.1042 / -0.0133` | `0.1042 / -0.0133` | `0.1042 / -0.0133` | `0.1042 / -0.0133` | Deterministik (`std=0`) |
| `multiclass` | RF | `CAL-DEFAULT` | `0.1690 / -0.0190` | `0.1247 / -0.0167` | `0.1602 / -0.0180` | `0.1368 / -0.0152` | **`0.0244 / -0.0108`** *(temp)* | `14,47 pp` uçurum (`ovr_platt` vs `temp`) |
| `multiclass` | **RF** | **`RAW=CAL-MAPPED`** | `0.0271 / -0.0112` | `0.0277 / -0.0114` | `0.0273 / -0.0116` | `0.0274 / -0.0096` | `0.0244 / -0.0108` | **Ultra dar (`0,34 pp`!)** |
| `multiclass` | XGB | `CAL-DEFAULT` | `0.0232 / -0.0071` | `0.0232 / -0.0053` | `0.0236 / -0.0074` | `0.0264 / -0.0081` | `0.0234 / -0.0067` | Dar (`0,31 pp`) |
| `multiclass` | **XGB** | **`RAW=CAL-MAPPED`** | `0.0204 / -0.0073` | `0.0208 / -0.0056` | `0.0214 / -0.0070` | `0.0218 / -0.0084` | `0.0213 / -0.0068` | **Ultra dar (`0,15 pp`!)** |

---

## 6. Önceki İstatistiksel Anlamlılık İddialarının Hayatta Kalma Tablosu

| Önceki İddia (`ip2_final_scientific_audit.md`) | Oturum-Bootstrap + Hiyerarşik Blok + Holm Sonrası Durum |
|---|---|
| 1. *"Port eklemesi `binary XGB`'de 5/5 seed'de anlamlı düşüş üretir"* | **KORUNDU** (5/5 seed $p_{\text{Holm}} = 0.0030$, $\Delta\text{F1} = -0.0052 \dots -0.0172$). |
| 2. *"Port eklemesi `multiclass RF` ve `multiclass XGB`'de istatistiksel olarak anlamlı düşüş üretir"* | **ZAYIFLADI / KISMEN DÜŞTÜ** — 5/5 negatif yön sürer, ancak oturum-kümelenmiş belirsizlik nadir sınıflarda (`n=6..146`) geniştir; 0/5 `multiclass RF` ve 0/5 `multiclass XGB` Holm $m=30$'dan geçemez. Yalnızca yönlü/pratik kanıt olarak sunulmalıdır. |
| 3. *"RF, XGBoost'tan ve LR'den anlamlı biçimde çok daha kırılgandır (`p < 10^-100`)"* | **TAMAMEN ÇÖKTÜ / İŞARET DEĞİŞTİRDİ** — Yalnızca `CAL-DEFAULT` prior-kaymalı kalibrasyon kolunda geçerlidir. `RAW` kolunda `RF ≈ XGB` (`E1/E4/E5` $p_{\text{Holm}}=1.000$; `binary E3` ve `multiclass E4`'te RF hafifçe daha dayanıklı!) ve **`LR >> RF ≈ XGB`** ($p_{\text{Holm}} \le 0.018$). |
| 4. *"Prior-kaymalı `CAL-DEFAULT` (isotonic / ovr_platt), RF karar değişimini muazzam biçimde büyütür"* | **KESİN OLARAK KORUNDU** — 8/8 hücrede oturum-kümelenmiş $p_{\text{Holm}} = 0.0064$ (`+7,6 pp` ila `+48,0 pp`). |
| 5. *"`physically_consistent > raw` tüm hata türlerinde ve modellerde anlamlıdır"* | **BÜYÜK ÖLÇÜDE KORUNDU, GRANÜLER İSTİSNALARLA** — `RAW` kolunda 17/24 hücre Holm-anlamlı (`E4` 6/6, `E1` 5/6, `E3` 5/6, `multiclass XGB` 4/4). İstisnalar: `binary RAW XGB E1` ($p_{\text{Holm}}=1.000$, fark yok), `E5 medium` sıfır yayılımı, `multiclass LR E5 high` ters işaret (`raw > pc`). |
| 6. *"`P1-CNS2022` etiketleri model doğruluğunu genel olarak artırır"* | **REDDEDİLDİ (NÜANSLI KABUL)** — Kendi GT'lerinde fark yoktur; ancak ortak iyileştirilmiş `CNS2022` GT'sinde `WTMC2021`-eğitimli modeller `WebAttack-Attempted` kirlenmesi nedeniyle çok sınıflıda **-5,7 / -6,4 puan** geride kalır ($p_{\text{Holm}} = 0.0240$). |

---

## 7. `EXP-2E` Kontrol Analizi: `n=105 test-only` Alt Kümesi (`567 verified_clean` Değiştirilmeden)

Mevcut `data/processed/weekly/weekly_verified_clean_reference.parquet` (`567` satır) ve `reports/ip2/ip2_verified_clean_control_report.csv.gz` **değiştirilmeden**, yalnızca `weekly_split == "test"` filtresiyle ayrılan **`n = 105`** yüksek güvenilirlikli test satırı 6 `seed=42` model × 960 senaryo × 3 kol (`17.280` kol-değerlendirmesi) üzerinde incelenmiştir:

- **Yapısal Bileşim ve Seçilim Yanlılığı:**
  - **Satır / Oturum:** `105` satır (`567`'nin `%18,5`'i), **`105 / 105` benzersiz oturum (`weekly_group_id`)**.
  - **Sınıf Dağılımı (`P1-CNS2022`):** **`PortScan: 94 (%89,5)`**, **`Benign: 11 (%10,5)`** — diğer **7 saldırı ailesinin tamamı (`DoS, DDoS, Patator, WebAttack, Bot, Infiltration, Heartbleed`) `0` satır**!
  - **Gün Dağılımı:** **`Friday: 102 (%97,1)`**, **`Thursday: 3 (%2,9)`**, `Mon/Tue/Wed = 0`.
  - **Örneklem Kaynağı:** `unbiased: 101 (%96,2)`, **`error_enriched: 4 (%3,8)`** (tamamen tarafsız değildir).
  - **Havuz Yetersizliği:** `960` senaryonun **`60`'ında** (`30` `E1` + `30` `E5`) `eligible_pool_insufficient = True` (kısa tek/çift-paketli `PortScan` baskınlığı).

| Görev | Model | Karar Kolu | Temiz F1 (`n=105`) | Enjekte Flip (Ort) | $\Delta$Macro-F1 | $\Delta$FPR | $\Delta$FNR | Havuz Yetersiz |
|---|---|---|---:|---:|---:|---:|---:|---:|
| `binary` | LR | `RAW = CAL` | `0.9735` | `0.0436` | `-0.0072` | `+0.0027` | `+0.0038` | `60` |
| `binary` | RF | `CAL-DEFAULT` | `0.9735` | **`0.0367`** | `-0.0087` | **`+0.0262`** | `0.0000` | `60` |
| `binary` | RF | `CAL-MAPPED` | **`1.0000`** | **`0.0020`** | `-0.0004` | `+0.0009` | `+0.0000` | `60` |
| `binary` | RF | `RAW` | **`1.0000`** | `0.0133` | `-0.0025` | `+0.0009` | `+0.0012` | `60` |
| `binary` | XGB | `CAL-DEFAULT` / `RAW` | `1.0000` / `1.0000` | `0.0047` / `0.0020` | `-0.0014` / `-0.0004` | `+0.0046` / `+0.0013` | `0.0000` | `60` |
| `multiclass` | LR | `RAW = CAL` | `0.9735` | `0.0954` | `-0.0072` | — | — | `60` |
| `multiclass` | RF | `CAL-DEFAULT` / `RAW` | `0.9735` / `1.0000` | `0.0625` / `0.0756` | `-0.0140` / `-0.0127` | — | — | `60` |
| `multiclass` | XGB | `CAL-DEFAULT` / `RAW` | `1.0000` / `1.0000` | `0.0044` / `0.0026` | `-0.0011` / `-0.0005` | — | — | `60` |

> **Zorunlu Yorum Sınırı:** `n=105 test-only` alt kümesi `train/val` karışımını temizlemekle birlikte (ör. `binary LR` temiz F1 `0.7533 → 0.9735` düzelmiştir ve `binary RF` `CAL-DEFAULT` amplifikasyonu bu `%100 dpkt`-doğrulanmış test akışlarında dahi 2,8×–18,7× doğrulanmıştır), **`%89,5 PortScan`, `%97,1 Cuma`, `7/9` sınıfın sıfır desteği ve `4` `error_enriched` akış** içermesi nedeniyle **bağımsız genel test veya genel model performansı olarak kesinlikle sunulamaz**; yalnızca dar kapsamlı bir Cuma `PortScan/Benign` doğrulama kontrolüdür.

---

## 8. Tek Kaynak Sayısal Uzlaştırma Tablosu (`71.657` vs `71.668` — 11 Satırlık Farkın Kesin Çözümü)

Resmî `attach_four_way_split()` + `attach_cns2022_labels()` + `apply_label_contract()` zinciri üzerinden hesaplanan tam hesap tablosu (`0` belirsiz çakışma, `0` ham/P1 ayrışması):

### 8.1 Birleşik Veri Eşleşme ve Etiket Uyuşmazlığı Kaynak Tablosu (`2.100.814` İP1 Akışı)

| 4-Yönlü Bölme (`four_way_split`) | Toplam İP1 Akış | `matched_exact` | `matched_multi_consistent` | Toplam Eşleşen (`P1-CNS2022`) | `unmatched_no_cns` (Dışlanan) | Benzersiz Oturum (Eşleşen) | Toplam Etiket Uyuşmazlığı (`raw = P1-MC = P1-Bin`) | `Infiltration - Portscan` (`Benign → PortScan`) | Diğer Uyuşmazlıklar |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`train`** | `1.260.508` | `1.259.926` | `0` | `1.259.926` | `582` (`%0,046`) | `1.254.259` | **`208`** (`%0,0165`) | `0` | `208` |
| **`val_select`** | `210.130` | `210.021` | `0` | `210.021` | `109` (`%0,052`) | `209.153` | **`11`** (`%0,0052`) | `0` | `11` |
| **`val_calib`** | `210.135` | `209.681` | `10` | `209.691` | `444` (`%0,211`) | `202.040` | **`71.668`** (`%34,178`) | **`71.657`** | **`11`** |
| **`test`** | `420.041` | `419.471` | `0` | `419.471` | `570` (`%0,136`) | `416.006` | **`39`** (`%0,0093`) | `0` | `39` |
| **TOPLAM** | **`2.100.814`** | **`2.099.099`** | **`10`** | **`2.099.109`** | **`1.705`** (`%0,081`) | **`2.081.458`** | **`71.926`** (`%3,4265`) | **`71.657`** | **`269`** |

*(Sağlama: `1.259.926 + 210.021 + 209.691 + 419.471 = 2.099.109`; `2.099.109 + 1.705 = 2.100.814`; `208 + 11 + 71.668 + 39 = 71.926`; `71.657 + 269 = 71.926`.)*

### 8.2 `val_calib` İçindeki `71.657` vs `71.668` Arasındaki Kesin **11 Kayıtlık** Farkın Dökümü

| Gün | `label_wtmc2021` (İP1) | `label_cns2022` (Referans) | P1 Çok Sınıflı Geçiş | Akış Sayısı | Kategori |
|---|---|---|---|---:|---|
| `thursday` | `Benign` | `Infiltration - Portscan` | `Benign → PortScan` | **`71.657`** | Perşembe iç-ağ tarama olayı |
| `thursday` | `Web Attack - Brute Force` | `Web Attack - Brute Force - Attempted` | `WebAttack → Benign` | **`6`** | **11 kayıtlık farkın parçası #1** |
| `thursday` | `Benign` | `Infiltration` | `Benign → Infiltration` | **`4`** | **11 kayıtlık farkın parçası #2** |
| `tuesday` | `SSH-Patator` | `SSH-Patator - Attempted` | `BruteForce/Patator → Benign` | **`1`** | **11 kayıtlık farkın parçası #3** |
| **Toplam (`val_calib`)** | — | — | — | **`71.668`** | **`71.657 + (6 + 4 + 1) = 71.668`** |

Diğer üç bölmedeki `258` uyuşmazlığın tam bileşimi (`208 + 11 + 39 = 258`):
- **`train` (`208`):** `DoS slowloris → Attempted` (`139`), `Web Attack - Brute Force → Attempted` (`48`), `PortScan → BENIGN` (`10`), `Web Attack - XSS → Attempted` (`4`), `DoS Hulk → Attempted` (`2`), `SSH-Patator → Attempted` (`2`), `FTP-Patator → Attempted` (`1`), `DoS Slowhttptest → BENIGN` (`1`), `Bot → BENIGN` (`1`).
- **`val_select` (`11`):** `Web Attack - Brute Force → Attempted` (`9`), `PortScan → BENIGN` (`1`), `DoS Slowhttptest → Attempted` (`1`).
- **`test` (`39`):** `SSH-Patator → Attempted` (`16`), `Web Attack - Brute Force → Attempted` (`15`), `Web Attack - XSS → SQL Injection - Attempted` (`4`), `DoS slowloris → Attempted` (`3`), `Bot → BENIGN` (`1`).
