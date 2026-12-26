# SEZGİ — İP3 Nihai Bilimsel Kapanış Raporu (T2 Mühürlü Tek-Seferlik Test Değerlendirmesi)

- **Proje:** SEZGİ (*Feature-Reliability-Aware Network Intrusion Detection*, TÜBİTAK 2209-A)
- **İş Paketi:** İP3 — Özellik Güvenilirlik Katmanı, Konformal Kalibrasyon ve Hata Yayılım Grafiği
- **Aktif Branch / Dondurulmuş Kod Commit'i:** `ip3` @ `c732ffe04165cc5a9d75ab5b0c344974967284dd`
- **T1 Dondurma Mührü:** [t1_freeze_manifest.json](file:///c:/Users/MSI-KATANA/Desktop/SEZGİ/reports/ip3/t1_freeze_manifest.json) (`7907501` — `188` artefakt SHA-256 doğrulandı; T2 öncesi sıfır yeniden eğitim, sıfır eşik/hiperparametre değişikliği)
- **Yazılım Doğrulaması:** **`212/212 pytest`** yeşil; İP1 ve İP2 dosyalarında **0 değişiklik**
- **Tarih:** 26 Aralık 2026

---

## 1. Yönetici Özeti ve Bilimsel Kapanış Kararı: **GO**

Dondurulmuş İP3 sistemi (`48` deterministik tutarlılık kuralı + `360` koşullu OOF GBDT [63 tam + 27 Klik-T çapraz-grup] + `C0/C1/C2` konformal kalibrasyon + 66-düğümlü DAG & `V2_rel_consistent` kök neden + anti-Isotonic Platt birleştirici), mühürlü **`test`** bölmesi (`420.041` akış, `906` bağımsız `dpkt` çifti, `960` sentetik senaryo × `5` seed, `n=105` temiz kontrol) üzerinde **tek seferlik** olarak değerlendirilmiştir.

| Bağlayıcı 2209-A H2 Ölçütü (Tablo 3) | Hedef | Mühürlü `test` Nihai Sonucu (`B = 10.000` Kümelenmiş Bootstrap) | Durum |
|---|---|---|---|
| **EXP-3A (Sentetik — Özellik/Hücre AUROC)** | `≥ 0,90` | **960-senaryo ort. (`C1`):** **`0,9174`** (medyan `0,9832`, AUPRC `0,3921`) · **Havuzlanmış 63,36M hücre:** **`0,8135`** `[0,8093, 0,8177]` *(Z-Score `0,5741`, `+23,94 pp`, `p_holm = 0,0005`)* | **Senaryo-ort. GEÇTİ (+1,74 pp)** *(Havuzlanmış fark Bölüm 6'da açıklandı)* |
| **EXP-3A (Sentetik — Akış AUROC, Yardımcı)** | — | **Havuzlanmış 960k akış (`C1`):** **`0,9723`** `[0,9686, 0,9757]` (medyan `0,9988`) *(Mahalanobis `0,8193`, Z-Score `0,6552`, IForest `0,6339`, tümü `p_holm = 0,0007`)* | **Ezici Üstünlük (+15,3 – +33,8 pp)** |
| **EXP-3A (Kök Neden `Hit@3` — Grup, Bağlayıcı)** | `≥ %80` | **SEZGİ `C1`:** **`%95,61`** (medyan `%100,00`) · **SEZGİ `C0`:** **`%96,75`** | **GEÇTİ (+15,61 pp)** |
| **EXP-3A (Kök Neden `Hit@3` — Özellik, Ek Katı Ölçüt)** | *(ek tanı)* | **SEZGİ `C1`:** **`%81,06`** (medyan `%98,00`) · **SEZGİ `C0`:** **`%82,93`** | **Ek katı ölçütte bile `%80` üstü!** |
| **EXP-3B (Gerçek `dpkt` Extractor A — `unbiased`)** | `≥ 0,80` | **SEZGİ `C0`:** **`0,8485`** `[0,8428, 0,8542]` (AUPRC `0,7466`) · **SEZGİ `C1`:** **`0,8342`** `[0,8276, 0,8407]` (AUPRC `0,7337`) *(Z-Score `0,7246`, AUPRC `0,5610`)* | **GEÇTİ (+3,42 / +4,85 pp; %95 GA alt sınırı `> 0,827`)** |
| **EXP-3E (Konformal Kapsama — `420.041` Test Akışı)** | `%95` nominal | **`C0`:** `%94,93` (genişlik `25,49`) · **`C1`:** **`%94,41`** (`TCP %93,13`, `UDP %95,65`, genişlik **`7,81`** = **3,26× daha dar**) · `C2(w=20)` (keşifsel): `%94,08` | **Doğrulandı (gün/protokol kırılımlı)** |
| **EXP-3C (`n=105` Temiz Kontrol)** | Düşük FPR | **`C1`:** ort. `r_j = 0,9986`, ort. `U = 0,0029`, konformal FPR `@0,05 = %0,56`, birleştirici yanlış alarm **`%0,00`** | **GEÇTİ** |

> **Kapanış Kararı:** **GO.** İP3 tüm teknik, yazılımsal ve bilimsel doğrulamaları tamamlamış; sentetik (`EXP-3A`) ve gerçek `dpkt` (`EXP-3B`) değerlendirmeleri kesin olarak ayrı tutulmuş, `val_select` pilot sonuçları mühürlü `test` kümesine 3 ondalık basamak düzeyinde istikrarla genellenmiştir. Ekip ve danışman onayıyla `ip3 → main` PR açılabilir ve İP4 tasarımına geçilebilir.

---

## 2. EXP-3A: Sentetik Enjeksiyon Değerlendirmesi (Tam `960` Senaryo × `5` Seed, Mühürlü `test`)

- **Kapsam:** `960` deterministik senaryo (`4` hata türü `E1/E3/E4/E5` × `4` oran `%1/%5/%10/%20` × `3` şiddet × `2` mod `raw/physically_consistent` × `2` arity `single/multi` × `5` seed `42, 123, 2026, 3407, 7777`).
- **Ölçek & İstatistik:** `1.000` oturum-katmanlı `test` temel akışı (`993` benzersiz oturum) → **`960.000`** havuzlanmış akış ve **`63.360.000`** havuzlanmış hücre değerlendirmesi; `B = 10.000` eşleştirilmiş oturum-kümelenmiş bootstrap (`2048`-bin, tam AUROC ile fark `≤ 0,0004`) + **Phipson–Smyth** `(1 + 2k)/(B + 1)` Holm–Bonferroni (`p_min = 0,000100`).
- **Ham Çıktılar:** [ip3_t2_exp3a_960_synthetic.json](file:///c:/Users/MSI-KATANA/Desktop/SEZGİ/reports/ip3/ip3_t2_exp3a_960_synthetic.json), [ip3_t2_exp3a_960_scenarios.csv](file:///c:/Users/MSI-KATANA/Desktop/SEZGİ/reports/ip3/ip3_t2_exp3a_960_scenarios.csv), [ip3_t2_exp3a_paired_flow_bootstrap.csv](file:///c:/Users/MSI-KATANA/Desktop/SEZGİ/reports/ip3/ip3_t2_exp3a_paired_flow_bootstrap.csv), [ip3_t2_exp3a_paired_cell_bootstrap.csv](file:///c:/Users/MSI-KATANA/Desktop/SEZGİ/reports/ip3/ip3_t2_exp3a_paired_cell_bootstrap.csv).

### 2.1. Eşleştirilmiş Oturum-Kümelenmiş Bootstrap Tablosu (`B = 10.000`, `993` Oturum Kümesi)

| Kol / Yöntem | Havuzlanmış Flow AUROC (%95 GA) | Δ Flow (`p_holm_ps`) | Havuzlanmış Cell AUROC (%95 GA) | Δ Cell (`p_holm_ps`) |
|---|---|---|---|---|
| **`SEZGİ C1 (R33 OFF)` — Birincil** | **`0,9723`** `[0,9686, 0,9757]` | `0,0000` (ref) | **`0,8135`** `[0,8093, 0,8177]` | `0,0000` (ref) |
| `SEZGİ C1 (R33 ON)` — Duyarlılık (D-IP3-5) | `0,9724` `[0,9688, 0,9758]` | `+0,0001` (`0,0007`) | `0,8140` `[0,8098, 0,8182]` | `+0,0005` (`0,0005`) |
| `SEZGİ C0 (R33 OFF)` — Teorik Referans | `0,9728` `[0,9695, 0,9758]` | `+0,0005` (`0,6678`, anlamsız) | `0,7749` `[0,7710, 0,7789]` | **`-0,0385`** (`0,0005`) |
| `SEZGİ C2 (w_cap=20)` — Keşifsel | `0,9705` `[0,9669, 0,9740]` | `-0,0018` (`0,0078`) | `0,8150` `[0,8109, 0,8191]` | `+0,0015` (`0,0005`) |
| `SEZGİ C1 (Full-only)` — Ablasyon (D-IP3-2) | `0,9780` `[0,9751, 0,9807]` | `+0,0057` (`0,0007`) | `0,7893` `[0,7853, 0,7933]` | **`-0,0241`** (`0,0005`) |
| `Mahalanobis` (Baseline) | `0,8193` `[0,8139, 0,8247]` | **`-0,1529`** (`0,0007`) | — | — |
| `Z-Score` (Baseline) | `0,6552` `[0,6511, 0,6595]` | **`-0,3170`** (`0,0007`) | `0,5741` `[0,5709, 0,5772]` | **`-0,2394`** (`0,0005`) |
| `Isolation Forest` (Baseline) | `0,6339` `[0,6301, 0,6381]` | **`-0,3384`** (`0,0007`) | — | — |

> **Öne Çıkan İki Ablasyon Kanıtı:**
> 1. **Protokol-Mondrian (`C1`) vs Marjinal (`C0`):** `C1`, 63,36M hücrelik yerelleştirmede `C0`'ı **`+3,85 pp`** (`p_holm = 0,0005`) geçerken akış düzeyinde istatistiksel olarak eşdeğerdir (`p_holm = 0,668`).
> 2. **Klik-T Çapraz-Grup Katkısı (`Full+Cross` vs `Full-only`):** 27 çapraz-grup modeli havuzlanmış hücre AUROC'unu **`+2,41 pp`** (`0,7893 → 0,8135`, `p_holm = 0,0005`), senaryo-ort. hücre AUROC'unu `+0,93 pp` (`0,9081 → 0,9174`), `E4`'te **`+3,30 pp`** (`0,8208 → 0,8538`) ve `multi`-arity'de **`+2,02 pp`** (`0,8358 → 0,8560`) yükseltmiştir.

### 2.2. Kök Neden Belirleme (`Hit Rate@3`, `V2_rel_consistent`, 960 Senaryo)

| Konformal Kol (`R33 OFF`) | Ort. `Hit@3` (Grup — Bağlayıcı `≥ %80`) | Medyan `Hit@3` (Grup) | Ort. `Hit@3` (Özellik — Ek Katı) | Medyan `Hit@3` (Özellik) |
|---|---:|---:|---:|---:|
| **`SEZGİ C1`** | **`%95,61`** | **`%100,00`** | **`%81,06`** | **`%98,00`** |
| `SEZGİ C0` | **`%96,75`** | **`%100,00`** | **`%82,93`** | **`%98,00`** |
| `SEZGİ C2 (w_cap=20)` | **`%95,86`** | **`%100,00`** | **`%81,68`** | **`%98,00`** |

### 2.3. Hata Türü, Mod, Şiddet, Arity ve 5-Seed Kırılımları (`SEZGİ C1, R33 OFF`)

| Kırılım | Alt Grup | Flow AUROC | Cell AUROC (`Full+Cross`) | Cell AUROC (`Full-only`) | Cell AUPRC | `Hit@3` (Öz.) | `Hit@3` (Grup) |
|---|---|---:|---:|---:|---:|---:|---:|
| **Hata Türü** | `E1` | `0,9722` | `0,8662` | `0,8617` | `0,2728` | `%75,38` | **`%92,48`** |
| | `E3` | `0,9434` | **`0,9953`** | `0,9917` | `0,4613` | **`%85,54`** | **`%94,53`** |
| | `E4` | **`0,9916`** | `0,8538` | `0,8208` (`+3,30 pp`) | `0,3876` | **`%97,75`** | **`%99,52`** |
| | `E5` | `0,9829` | `0,9542` | `0,9583` | `0,4466` | `%65,56` | **`%95,92`** |
| **Mod** | `raw` | `0,9738` | `0,9188` | `0,9109` | `0,3514` | `%81,98` | `%95,75` |
| | `physically_consistent` | `0,9712` | `0,9160` | `0,9053` | `0,4328` | `%80,14` | `%95,48` |
| **Şiddet** | `low` / `medium` / `high` | `0,960` / `0,964` / `0,993` | `0,908` / `0,909` / `0,936` | `0,900` / `0,901` / `0,923` | `0,308` / `0,353` / `0,515` | `%78,5` / `%71,1` / `%93,6` | `%93,8` / `%95,1` / `%97,9` |
| **Arity** | `single` / `multi` | `0,9722` / `0,9728` | **`0,9788`** / `0,8560` | `0,9804` / `0,8358` | `0,4452` / `0,3390` | `%72,32` / **`%89,80`** | `%92,67` / **`%98,56`** |
| **5 Seed** | `42 / 123 / 2026 / 3407 / 7777` | `0,9722–0,9730` | `0,9165–0,9182` | `0,9075–0,9089` | `0,3890–0,3948` | `%79,93–%81,68` | `%95,14–%95,88` |

---

## 3. EXP-3B: Gerçek `dpkt` Sıfır-Örnek Doğrulaması (`906` Mühürlü Test Çifti — Sentetikten Kesinlikle Ayrı)

`R33 = True` (D-IP3-5) ve `B = 10.000` oturum-kümelenmiş bootstrap ([ip3_t2_part1_3e_3c_3b.json](file:///c:/Users/MSI-KATANA/Desktop/SEZGİ/reports/ip3/ip3_t2_part1_3e_3c_3b.json)). Extractor A eğitimde **0 kez** görülmüştür.

| Katman | Rol | Çift / Hata Hücresi | `SEZGİ C0` AUROC (%95 GA) / AUPRC | `SEZGİ C1` AUROC (%95 GA) / AUPRC | `SEZGİ C2(w=20)` | `Z-Score` Baseline |
|---|---|---|---|---|---|---|
| **Extractor A — `unbiased`** | **Birincil Gerçek Doğrulama** (`≥ 0,80`) | `706` çift / `4.910` hata (`46.014` hücre) | **`0,8485`** `[0,8428, 0,8542]` / **`0,7466`** | **`0,8342`** `[0,8276, 0,8407]` / **`0,7337`** | `0,8299` `[0,8235, 0,8363]` / `0,7321` | `0,7246` `[0,7169, 0,7325]` / `0,5610` |
| **Extractor A — `error_enriched`** | Keşifsel | `200` çift / `1.424` hata (`13.014` hücre) | `0,8280` `[0,8201, 0,8364]` / `0,7488` | `0,8059` `[0,7982, 0,8144]` / `0,7311` | `0,8029` `[0,7954, 0,8111]` / `0,7311` | `0,7007` `[0,6874, 0,7142]` / `0,5409` |
| **Extractor B — `unbiased`** | Plan B Keşifsel | `706` çift / `25` artık hata | — | `0,6066` `[0,5504, 0,6643]` / `0,0007` | — | `0,4491` `[0,3241, 0,5825]` |
| **Extractor B — `error_enriched`** | Plan B Keşifsel | `200` çift / `9` artık hata | — | `0,6464` `[0,5673, 0,7216]` / `0,0010` | — | `0,3659` `[0,1592, 0,6168]` |

---

## 4. EXP-3E & EXP-3C: Konformal Kapsama (`420.041` Test Akışı) ve Temiz Kontrol (`n = 105`)

Tam gün × protokol × $\alpha \in \{0,01, 0,05, 0,10\}$ tablosu: [ip3_t2_exp3e_test_conformal_coverage.csv](file:///c:/Users/MSI-KATANA/Desktop/SEZGİ/reports/ip3/ip3_t2_exp3e_test_conformal_coverage.csv).

| Yöntem | Teorik Statü | Marjinal (%95) | Cuma | Perşembe | Çarşamba | Salı | `TCP (6)` | `UDP (17)` | `Other (0)` | Medyan Genişlik |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`C0`** | Teorik Marjinal Ref. (`Garantili*`) | **`%94,93`** | `%94,95` | `%94,42` | `%95,45` | `%91,80` | `%91,70` | `%98,05` | `%87,69` | `25,49` |
| **`C1`** | Protokol-Mondrian (`Garantili*`) | **`%94,41`** | `%94,29` | `%93,87` | `%96,22` | `%92,56` | **`%93,13`** | **`%95,65`** | `%87,69` | **`7,81` (3,26× dar)** |
| `C2 (w_cap=10)` | Keşifsel (`Garantisiz`) | `%93,98` | `%93,85` | `%93,28` | `%96,08` | `%93,11` | `%92,34` | `%95,57` | `%88,71` | `7,04` |
| `C2 (w_cap=20)` | Keşifsel (`Garantisiz`) | `%94,08` | `%93,95` | `%93,39` | `%96,17` | `%94,21` | `%92,55` | `%95,57` | `%88,99` | `7,04` |

- **EXP-3C (`n = 105` test-only `verified_clean`, yüksek güvenilirlikli kontrol alt kümesi; genel test temsili değil):**
  - `C1`: ort. `r_j = 0,9986`, medyan `r_j = 0,9987`, ort. `U(x) = 0,0029`, konformal FPR `@0,05 = %0,56`, birleştirici yanlış alarm oranı (`r_j < 0,5` / `U > 0,5`) = **`%0,00`**.

---

## 5. Şeffaf Sınırlılıklar, Desteklenen / Desteklenmeyen İddialar ve İP4 Devir Sözleşmesi

### Desteklenen İddialar
1. SEZGİ, 960 sentetik enjeksiyon senaryosunda (`5` seed, `test`) **%95,61 grup-düzeyi** (`%81,06` özellik-düzeyi) `Hit@3`, **`0,9174` senaryo-ort. hücre AUROC** ve **`0,9723` akış AUROC** ile 3 klasik baz hattını (`Mahalanobis`, `Z-Score`, `Isolation Forest`) istatistiksel olarak ezici farkla (`p_holm = 0,0007`) geçmektedir.
2. SEZGİ, eğitimde hiç görmediği gerçek **Extractor A (`unbiased`, `706` `dpkt` çifti)** hatalarında **`0,8342` (`C1`) – `0,8485` (`C0`)** sıfır-örnek hücre AUROC'una (AUPRC `0,734–0,747`) ulaşarak 2209-A gerçek hata hedefini (`≥ 0,80`) geçmektedir.
3. 27 Klik-T çapraz-grup modeli havuzlanmış hücre yerelleştirmesini `+2,41 pp` (`E4`'te `+3,30 pp`) ve Protokol-Mondrian `C1` kalibrasyonu aralık keskinliğini `3,26×` / hücre AUROC'unu `+3,85 pp` iyileştirmektedir.

### Desteklenmeyen İddialar ve Sınırlılıklar
1. Havuzlanmış `63,36M`-hücre AUROC (`0,8135`), çoklu-yayılım senaryolarındaki eşik ölçeklenmesi nedeniyle `0,90` altındadır; `0,90+` başarım **senaryo-ortalamalı hücre AUROC (`0,9174`)** ve **akış AUROC (`0,9723`)** için geçerlidir.
2. `val_calib` bölmesi hem konformal havuzda hem Platt aktarım denetiminde kullanıldığından birleştirici çıktısı (`r_j`, `U`) için **teorik kapsam garantisi iddia edilmez** (`has_theoretical_coverage_guarantee=False`); `C0`/`C1` garantisi yalnızca ham konformal aralıklar ve değişebilirlik varsayımı için geçerlidir; `C2` keşifseldir.
3. `Other (protocol=0)` (`n=149 < 500` fallback) için test kapsaması `%87,69`'dur; Extractor B'deki `%0,05` artık hatalar (`n=25`) mikro-paket düzeyinde olup Plan B keşifsel sınırlılık olarak raporlanır.
4. `test` kümesinin agrega bölme sayımları İP1/İP2/İP3-tasarım denetiminde incelendiği için `test` "tamamen erişilmemiş" değil, **T1'de özellik/tahmin-dışı tutulmuş ve dondurma sonrası tek seferlik değerlendirilmiş** olarak raporlanır; tam dış genelleme İP6 (`CSE-CIC-IDS2018`) kapsamındadır.

### İP4 Devir Sözleşmesi (Henüz İP4 Başlatılmadı)
Dondurulmuş `ReliabilityPipeline.score_batch(df)` (`models/ip3/`, `t1_freeze_manifest.json` SHA-256) İP4'ün karşıolgusal karar kararlılığı (KKS) ve SHAP ön eleme katmanı için doğrudan `r_matrix (N, 66)`, `u_score (N,)`, `conformal_intervals_95 (N, 66, 2)` (`C1` 3,26× dar onarım aralığı), `root_cause_top3_features`, `root_cause_top3_groups`, `non_verifiable_features (10)` ve tam `provenance` sözleşmesini sunmaktadır.
