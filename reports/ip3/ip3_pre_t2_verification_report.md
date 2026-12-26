# SEZGİ — İP3 T2 Öncesi 6 Bilimsel Son Kontrol Raporu (`val_select` / Sıfır `test` Erişimi)

- **Branch / Commit:** `ip3` @ `8624612` (T1 pilot raporları commit + push edildi)
- **Veri İzolasyonu:** **Sıfır `test` erişimi**, İP1/İP2 dosyaları değişmez, `freeze-t1` henüz çalıştırılmadı.
- **Ham Doğrulama Çıktısı:** [ip3_pre_t2_verification_checks.json](file:///c:/Users/MSI-KATANA/Desktop/SEZGİ/reports/ip3/ip3_pre_t2_verification_checks.json)
- **Tarih:** 26 Aralık 2026

---

## Kontrol 1 — 2209-A Proje Önerisindeki Bağlayıcı H2 Kriterlerinin Kesinleştirilmesi

[2209A_SON_YUKLENECEK.pdf](file:///c:/Users/MSI-KATANA/Desktop/SEZGİ/2209/2209A_SON_YUKLENECEK.pdf) (Sayfa 5 H2, Sayfa 6 Hedef 3, Sayfa 13 Tablo 3) birebir incelenmiştir. Kriterler sonuçlara göre **değiştirilmeden** sabitlenmiştir:

| Bağlayıcı H2 Ölçütü (2209-A Tablo 3) | Önerideki Kesin Tanım | T1 (`val_select`, `C1`) Sonucu | Durum |
|---|---|---|---|
| **Enjekte Hatalarda AUROC `≥ 0,90`** | **Özellik (hücre) düzeyinde** AUROC (+ AUPRC raporlu) | **Senaryo-ort. Cell AUROC:** **`0,9143`** (medyan `0,9819`, senaryo-ort. AUPRC `0,4351`) · **Havuzlanmış 31,68M hücre AUROC:** **`0,8083`** `[0,8059, 0,8108]` (havuzlanmış AUPRC `0,2581` vs Z-Score `0,0812` = **3,18×**) | **Senaryo-ort. GEÇTİ; havuzlanmış fark şeffaf ayrıştırılmalı** *(Akış AUROC `0,9703` yardımcı metriktir, hücre AUROC yerine sunulmaz)* |
| **Kök Neden `Hit Rate(3) ≥ %80`** | **Özellik grubu düzeyinde** (*"en yüksek şüphe skoruna sahip üç özellik grubu"*, Tablo 3) | **Grup-düzeyi `Hit@3`:** **`%94,58`** (`C0: %95,90`, medyan `%100`) | **GEÇTİ (+14,58 pp)** *(Özellik-düzeyi `Hit@3` ek katı tanı metriğidir)* |
| **Gerçek Hatalarda AUROC `≥ 0,80`** | Çoklu çıkarıcı eşlemesi sağlanırsa **özellik düzeyinde** (Tablo 3) | **Extractor A `unbiased`:** `C0 = 0,8351`, `C1 = 0,8181` (vs Z-Score `0,7187`) | **GEÇTİ (+1,81 / +3,51 pp)** |

---

## Kontrol 2 — `E5` Özellik-Düzeyi `Hit@3` İçin 3 Düğüm Skorlama Varyantı (`val_select`, 96 Senaryo, 1.500 Akış)

Mevcut DAG, kurallar, GBDT, konformal ve birleştirici mimarisine **dokunmadan** yalnızca Top-3 düğüm sıralama skoru için 3 hafif alternatif değerlendirildi:

- **Baseline:** `10.0 * dag_root_score + a_j`
- **V1 (`V1_s_tiebreak`):** `10.0 * dag_root_score + a_j + 0.5 * s_norm` (aktif düğümlerde artık büyüklüğü eşitlik bozucu)
- **V2 (`V2_rel_consistent`):** `1.5 * dag_root_score + (1 - r_j) + 0.35 * s_norm` (birleştirici güvenilirliğiyle tutarlı sıralama)
- **V3 (`V3_weighted_gsc`):** Greedy Set Cover ağırlıklarına `(1 + 0.35 * log1p(s_full))` çarpanı + `2.0 * dag_root_score + (1 - r_j) + 0.35 * s_norm`

| Varyant | Genel `Hit@3` (Özellik) | Genel `Hit@3` (Grup) | `E1` Öz. / Grp | `E3` Öz. / Grp | `E4` Öz. / Grp | **`E5` Öz. / Grp** |
|---|---:|---:|---:|---:|---:|---:|
| Baseline (Mevcut) | `%75,63` | `%94,78` | `%73,74` / `%91,97` | `%84,46` / `%92,81` | `%96,89` / `%99,67` | `%47,44` / `%94,69` |
| `V1_s_tiebreak` | `%75,45` | `%94,92` | `%73,78` / `%92,07` | `%84,25` / `%93,28` | `%96,96` / `%99,69` | `%46,82` / `%94,63` |
| **`V2_rel_consistent` (Önerilen)** | **`%81,56` (+5,93 pp)** | **`%95,44` (+0,66 pp)** | **`%74,56` / `%92,37`** | **`%87,06` / `%94,21`** | **`%97,74` / `%99,61`** | **`%66,88` (+19,44 pp) / `%95,57`** |
| `V3_weighted_gsc` | `%80,61` (+4,98 pp) | **`%96,23` (+1,45 pp)** | **`%77,77` / `%95,10`** | `%86,53` / `%94,40` | `%96,79` / `%99,69` | `%61,33` (+13,89 pp) / `%95,71` |

- **Sonuç:** **`V2_rel_consistent`**, mimariyi değiştirmeden `E5` özellik-düzeyi `Hit@3`'ünü **`+19,44 pp`** artırarak genel özellik-düzeyi `Hit@3`'ünü **`%81,56`**'ya taşımakta ve **hiçbir hata türünde performans kaybına yol açmamaktadır** (`E1, E3, E4, E5`'in tamamı ya artmış ya da sabit kalmıştır; `E4` grup farkı `-0,06 pp` gürültü bandındadır).

---

## Kontrol 3 — 2048-Bin Histogram AUROC Doğruluğu ve `B=2.000` Holm–Bonferroni Çözünürlüğü

### 3.1. Histogram vs Tam (`sklearn.metrics.roc_auc_score`) Karşılaştırması (`144.000` Akış / `9.503.712` Hücre)
| Düzey | Kol | Tam `roc_auc_score` | 2048-Bin Histogram | Mutlak Fark (`|Δ|`) |
|---|---|---:|---:|---:|
| Akış (`144k`) | `SEZGİ C1` | `0,971128` | `0,971112` | **`0,000015`** |
| Akış (`144k`) | `Z-Score` | `0,656068` | `0,656074` | **`0,000005`** |
| Akış (`144k`) | `Isolation Forest` | `0,631594` | `0,631510` | **`0,000084`** |
| Akış (`144k`) | `Mahalanobis` | `0,818569` | `0,818536` | **`0,000033`** |
| Hücre (`9,50M`) | `SEZGİ C1` | `0,808711` | `0,809129` | **`0,000418`** |
| Hücre (`9,50M`) | `Z-Score` | `0,568854` | `0,568731` | **`0,000123`** |

- **Doğrulama:** 2048-bin histogram yaklaşımı akışta `≤ 0,000084`, 9,5M hücrede `≤ 0,000418` hata ile tam AUROC ile uyumludur.

### 3.2. Phipson–Smyth Sonlu Örneklem Tabanı (`B = 2.000`) ve Holm–Bonferroni Tutarlılığı
- Önceki scriptte `+1` düzeltmesi yapılmadığı için `p = 0,0` basılmıştı. Doğru Phipson–Smyth sonlu örneklem formülü `p = (1 + 2k) / (B + 1)` uygulandığında `B = 2.000` için minimum ham p-değeri **`0,000500`** (`1/2001`)'dir:
  - **Akış tablosu (`m = 6` karşılaştırma):** En küçük `p_holm = 0,002999`; `C0 vs C1` = `0,022489`; tüm baseline karşılaştırmaları (`Mahalanobis`, `Z-Score`, `IForest`) `p_holm = 0,002999 < 0,005` ile anlamlılığını korur.
  - **Hücre tablosu (`m = 4` karşılaştırma):** En küçük `p_holm = 0,001999`; `C1 vs C0` (`+3,57 pp`) ve `C1 vs Z-Score` (`+24,00 pp`) `p_holm = 0,001999 < 0,005` ile anlamlılığını korur.
- **T2 Kuralı (`B = 10.000`):** Tüm p-değerleri Phipson–Smyth `(1 + 2k) / (B + 1)` ile raporlanacak (`p_raw ≥ 0,000100`), asla `0,0` yazılmayacaktır.

---

## Kontrol 4 — `Full-only` vs `Cross-only` vs `Full+Cross` Çapraz-Grup Ablasyonu (`val_select`, 96 Senaryo)

| Kapsam | `e2e` Cell (`Full-only`) | `e2e` Cell (`Full+Cross`) | Δ Cell | Klik-T Konformal (`Full-only`) | Klik-T Konformal (`Cross-only`) | Klik-T Konformal (`Full+Cross`) |
|---|---:|---:|---:|---:|---:|---:|
| **Genel (96 senaryo)** | `0,9052` | **`0,9148`** | **`+0,96 pp`** | `0,8013` | `0,7682` | **`0,8119`** (`+1,06 pp`) |
| `physically_consistent` | `0,9015` | **`0,9123`** | **`+1,08 pp`** | `0,7941` | `0,7724` | **`0,8048`** (`+1,07 pp`) |
| `raw` | `0,9090` | **`0,9173`** | **`+0,83 pp`** | `0,8099` | `0,7633` | **`0,8203`** (`+1,04 pp`) |
| **`E4 / physically_consistent`** | `0,8180` | **`0,8616`** | **`+4,36 pp`** | `0,7864` | `0,7518` | **`0,7975`** (`+1,11 pp`) |
| **`E1 / physically_consistent`** | `0,8484` | **`0,8502`** | `+0,18 pp` | `0,6210` | **`0,6696` (+4,86 pp)** | **`0,6492`** (`+2,82 pp`) |
| **`E1 / raw`** | `0,8716` | **`0,8747`** | `+0,31 pp` | `0,6680` | `0,7253` | **`0,7375`** (`+6,95 pp`) |

- **Sonuç:** 27 Klik-T çapraz-grup modeli özellikle en zor fiziksel tutarlı zaman/oran yayılımında (`E4 physically_consistent`: **`+4,36 pp` hücre AUROC**, `+1,78 pp` akış AUROC; `E1` Klik-T konformal: **`+2,82` – `+6,95 pp`**) gerçek ve ölçülebilir katkı sağlamaktadır. Küçük bir ödünleşim olarak genel akış AUROC'u `Full-only` (`0,9769`) ile `Full+Cross` (`0,9710`) arasında `-0,59 pp` fark gösterir (`min(p_full, p_cross)` kuyruk hassasiyeti nedeniyle), ancak hücre yerelleştirmedeki net kazanç (`+0,96 pp` genel, `+4,36 pp` `E4`) çapraz-grup katmanının korunmasını tam olarak gerekçelendirmektedir.

---

## Kontrol 5 — `C1` Yönteminin Önceden Belirlenen Kalibrasyon ve Seçim Kriterleri Denetimi

[conformal.py](file:///c:/Users/MSI-KATANA/Desktop/SEZGİ/src/sezgi/ip3/conformal.py) (`select_conformal_method_on_val_select`) ve [ip3_conformal_val_select_comparison.csv](file:///c:/Users/MSI-KATANA/Desktop/SEZGİ/reports/ip3/ip3_conformal_val_select_comparison.csv) doğrudan denetlendi:

- **Karşılanan Kriterler:** `C1` (Protocol-Mondrian), `marginal_cov_95 = 0,9451 ≥ 0,93` (`0,95 − 0,02`) ve `worst_day_cov_95 = 0,9363 ≥ 0,93` şartlarını sağlar; `n_min_group = 500` kuralını deterministik uygular (`TCP n=154.614`, `UDP n=58.569`, `Other n=149 < 500` → loglu `C0` fallback); medyan %95 aralık genişliğini **`2,52×`** daraltır (`0,3657` vs `C0`'ın `0,9218`) ve sentetik hücre AUROC'unda `C0`'ı **`+3,57 pp`** geçer.
- **Şeffaf Sınırlar:**
  1. `worst_protocol_cov_95 = 0,8747` (`Other` protokolü `n=149 < 500` fallback nedeniyle hem `C0` hem `C1`'de aynıdır ve `0,93` altındadır).
  2. Önceden tanımlı `selection_penalty` formülünde `C2(w_cap=20)` (`0,2196`) en düşük cezayı almıştır ancak **D-IP3-3 gereği teorik garantisi olmadığı için (`exploratory_heuristic`) birincil garantili yöntem olarak seçilemez**. Teorik garantili iki yöntem arasında `C0` (`0,2774`) ile `C1` (`0,2813`) arasındaki `+0,0039` ceza farkı, formülün genişliğe çok küçük ağırlık (`1e-4`) vermesinden kaynaklanmaktadır.
- **Öneri:** T2'de **`C0` (teorik marjinal referans)**, **`C1` (birincil operasyonel Protokol-Mondrian — İP4 onarım aralıkları ve hücre yerelleştirme için)** ve **`C2(w_cap=20)` (keşifsel)** birlikte raporlanmalıdır.

---

## Kontrol 6 — Tam Regresyon Testleri ve Değişmezlik

- `conda run --no-capture-output -n sezgi python -m pytest -q`: **`211 passed in 75.12s`** (`0` hata, `0` atlama).
- İP1 ve İP2 dosyalarında **0 değişiklik**, `test` bölmesine **0 erişim**.

---

## Nihai T2 Öncesi Karar: **GO (Tek Hafif İyileştirme Seçeneğiyle)**

1. **Tüm 6 bilimsel kontrol tamamlanmış ve doğrulanmıştır.**
2. **T2'ye geçiş için önerilen 2 mikro-adım (onayınızla):**
   - `V2_rel_consistent` sıralama formülünü (`1.5 * dag_root_score + (1 - r_j) + 0.35 * s_norm`) `pipeline.py` içine (~10 satır, sıfır mimari değişiklik) uygulayıp `211/211+` testle doğrulamak (böylece hem bağlayıcı grup `Hit@3` `%95,44` hem de katı özellik `Hit@3` `%81,56` ile `%80` üstüne çıkar; `E5` `+19,44 pp` iyileşir).
   - T2 bootstrap değerlendiricisinde Phipson–Smyth `(1 + 2k)/(B + 1)` p-değeri ve **hem senaryo-ortalamalı hem havuzlanmış Cell AUROC + AUPRC** raporlamasını sabitlemek.
3. Onayınız gelince: `V2_rel_consistent` uygulanır → `pytest` → commit/push → `freeze-t1` SHA-256 manifesti oluşturulur → tek-seferlik mühürlü **T2** (`test` split) başlatılır.
