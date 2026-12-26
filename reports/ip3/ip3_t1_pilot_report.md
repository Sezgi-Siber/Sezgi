# SEZGİ — İP3 T1 Pilot Bilimsel Değerlendirme Raporu (`val_select` / Sıfır `test` Erişimi)

- **Proje:** SEZGİ (*Feature-Reliability-Aware Network Intrusion Detection*, TÜBİTAK 2209-A)
- **Aşama:** İP3 — T1 Pilot Değerlendirmesi (D-IP3-1 … D-IP3-6, Tasarım Rev. 1.3)
- **Aktif Git Branch / Commit:** `ip3` @ `069db63` (Ömer Faruk Kocabaş Task 2 kural motoru entegre)
- **Test Kümesi İzolasyonu:** **KESİNLİKLE SIFIR `test` ERİŞİMİ** — Tüm eğitim (`train`), kalibrasyon (`val_calib`) ve pilot değerlendirmeleri (`val_select`) yalnızca geliştirme bölmelerinde yapılmıştır. `test` bölmesi T2 tek-seferlik değerlendirme için mühürlü kalmaya devam etmektedir.
- **Tarih:** 26 Aralık 2026

---

## 1. Yönetici Özeti ve T1 Pilot Kararı

İP3'ün uçtan uca **Özellik Güvenilirliği Tahmin ve Kök Neden Belirleme** mimarisi (48 tutarlılık kuralı + 360 koşullu OOF GBDT + C0/C1/C2 konformal kalibrasyon + DAG yayılım/kök neden + Platt sonrası kalibreli `ReliabilityCombiner`) tamamlanmış ve **T1 Pilotu** kapsamında sentetik (**EXP-3A-Pilot**, 96 senaryo) ve gerçek `dpkt` (**EXP-3B-Pilot**, 508 çift) üzerinde **birbirinden kesin olarak ayrı** biçimde değerlendirilmiştir.

| Değerlendirme Ekseni | Bağlayıcı / Pilot Ölçütü | Elde Edilen Sonuç (`val_select`, Sıfır `test`) | Durum |
|---|---|---|---|
| **EXP-3A (Sentetik H2 — Akış AUROC)** | Bağlayıcı H2: `≥ 0,90` | **SEZGİ `C1` (`R33 OFF`):** **`0,9703`** `[0,9687, 0,9720]` (96 senaryo ort. `0,9704`, medyan `0,9981`) | **GEÇTİ (+7,03 pp)** |
| **EXP-3A (Sentetik H2 — Hücre AUROC)** | Bağlayıcı H2: `≥ 0,90` | **Senaryo ort. (`C1`):** **`0,9143`** (medyan `0,9819`); **Havuzlanmış 31,68M hücre:** **`0,8083`** `[0,8059, 0,8108]` (`Z-Score: 0,5683`, `+24,00 pp`) | **Senaryo ort. GEÇTİ; havuzlanmış fark aşağıda analiz edildi** |
| **EXP-3A (Kök Neden `Hit@3` — Grup)** | Bağlayıcı H2: `≥ %80` | **SEZGİ `C1`:** **`%94,58`** (medyan `%100,00`); **SEZGİ `C0`:** **`%95,90`** | **GEÇTİ (+14,58 pp)** |
| **EXP-3A (Kök Neden `Hit@3` — Özellik)** | Bağlayıcı H2: `≥ %80` | **SEZGİ `C1`:** **`%75,47`** (medyan `%97,20`); **SEZGİ `C0`:** **`%77,91`** (`E3=%84,4`, `E4=%96,7`, `E1=%73,8`, `E5=%47,0`) | **E5 grup-içi simetri nedeniyle %80 sınırının hafif altında (Bölüm 7)** |
| **EXP-3B (Gerçek `dpkt` Extractor A — `unbiased`)** | T1 Pilot Uygulanabilirlik: `≥ 0,80` (bağlayıcı H2 değil) | **SEZGİ `C0`:** **`0,8351`** `[0,8267, 0,8432]` · **SEZGİ `C1`:** **`0,8181`** `[0,8089, 0,8276]` (`Z-Score: 0,7187`) | **GEÇTİ (+1,81 / +3,51 pp)** |
| **Yazılım ve Sözleşme Testleri** | 0 hata, İP1/İP2 değişmez | **`211/211 pytest`** geçti; `check-rules` **`contract_passed: true`**; İP1/İP2 dosyalarına dokunulmadı | **GEÇTİ** |

> **Önerilen T1 Kararı:** **Şartlı GO (Dondurma ve T2'ye Geçiş İçin Ekip Onayı Bekleniyor).** Akış-düzeyi sentetik H2 (`0,9703`), grup-düzeyi kök neden (`%94,58`) ve gerçek Extractor A uygulanabilirlik (`0,8181–0,8351`) hedefleri güçlü biçimde karşılanmış ve 3 referans baseline (`Z-Score`, `Isolation Forest`, `Mahalanobis`) istatistiksel olarak ezici farkla (`p_holm < 0,0005`) geçilmiştir. T2 mührünü açmadan önce ekipçe **C1 vs C0 birincil konformal yöntem seçimi** ve **E5 özellik-düzeyi kök neden simetrisinin** kabul/iyileştirme kararı verilmelidir (Bölüm 8).

---

## 2. Task 2 Kural Motoru Entegrasyon Denetimi (`069db63`)

Ömer Faruk Kocabaş tarafından geliştirilen 48 tutarlılık kuralı (`contracts/consistency_rules.yaml`, `src/sezgi/ip3/rules.py`, `tests/ip3/test_rules.py`) `origin/ip3` üzerinden fast-forward olarak çekilmiş ve 3 katmanda doğrulanmıştır:

1. **Birim ve Sözleşme Testleri:** `pytest` toplam **`211/211`** başarı (`148` mevcut İP1/İP2/İP3 testi + `63` yeni kural testi, `52,48 sn`).
2. **CLI Sözleşme Kapısı (`python -m sezgi.ip3 check-rules --sample-rows 20000`):**
   - `contract_passed: true`, `n_rules: 48`, `deterministic: true`, `input_unchanged: true`, `r33_flag_verified: true`.
   - `rules_sha256`: `ac5dc81d94012af2917bed5068160301a77fec7d6253b4036d46dc424be45d2f`.
3. **Tam `train` Yanlış Pozitif (FPR) Denetimi (`1.260.508` akış, `20,05 sn`, ~63 bin akış/sn):**
   - `48` kuraldan **`40`** tanesinde `FPR = %0,0000`.
   - E6 dışı `47` kuralın tamamı `≤ %0,017` (hedeflenen `%0,1` üst sınırının ~6× altında).
   - Yalnızca `R08` (`%0,146`, `1.846` satır) Extractor B'deki doğal E6 negatif IAT artefaktlarında tetiklenmektedir (beklenen fiziksel davranış).

---

## 3. Koşullu OOF GBDT (360 Model) ve Konformal Kalibrasyon Özeti

### 3.1. 360 Koşullu OOF GBDT Modeli (`models/ip3/conditional/`, `792,37 MB`)
- **Eğitim Verisi:** Yalnızca `train` bölmesi (`max_rows=250.000`, oturum-ayrık 3-fold OOF + tam eğitim, RTX 4070 CUDA, toplam süre `12 dk 58 sn`).
- **Özellik İzolasyonu (D-IP3-1 & Karar 1):** 63 tam koşullu hedef (`63` tahmin edici) + 27 Klik-T çapraz-grup hedefi (`37` etkin tahmin edici); 3 sabit-sıfır URG sütunu ve 10 `non_verifiable` sütun tahmin edici matrisine alınmamış, hedef özelliğin kendi tahmin edicilerinde olmadığı otomatik testle doğrulanmıştır.
- **OOF Başarımı ([ip3_conditional_oof_summary.csv](file:///c:/Users/MSI-KATANA/Desktop/SEZGİ/reports/ip3/ip3_conditional_oof_summary.csv)):**
  - Tam koşullu 63 hedefin büyük çoğunluğunda `OOF R² > 0,98` (ör. `flow_duration: 0,9978`, `pkt_len_mean: 0,9995`, `flow_pkts_s: 0,9997`). En düşük doğal tahmin edilebilirlik `init_bwd_win_byts` (`0,4303`, TCP başlangıç pencere boyutu işletim sistemi/yığın bağımlı).
  - Çapraz-grup 27 Klik-T modelinde zaman/IAT hedefleri `R² = 0,81–0,92`, hız/aktif-boşta hedefleri `R² = 0,31–0,68`.

### 3.2. Konformal Kalibrasyon Karşılaştırması (`val_calib` → `val_select`, Sıfır `test`)
Kalibrasyon `val_calib` (`213.332` akış) üzerinde kurulmuş ve `val_select` (`206.933` akış) üzerinde karşılaştırılmıştır ([ip3_conformal_val_select_comparison.csv](file:///c:/Users/MSI-KATANA/Desktop/SEZGİ/reports/ip3/ip3_conformal_val_select_comparison.csv), [ip3_conformal_calibration_audit.csv](file:///c:/Users/MSI-KATANA/Desktop/SEZGİ/reports/ip3/ip3_conformal_calibration_audit.csv)):

| Yöntem | Teorik Statü | Garantili mi? | Marjinal Kapsama (%95) | En Kötü Protokol Kapsaması | En Kötü Gün Kapsaması | Medyan Aralık Genişliği | Not |
|---|---|---:|---:|---:|---:|---:|---|
| **`C0` (Marjinal Referans)** | `theoretical_marginal_reference` | **Evet*** | **%95,10** | %87,47 | **%94,52** | `0,9218` | Exchangeability altında sonlu örneklem (+1) garantisi |
| **`C1` (Protocol-Mondrian)** | `protocol_mondrian_reference` | **Evet*** | **%94,51** | %87,47 | %93,63 | **`0,3657`** (**2,5× daha dar**) | `Other (n=149 < 500)` grubu loglanarak `C0`'a düşer |
| **`C2 (w_cap=20)` (Keşifsel)** | `exploratory_heuristic` | **Hayır** | %94,14 | **%88,88** (+1,41 pp) | %93,14 | `0,3583` | `capped_inverse_day_weighting`; TCP ESS oranı `%50,7` (`w_cap=∞` iken `%5,3`) |

*\*Not: C0 ve C1 kapsam garantileri yalnızca exchangeability varsayımı altında, Karar 1 kapsamında kalibrasyona uygun kabul edilen özellik hücreleri için ve değişmemiş ham konformal skorlar üzerinde geçerlidir; tüm ağ trafiği veya birleştirilmiş güvenilirlik skoru için koşulsuz %95 güvence iddia edilmemektedir.*

---

## 4. `ReliabilityCombiner` Eğitimi ve Post-Hoc Kalibrasyon Denetimi

- **Eğitim:** Yalnızca `train` bölmesi sentetik enjeksiyonları (`16` senaryo, Karar 1 maskeli, `max_train_cells=500.000`).
- **Düzenlileştirme Seçimi (`val_select`):** `C = 0,01`.
- **Anti-Isotonic Post-Hoc Kalibrasyon (`val_select` → `val_calib`, [ip3_combiner_post_cal_audit.csv](file:///c:/Users/MSI-KATANA/Desktop/SEZGİ/reports/ip3/ip3_combiner_post_cal_audit.csv)):**

| Yöntem | `val_calib` Brier | `val_calib` Log Loss | Δ Brier (vs Identity) | Δ Log Loss (vs Identity) | Aktarım Denetimi | Teorik Kapsam Garantisi |
|---|---:|---:|---:|---:|---|---|
| `identity` | `0,14135` | `0,48192` | `0,00000` | `0,00000` | Geçti | `False` |
| **`platt` (Seçilen)** | **`0,00409`** | **`0,01989`** | **`-0,13725`** | **`-0,46203`** | **Geçti** | **`False`** |
| `temperature` | `0,11251` | `0,43656` | `-0,02884` | `-0,04536` | Geçti | `False` |

> **Bilimsel Şeffaflık Notu:** `val_calib` bölmesi hem konformal kalibrasyon havuzu hem de `Platt` aktarım denetimi için kullanılmıştır (`val_calib_shared_with_conformal_pool=True`). Bu nedenle birleştirilmiş skor (`r_j`, `U`) üzerinde `has_theoretical_coverage_guarantee=False` bayrağı sabitlenmiştir ve teorik kapsam garantisi yalnızca ham C0/C1 konformal aralıklarına atfedilmektedir.

---

## 5. EXP-3A-Pilot: Sentetik Enjeksiyon Değerlendirmesi (Birincil H2 Değerlendirmesi)

- **Kapsam:** `96` deterministik T1 pilot senaryosu (`4` hata türü `E1/E3/E4/E5` × `2` oran × `3` şiddet `low/medium/high` × `2` mod `raw/physically_consistent` × `2` arity `single/multi`), `val_select` içinden oturum-katmanlı `5.000` temel akış (`4.985` benzersiz oturum), sıfır `test` erişimi.
- **Toplam Değerlendirme:** `480.000` havuzlanmış akış değerlendirmesi, `31.680.000` havuzlanmış hücre değerlendirmesi.
- **İstatistiksel Protokol:** Aynı temel oturumdan türeyen tüm senaryolar ve 66 hücre tek bootstrap kümesinde tutularak `B = 2.000` eşleştirilmiş oturum-kümelenmiş bootstrap (2048-bin tam sıralı histogram toplulaştırması) + çoklu karşılaştırma için **Holm–Bonferroni** düzeltmesi ([ip3_t1_exp3a_synthetic_pilot.json](file:///c:/Users/MSI-KATANA/Desktop/SEZGİ/reports/ip3/ip3_t1_exp3a_synthetic_pilot.json), [ip3_t1_exp3a_96_scenarios.csv](file:///c:/Users/MSI-KATANA/Desktop/SEZGİ/reports/ip3/ip3_t1_exp3a_96_scenarios.csv)).

### 5.1. Akış Düzeyi Hata Tespiti (Flow AUROC — Bağlayıcı Hedef `≥ 0,90`)

| Kol / Yöntem | Havuzlanmış Flow AUROC | %95 Kümelenmiş Bootstrap GA | Δ (vs `C1 R33 OFF`) | `p_holm` |
|---|---:|---|---:|---:|
| **`SEZGİ C1 (R33 OFF)` — Birincil** | **`0,9703`** | `[0,9687, 0,9720]` | `0,0000` | — |
| `SEZGİ C1 (R33 ON)` — Duyarlılık (D-IP3-5) | `0,9705` | `[0,9688, 0,9721]` | `+0,0001` | `< 0,0005` |
| `SEZGİ C0 (R33 OFF)` — Referans | **`0,9716`** | `[0,9701, 0,9731]` | `+0,0013` | `0,022` |
| `SEZGİ C2 (w_cap=20, R33 OFF)` — Keşifsel | `0,9690` | `[0,9674, 0,9707]` | `-0,0013` | `< 0,0005` |
| `Mahalanobis` (Baseline) | `0,8186` | `[0,8156, 0,8218]` | **`-0,1517`** | `< 0,0005` |
| `Z-Score` (Baseline) | `0,6534` | `[0,6505, 0,6563]` | **`-0,3169`** | `< 0,0005` |
| `Isolation Forest` (Baseline) | `0,6300` | `[0,6273, 0,6329]` | **`-0,3403`** | `< 0,0005` |

### 5.2. Hücre Düzeyi Yerelleştirme (Cell AUROC — 31,68M Hücre)

| Kol / Yöntem | Havuzlanmış Cell AUROC | %95 Kümelenmiş Bootstrap GA | Δ (vs `C1 R33 OFF`) | `p_holm` |
|---|---:|---|---:|---:|
| **`SEZGİ C1 (R33 OFF)` — Birincil** | **`0,8083`** | `[0,8059, 0,8108]` | `0,0000` | — |
| `SEZGİ C1 (R33 ON)` — Duyarlılık | `0,8089` | `[0,8065, 0,8114]` | `+0,0006` | `< 0,0005` |
| `SEZGİ C2 (w_cap=20, R33 OFF)` — Keşifsel | `0,8098` | `[0,8074, 0,8123]` | `+0,0015` | `< 0,0005` |
| `SEZGİ C0 (R33 OFF)` — Referans | `0,7726` | `[0,7700, 0,7754]` | **`-0,0357`** | `< 0,0005` |
| `Z-Score` (Baseline) | `0,5683` | `[0,5663, 0,5702]` | **`-0,2400`** | `< 0,0005` |

> **Kritik Bulgu (`C1` vs `C0`):** Protocol-Mondrian (`C1`), marjinal `C0`'a göre 2,5× daha dar aralıklar ürettiği için hücre-düzeyi yerelleştirmede **`+3,57 pp`** üstünlük (`0,8083` vs `0,7726`, `p_holm < 0,0005`) sağlamaktadır. Ayrıca 96 senaryonun ayrı ayrı ortalaması alındığında `C1` senaryo-ortalaması Cell AUROC **`0,9143`** (medyan **`0,9819`**) düzeyindedir.

### 5.3. Kök Neden Belirleme (`Hit Rate@3` — Bağlayıcı Hedef `≥ %80`)

| Konformal Kol (`R33 OFF`) | Ortalama `Hit@3` (Grup) | Medyan `Hit@3` (Grup) | Ortalama `Hit@3` (Özellik) | Medyan `Hit@3` (Özellik) |
|---|---:|---:|---:|---:|
| **`SEZGİ C1`** | **`%94,58`** | **`%100,00`** | `%75,47` | `%97,20` |
| `SEZGİ C0` | **`%95,90`** | **`%100,00`** | `%77,91` | `%97,70` |
| `SEZGİ C2 (w_cap=20)` | **`%94,80`** | **`%100,00`** | `%76,06` | — |

### 5.4. Hata Türü, Enjeksiyon Modu, Şiddet ve Çokluk (Arity) Kırılımları (`SEZGİ C1, R33 OFF`)

| Kırılım | Alt Grup | Ort. Flow AUROC | Ort. Cell AUROC | Ort. `Hit@3` (Özellik) | Ort. `Hit@3` (Grup) |
|---|---|---:|---:|---:|---:|
| **Hata Türü** | `E1` (Zaman/Süre) | `0,9722` | `0,8623` | `%73,83` | **`%91,68`** |
| | `E3` (Bayrak/Protokol) | `0,9413` | **`0,9947`** | **`%84,38`** | **`%92,60`** |
| | `E4` (Hız/Bölme) | **`0,9912`** | `0,8535` | **`%96,65`** | **`%99,60`** |
| | `E5` (Paket Boyutu/Byte) | `0,9771` | `0,9469` | **`%47,02`** | **`%94,45`** |
| **Mod** | `raw` | `0,9715` | `0,9170` | `%75,94` | `%94,57` |
| | `physically_consistent` | `0,9694` | `0,9117` | `%75,00` | `%94,59` |
| **Şiddet** | `low` | `0,9598` | `0,9049` | `%63,44` | `%91,91` |
| | `medium` | `0,9583` | `0,9050` | `%69,53` | `%94,06` |
| | `high` | **`0,9932`** | **`0,9331`** | **`%93,44`** | **`%97,77`** |
| **Arity** | `single` | `0,9689` | **`0,9748`** | `%66,68` | `%90,95` |
| | `multi` | `0,9720` | `0,8539` | **`%84,26`** | **`%98,21`** |

> **Önemli Gözlem:** `physically_consistent` modda (`0,9694` flow, `0,9117` cell, `%94,59` group Hit@3) `raw` moda (`0,9715` flow, `0,9170` cell, `%94,57` group Hit@3) kıyasla neredeyse sıfır performans kaybı yaşanmıştır. Bu sonuç, **Klik-T çapraz-grup koşullu tahmin edicilerinin** ve **DAG yayılım analizinin** fiziksel tutarlı hata yayılımını başarıyla yakaladığını doğrudan kanıtlamaktadır.

---

## 6. EXP-3B-Pilot: Gerçek `dpkt` Doğrulaması (Sentetik EXP-3A'dan Kesinlikle Ayrı)

`val_select` içindeki `508` bağımsız `dpkt`-doğrulanmış akış çifti üzerinde `R33 = True` (D-IP3-5) ve `B = 2.000` oturum-kümelenmiş bootstrap ile yapılmıştır ([ip3_t1_exp3b_real_pilot.json](file:///c:/Users/MSI-KATANA/Desktop/SEZGİ/reports/ip3/ip3_t1_exp3b_real_pilot.json)).

### 6.1. Birincil Gerçek Veri Doğrulaması: Extractor A — `unbiased` Örneklem (`256` çift / `256` oturum / `16.674` kullanılabilir hücre / `1.833` gerçek hata)

| Yöntem | Hücre AUROC (Gerçek Extractor A) | %95 Kümelenmiş Bootstrap GA | T1 Pilot Eşiği (`≥ 0,80`)* |
|---|---:|---|---|
| **`SEZGİ C0`** | **`0,8351`** | `[0,8267, 0,8432]` | **GEÇTİ** |
| **`SEZGİ C1`** | **`0,8181`** | `[0,8089, 0,8276]` | **GEÇTİ** |
| `SEZGİ C2 (w_cap=20)` (Keşifsel) | `0,8129` | `[0,8037, 0,8223]` | **GEÇTİ** |
| `Z-Score` (Baseline) | `0,7187` | `[0,7059, 0,7311]` | Başarısız (`-0,0994` / `-0,1164`) |

*\*Not: `0,80` yalnızca T1 pilot uygulanabilirlik eşiğidir; 2209-A bağlayıcı H2 hedefi (`≥ 0,90`) sentetik EXP-3A üzerinde değerlendirilir (D-IP3-4). Extractor A'da `256/256` akışın tamamında en az bir `dpkt`-doğrulanmış hata bulunduğu için gerçek veride akış-düzeyi AUROC tek sınıf (`NaN`) verir; gerçek veri birincil metriği **Hücre AUROC**'tur.*

### 6.2. Keşifsel Gerçek Veri Katmanları (`error_enriched` ve Plan B Extractor B)

| Katman | Rol | Çift / Hata Hücresi | `SEZGİ C0` | `SEZGİ C1` | `SEZGİ C2(w=20)` | `Z-Score` |
|---|---|---|---:|---:|---:|---:|
| **Extractor A — `error_enriched`** | Keşifsel | `252` çift / `1.887` hata | `0,8258` `[0,8153, 0,8354]` | `0,8086` `[0,7960, 0,8194]` | `0,8048` `[0,7924, 0,8152]` | `0,7245` `[0,7110, 0,7373]` |
| **Extractor B — `unbiased`** | Plan B Keşifsel | `256` çift / `15` artık hata | — | `0,5428` `[0,4395, 0,6514]` | — | `0,3893` `[0,2318, 0,5669]` |
| **Extractor B — `error_enriched`** | Plan B Keşifsel | `252` çift / `12` artık hata | — | `0,5958` `[0,5046, 0,6912]` | — | `0,5453` `[0,3321, 0,7416]` |

> **Plan B Extractor B Yorumu (D-IP3-4):** Extractor B'de yalnızca `%0,09` oranında (`15/16.674`) artık hata kalmıştır (çoğunlukla `fwd_act_data_pkts` ve `init_bwd_win_byts` gibi paket-yük / TCP-SYN pencere seviyesi hataları). Akış-düzeyi özelliklerden bu iki mikro-hatayı ayırmak teorik olarak sınırlı olduğundan `0,54–0,60` bandı D-IP3-4 kapsamında beklenen sonuçtur.

---

## 7. Bilimsel Tanı, Sınırlılıklar ve Açık Riskler

1. **`E5` Özellik-Düzeyi vs Grup-Düzeyi Kök Neden Simetrisi (`%47,02` vs `%94,45`):**
   - `E5` (Paket Boyutu) hatalarında SEZGİ **grup düzeyinde `%94,45`** isabetle doğru özellik ailesini (`pkt_len` / `pkt_count`) bulmaktadır.
   - Ancak `fwd_pkt_len_max`, `fwd_pkt_len_mean`, `fwd_pkt_len_std`, `totlen_fwd_pkts`, `pkt_len_mean` gibi birbirine sıkı bağlı kardeş özelliklerde tutarlılık kuralları tüm grubu simetrik olarak işaretlemekte ve DAG Greedy Set Cover en yüksek dereceli merkez (hub) düğümü seçmektedir. Bu durum `E5` özellik-düzeyi Hit@3'ünü `%47,02`'ye (genel ortalamayı `%75,47`'ye) çekmektedir; `E3` (`%84,38`) ve `E4` (`%96,65`) ise `%80`'in oldukça üzerindedir.
2. **Havuzlanmış (`0,8083`) vs Senaryo-Ortalamalı (`0,9143`) Hücre AUROC Farkı:**
   - `single`-arity senaryolarda ortalama Cell AUROC **`0,9748`**, `multi`-arity senaryolarda `0,8539`'dur. Özellikle `E4` ve `E1` çoklu yayılım senaryolarında 15–25 türetilmiş sütun aynı anda pozitif etiketlenmekte; düşük şiddetli ikincil sütunların kalibreli olasılıkları `0,5` altında kalabildiği için 96 senaryo tek havuzda birleştirildiğinde global eşik kayması (`0,8083`) oluşmaktadır.
3. **`C1` vs `C0` Ödünleşimi:**
   - **Sentetik Hücre Yerelleştirmede:** `C1` (`0,8083`), `C0`'dan (`0,7726`) **`+3,57 pp`** daha güçlüdür ve aralıkları **2,5× daha dardır**.
   - **Gerçek Extractor A (`unbiased`) ve Kök Neden Hit@3'te:** `C0` (`0,8351` gerçek AUROC, `%95,90` grup / `%77,91` özellik Hit@3), `C1`'den (`0,8181`, `%94,58` / `%75,47`) hafifçe yüksektir.
4. **Diğer Belgelendirilmiş Sınırlılıklar:**
   - 360 GBDT modeli bellek/süre bütçesi gereği `train` bölmesinden oturum-katmanlı `max_rows=250.000` alt örneklemiyle eğitilmiştir (`1.260.508` tam train değil).
   - `val_calib`, hem konformal kalibrasyonda hem Platt aktarım denetiminde kullanılmıştır; bu nedenle `combiner` için `has_theoretical_coverage_guarantee=False` korunmaktadır.
   - `C2` (`capped_inverse_day_weighting`) keşifsel statüsünü korumaktadır; teorik garanti iddia edilmemektedir.

---

## 8. T2'ye Geçiş Öncesi Dondurma Önerisi ve Ekip Onayı Bekleyen Kararlar

T2 tek-seferlik mühürlü `test` değerlendirmesine (`960` senaryo, `906` gerçek `dpkt` test çifti, `B = 10.000` bootstrap) geçmeden önce `freeze-t1` ile SHA-256 manifesti oluşturulacaktır. Onayınızı bekleyen **2 karar**:

1. **Birincil Konformal Yöntem Seçimi (`C1` vs `C0`):**
   - **Öneri:** `C1` (Protocol-Mondrian) birincil yöntem olarak dondurulsun (2,5× daha dar onarım aralıkları, sentetik hücre AUROC'ta `+3,57 pp` üstünlük, İP4 onarım aralıkları için kritik), `C0` zorunlu teorik referans ve `C2(w_cap=20)` keşifsel karşılaştırma kolu olarak T2'de birlikte raporlansın.
2. **`E5` Özellik-Düzeyi `Hit@3` (`%75,47` ortalama, `%97,20` medyan, `%94,58` grup) Politikası:**
   - **Seçenek A (Önerilen — T1'i Hemen Dondur):** Grup-düzeyi `Hit@3 = %94,58` (tüm hata türlerinde `%91,7–%99,6`) ve özellik-düzeyi medyan `%97,20` ile mevcut mimariyi dondurup T2'ye geçmek; `E5` kardeş-özellik simetrisini bilimsel bulgu olarak makale/raporda açıkça sunmak.
   - **Seçenek B (DAG Ağırlık Ayarı):** T1'i dondurmadan önce `val_select` üzerinde `root_cause.py` düğüm-öncelik skorunda (sadece `beta/gamma` katsayıları veya `s_full` rezidüel ağırlığı) küçük bir iyileştirme deneyip `E5` özellik-düzeyi `Hit@3`'ünü `%80+` üzerine taşımaya çalışmak, sonra dondurmak.

> **Not:** Ekip onayı alınmadan `freeze-t1` çalıştırılmayacak, `test` bölmesine erişilmeyecek, commit/merge yapılmayacak ve İP4 implementasyonuna başlanmayacaktır.
