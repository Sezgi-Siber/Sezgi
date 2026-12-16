# Pull Request Taslağı — İP2 Bilimsel Kapanış (`ip2 → main`)

- **PR Başlığı:** `İP2: Kontrollü Hata Enjeksiyon Kütüphanesi, 90 Referans Model, RAW/CAL Ayrıştırma ve Bilimsel Kapanış (GO)`
- **Kaynak Branch:** `ip2` → **Hedef Branch:** `main`
- **Durum:** **Merge edilmeyecek** — Danışman ve ekip onayı beklenmektedir.
- **Karşılaştırma / PR Oluşturma Bağlantısı:** https://github.com/Sezgi-Siber/Sezgi/compare/main...ip2?expand=1

---

## PR Açıklaması (GitHub Description Alanına Yapıştırılacak Metin)

```markdown
## Özet ve Kapsam

Bu Pull Request, SEZGİ (TÜBİTAK 2209-A — *Özellik Güvenilirliği Farkında Ağ Saldırı Tespiti*) projesinin **İş Paketi 2 (İP2)** tüm yazılım, deney, bağımsız bilimsel denetim ve kapanış çıktılarını `main` dalına devretmek üzere hazırlar.

- **Bilimsel Kapanış Hükmü:** **`GO`** (Bağımsız denetim sonrası Seçenek A hafif ayrıştırma + kümelenmiş istatistiksel denetim + `CAL-MAPPED` & tie-break doğrulaması ile tüm bilimsel engelleyiciler kapatılmıştır.)
- **İP1 Değişmezliği:** İP1 kodları (`src/sezgi/ip1/`), raporları (`reports/ip1/`), özellik sözleşmesi (`contracts/feature_contract.yaml`), ham PCAP dosyaları ve haftalık bölme manifestosu (`data/splits/weekly_split_manifest.csv.gz`) **0 değişiklikle** korunmuştur.
- **İP3 Kapsam Sınırı:** İP3 implementasyonu bu PR kapsamına dahil edilmemiştir; danışman ve ekip onayı sonrasında ayrı bir aşamada başlatılacaktır.

---

## Gerçekleştirilen Deneyler ve Envanter

1. **Etiket Sözleşmesi ve 4-Yönlü Oturum-Ayrık Bölme (`contracts/label_contract.yaml` v2.1.0, `D-IP2-1..D-IP2-7`):**
   - `2.100.814` haftalık İP1 akışının `2.099.109`'u (`2.099.099 matched_exact + 10 matched_multi_consistent`, `0 ambiguous_conflict`) mikrosaniye düzeyinde `CNS2022` ile eşlenmiş, `1.705` eşleşmeyen akış (`%0,081`) sessiz varsayılan atanmadan `P1-CNS2022` eğitim/değerlendirmesinden hariç tutulmuştur.
   - `71.926` P1 etiket uyuşmazlığı 4 bölmede eksiksiz uzlaştırılmıştır (`train: 208`, `val_select: 11`, `val_calib: 71.668 = 71.657 Infiltration-Portscan + 6 WebAttack-BruteForce-Attempted + 4 Infiltration + 1 SSH-Patator-Attempted`, `test: 39`).
2. **90 Referans Sınıflandırma Modeli (`models/ip2/`, 5 sabit seed: `42, 123, 2026, 3407, 7777`):**
   - **Ana Protokol (`P1-CNS2022` — 60 model):** `Logistic Regression`, `Random Forest`, `XGBoost` × 5 seed × 2 görev (`binary`, `9-class multiclass`) × 2 özellik profili (`without_ports` [77], `with_ports` [79]).
   - **Karşılaştırma Protokolü (`P1-WTMC2021` — 30 model):** Aynı `2.099.109` eşleşmiş akış ve sabit bölme üzerinde `without_ports` karşılaştırması.
   - **Kalibrasyon (D-IP2-8 K2):** `LR = identity` (`is_calibrated=False`); `RF/XGB` için `val_calib` 5-fold GroupKFold OOF + `val_select` aktarım kapısı.
3. **960 Deterministik Hata Enjeksiyon Senaryosu ve `EXP-2D` / `RAW-CAL` / `EXP-2E` Deneyleri:**
   - **Enjeksiyon Matrisi:** `E1, E3, E4, E5` × 4 oran (`%1, %5, %10, %20`) × 3 şiddet (`low, medium, high`) × 2 mod (`raw, physically_consistent`) × 2 arite (`single, multi`) × 5 seed = **960 benzersiz deterministik on-the-fly senaryo** (`E2/E6` yalnızca gözlemsel raporlanır).
   - **`EXP-2D` (D-IP2-9):** `30` `P1-CNS2022 without_ports` modeli × `960` senaryo = **`28.800` inference** (`419.471` test akışı, `0` yetersiz havuz).
   - **3-Kollu `RAW` / `CAL-DEFAULT` / `CAL-MAPPED` Ayrıştırma Kontrolü:** Aynı 30 sabit model (sıfır yeniden eğitim) × `960` senaryo × 3 kol = **`86.400` kol-değerlendirmesi** (`EXP-2D` ile `max |diff| = 0.000e+00`).
   - **Kesin Tie-Break Kuralı Doğrulaması:** `[(p_cal > g(0.50)) ∨ (p_cal = g(0.50) ∧ p_raw ≥ 0.50)]` kuralı 15 sabit ikili model ve **`8.808.885` olasılık değerlendirmesinde `0` uyuşmazlıkla** (`%100` RAW karar sınırı koruması) doğrulanmıştır.
   - **`EXP-2E` Kontrol Alt Kümesi (Karar 1):** `567 verified_clean` (`5.760` inference) korunmuş, ayrıca `n=105 test-only` alt kümesi (`17.280` 3-kol değerlendirmesi) seçilim yanlılığı sınırlarıyla ayrı raporlanmıştır.

---

## Temel Bilimsel Katkılar ve Bulgular

1. **Model Kırılganlığı ile Prior-Kaymalı Kalibrasyon Amplifikasyonunun Ayrıştırılması:**
   - `val_calib` bölmesindeki `%54,88` saldırı prior kayması (Perşembe `71.657` `Infiltration - Portscan`) nedeniyle `isotonic` ve `ovr_platt` kalibratörleri karar sınırını bükerek ikili RF kırılganlığının **%85,2'sini** (`E3/E4/E5`'te `%93,4–%99,1`), çok sınıflı RF kırılganlığının **%78,2'sini** üretmiştir (oturum-kümelenmiş $p_{\text{Holm}} = 0.0064$).
   - Kalibrasyon karıştırıcısı arındırıldığında (`RAW`), gerçek ham mimari kırılganlık sıralaması **`LR > RF ≈ XGB`** olarak kesinleşmiştir (`binary RAW`: `%4,66 > %2,21 ≈ %1,87`; `multiclass RAW`: `%10,42 > %2,68 ≈ %2,11`).
   - Her iki ağaç modelinde (`RF`, `XGBoost`) 1 numaralı ham çıkarıcı tehdidi **`E1` (yön atama) hatasıdır** (`%6,5–%6,6` flip, `+2,8%` FNR).
   - Çok sınıflı `Temperature Scaling` argmax'ı `%100` korumakta, ikili izotonikte ise `CAL-MAPPED` (`p_cal ≥ g(0.50)`) plato eşitlikleri (`7.361` akış) ürettiğinden kesin karar koruması için tie-break kuralı tanımlanıp doğrulanmıştır.
2. **Fiziksel Tutarlı (`physically_consistent`) Hataların Çok Daha Yıkıcı Olması:**
   - Kalibrasyon arındırıldığında `physically_consistent > raw` farkı daha da güçlenmiştir (`RAW` kolunda `E4` ikilide **11,3×**, çok sınıflıda **6,7×**; hiyerarşik yapısal bloklama $n=24$ ve Holm $m=48$ altında **17/24** hücre anlamlı).
3. **Oturum-Kümelenmiş İstatistiksel Güvenilirlik:**
   - `416.006` benzersiz test oturumu üzerinde kesin Multinomial küme-bootstrap ($B=10.000 / 1.000$) + hiyerarşik yapısal bloklama + Holm-Bonferroni düzeltmesiyle hangi bulguların korunduğu (`binary XGB` port düşüşü 5/5 seed $p_{\text{Holm}}=0.003$, `LR > RF/XGB`, `CAL-DEFAULT` RF amplifikasyonu, `physically_consistent > raw`) ve hangilerinin düştüğü/işaret değiştirdiği (`RAW` altında `RF >> XGB` iddiasının çökmesi, `multiclass` nadir sınıf port belirsizliği) şeffafça belgelenmiştir.

---

## Bilinen Sınırlılıklar ve İP3/İP4 Devir Kuralları

- **Keşifsel Pilot Test İncelemesi (`D-IP2-6`):** İlk `P1-WTMC2021` pilotundaki 6 modelin test metrikleri bir kez incelendiğinden iç test bölmesi *"tek-tur keşifsel denetim sonrası dondurulmuş iç test bölmesi"* olarak raporlanır; tam kör (blind) dış doğrulama **İP6 (`CSE-CIC-IDS2018`)** kapsamında yapılacaktır.
- **Nadir Sınıf Desteği:** `Heartbleed (test_support = 0)` (`macro_f1_supported` 8 sınıf + `macro_f1_all9` birlikte raporlandı); `Infiltration (6)`, `WebAttack (18)`, `Bot (146)` düşük oturum sayısına sahiptir.
- **`EXP-2E` Seçilim Yanlılığı:** `567 verified_clean` (`%81,5` train/val, `%87,1` PortScan) ve `n=105 test-only` (`%89,5` PortScan, `%97,1` Cuma, 7/9 sınıf = 0) bağımsız genel test benchmark'ı olarak sunulmaz.
- **İP3 Devir Kuralı:** `val_calib`'deki Perşembe `Infiltration - Portscan` yoğunluğu nedeniyle İP3 konformal kalibrasyonunda gün ve saldırı ailesi bazlı **grup-koşullu kapsam (group-conditional coverage)** zorunlu kontrol olacaktır.
- **İP4 Devir Kuralı (Önerilen `D-IP2-10`):** İP4 birincil değerlendirmelerinde karar-sınırı-koruyucu çıkarım kolu (`RAW`, `temperature_scaling` veya kesin tie-break kuralı) esas alınacak; prior-kaymalı `CAL-DEFAULT` yalnızca ayrı stres testi olarak raporlanacaktır.

---

## Doğrulama ve Test Sonuçları

- **Birim Testleri (`pytest -q tests/ip1 tests/ip2`):** **`104 / 104` geçti** (`40` İP1 + `64` İP2 — RAW/CAL ayrıştırma, tie-break kuralı, Holm-Bonferroni ve oturum-kümelenmiş bootstrap testleri dahil; 0 hata).
- **İP1 Değişmezliği:** `git diff --name-only main..ip2 -- src/sezgi/ip1/ reports/ip1/ contracts/feature_contract.yaml data/` → **boş (`0` değişiklik)**.
- **Arşiv Bütünlüğü:** Büyük veri/model dosyaları Git dışında tutulmuştur (`.gitignore`); `EXP-2D` ve `EXP-2E` arşivleri değiştirilmeden korunmuştur.

---

## Ekli Bilimsel Denetim ve Kapanış Raporları

- `reports/ip2/ip2_closure_report.md` — **Nihai İP2 Bilimsel Kapanış Raporu (`GO` kararı & İP3/İP4 devir kuralları)**
- `reports/ip2/ip2_raw_calibration_control_report.md` — **3-Kol Ayrıştırma (`RAW` / `CAL-DEFAULT` / `CAL-MAPPED`) ve `8.808.885` Olasılık Tie-Break Doğrulaması**
- `reports/ip2/ip2_raw_calibration_control.csv` & `reports/ip2/ip2_raw_calibration_control_full.csv.gz` — Özet ve tam `86.400` satırlık kontrol verisi
- `reports/ip2/ip2_clustered_statistical_audit.md` — **Oturum-Kümelenmiş Bootstrap, Holm Düzeltmesi, `EXP-2E (n=105)` ve 11 Kayıtlık Sayısal Uzlaştırma**
- `reports/ip2/ip2_final_scientific_audit.md` — Bağımsız bilimsel sonuç denetimi (Seçenek A öncesi tarihsel kayıt + güncelleme notu)
- `reports/ip2/ip2_label_policy_comparison.md`, `reports/ip2/ip2_calibration_report.md`, `reports/ip2/ip2_observational_e2_e6_report.md`
- `docs/design/ip2_design.md` & `docs/plans/ip2_implementation_plan.md`
```
