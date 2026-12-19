# İP3 Tasarım Dokümanı: Özellik Güvenilirlik Katmanı, Konformal Kalibrasyon ve Hata Yayılım Grafiği

- **Tarih:** 19 Aralık 2026 *(Revizyon 1.3: 19 Aralık 2026 — Test Erişim Geçmişi Şeffaflığı, `weekly_verified_errors.parquet` 16-Sütun Şeması + 5 Anonim Kayıt Örneği, `unbiased` Birincil vs `error_enriched` Keşifsel Ayrımı ve Senaryolar-Arası Kümeli Bootstrap Protokolü)*
- **Branch:** `ip3` (`ip2` HEAD `1cf725e` üzerinden açıldı; İP1 ve İP2 çıktıları değiştirilmedi)
- **Bağlayıcı Bilimsel Referans:** `2209/2209A_SON_YUKLENECEK.pdf` (Bölüm 1.2 Hedef 3, Bölüm 2.5, Bölüm 2.6 Denklem 8, Bölüm 2.8 H2 & Tablo 3, Bölüm 3.1–3.2 Plan B)
- **Bağlayıcı Önceki Sözleşmeler:** `contracts/feature_contract.yaml` (`v1.0.0`), `contracts/label_contract.yaml` (`v2.0.0`)
- **Yeni Sözleşme (İP3'te Üretilecek):** `contracts/consistency_rules.yaml` (`v1.0.0`)
- **Bağlayıcı Önceki Kararlar:** İP1 Karar 1 (Özellik Düzeyinde Maskeleme) & Karar 2 (Nadir Saldırı Sınıfları); İP2 `D-IP2-1`–`D-IP2-9` (özellikle `D-IP2-2`, `D-IP2-3`, `D-IP2-8`)
- **Onaylı İP3 Metodolojik Kararları (19 Aralık 2026):** `D-IP3-1` (Onay), `D-IP3-2` (Onay), `D-IP3-3` (Revize Onay), `D-IP3-4` (Revize Onay), `D-IP3-5` (Onay), `D-IP3-6` (Onay — `T1 → T2`)

---

## 1. Amaç, Kapsam ve Kesin Sınırlar

### 1.1 Amaç
İP3, ham ağ akışı özellik vektörünü saldırı tespit sınıflandırıcısından bağımsız olarak denetleyen, her doğrulanabilir özellik için güvenilirlik skoru $r_j(x) \in [0, 1]$, akış düzeyi belirsizlik skoru $U(x) \in [0, 1]$, kök neden sıralaması (Top-3 özellik ve özellik grubu) ve İP4 karşı-olgusal karar kararlılığı (KKS) için $(1-\alpha)$ konformal onarım aralıkları üreten **Özellik Güvenilirlik Katmanı**nı (`src/sezgi/ip3/`) kurar.

Altı temel bileşen entegre olarak geliştirilir:
1. **Protokol ve Özellik Tutarlılık Kuralları (`48` deterministik kural):** `contracts/consistency_rules.yaml` + `src/sezgi/ip3/rules.py` (Ömer Faruk Kocabaş liderliğinde, `interfaces.py` sözleşmesine uyumlu; tamamı Bölüm 4.1'de tek tek belgelenmiştir).
2. **Özellik Bazlı Koşullu Tahmin Modelleri ($\hat{g}_j, \hat{\sigma}_j$):** `63` aktif doğrulanabilir hedef için tam-$x_{-j}$ OOF regresörleri + kritik `27` Klik-T özelliği için sabitlenmiş çapraz-grup ($\hat{g}_j^{\text{cross}}, \hat{\sigma}_j^{\text{cross}}$) tamamlayıcı modelleri + `3` sabit-sıfır URG özelliği için deterministik anomali kuralı (`D-IP3-1`, `D-IP3-2`).
3. **Normalize Artık ($s_j$) ve Konformal Kalibrasyon ($p_j$):** `C0` Marjinal (teorik referans, Denklem 3), `C1` Protokol-Mondrian (`n_min_group = 500` şartlı grup-koşullu referans) ve `C2` Üst-Sınırlı Gün-Dengeli Ağırlıklı (**keşifsel / sezgisel kayma azaltma yöntemi**, teorik garantili konformal olarak sunulmaz; `ESS` ve `w_cap` duyarlılık analizi zorunludur — `D-IP3-3`).
4. **Özellik Bağımlılık Grafiği ($G = (V, E)$):** CICFlowMeter V4 deterministik hesaplama zincirlerinden türetilen 66-düğümlü yönlü asiklik graf (DAG).
5. **Hata Yayılımı ve Kök Neden Belirleme:** Ağırlıklı açgözlü küme kapsama (Weighted Greedy Set Cover) ile özellik-düzeyi ve 7-grup düzeyinde `Hit Rate@3` sıralaması.
6. **Lojistik Regresyon Güvenilirlik Birleştiricisi ve Baz Hatları:** Denklem 4 ($r_j(x)$), Denklem 8 ($U(x)$), olasılık kalibrasyon denetimi (isotonik yasaklı), akış-düzeyi `IsolationForest` ve düzenlileştirilmiş `Mahalanobis` + Z-skor baz hatları.

### 1.2 Kapsam Dışı (Non-Goals & Anti-Goals)
- **Kapsam Dışı:** İP4 karşı-olgusal karar kararlılığı (KKS), SHAP ön elemesi, birleşik risk skoru $R_{\text{final}}$, İP5 web/CLI demo arayüzü, İP6 dış veri kümesi (CSE-CIC-IDS2018), LLM açıklamaları, otomatik trafik engelleme, hasmane saldırılar.
- **Anti-Goals (Kesin Yasaklar):**
  - İP1 çıktılarında (`data/processed/weekly/*`, `data/splits/weekly_split_manifest.csv.gz`, `contracts/feature_contract.yaml`, `reports/ip1/*`) veya İP2 çıktılarında (`src/sezgi/ip2/*`, `data/splits/ip2_val_partition.parquet`, `models/ip2/*`, `reports/ip2/*`) herhangi bir değişiklik yapmak.
  - **T1 boyunca `test` özellik değerlerini ($X_{\text{test}}$), İP3 tahminlerini veya `test` performans sonuçlarını yüklemek, okumak ya da kullanmak** (`test` yalnızca T2'de tüm modeller, eşikler ve kurallar dondurulduktan sonra **bir kez** değerlendirilir; ayrıca `test` kümesinin "tamamen erişilmemiş" olduğu iddiası asla kullanılmaz — bkz. §2.4).
  - **Sentetik enjeksiyon (`EXP-3A`) ile gerçek veri (`EXP-3B`) sonuçlarını tek bir AUROC altında birleştirmek veya ortalamak.**
  - **Üç sabit-sıfır URG özelliğini (`fwd_urg_flags`, `bwd_urg_flags`, `urg_flag_cnt`) GBDT model girdi matrisine vermek** (bu 3 özellik şemada ve `R10` kuralında korunur, ancak GBDT matrisinden kesinlikle dışlanır).
  - `dpkt` doğrulama maskelerini, saldırı etiketlerini (`label_*`), gün/oturum kimliklerini veya enjeksiyon bayraklarını çalışma zamanı (`score_batch`) girdisi yapmak.
  - `needs_review` veya `natural_b_error` hücrelerini koşullu regresör eğitiminde temiz hedef/tahmin edici kabul etmek.
  - `10 non_verifiable` (`bulk`, `subflow`) özelliğini koşullu regresör tahmin edicisine veya doğrulanmış hata yer-gerçeğine dahil etmek.
  - A/B çıkarıcı uyuşmazlığını (`x_A != x_B`) bağımsız `dpkt` hakemliği olmadan doğrudan hata etiketi kabul etmek.
  - `val_calib` üzerinde birleştirici/regresör eğitmek, `test` verisinden kural eşiği/hiperparametre/yöntem seçmek veya gerçek Extractor A verisi üzerinde herhangi bir model eğitmek.
  - Birleştiricide `IsotonicRegression` kullanmak veya teorik varsayımları sağlanmayan `C2` ağırlıklı yöntemini garantili konformal yöntem olarak sunmak.

---

## 2. Özellik Kümeleri, Sayısal Tutarlılık ve Veri Bölme Mimarisi

### 2.1 Özellik Kümelerinin Kesin Tanımı, Kesişim ve Birleşim Tablosu (`D-IP3-1`, `D-IP3-2`)

Kanonik veri sözleşmesi (`contracts/feature_contract.yaml v1.0.0`) ve `train` (`1.260.508` satır) ön taraması temelinde tüm özellik kümeleri deneylerden önce aşağıdaki biçimde **tam ve çelişkisiz** olarak sabitlenmiştir:

- $V_{\text{canonical}}$ (**76** özellik): `contracts/feature_contract.yaml` içindeki `role == "feature"` olan tüm davranışsal akış özellikleri.
- $V_{\text{ver}}$ (**66** özellik): Bağımsız `dpkt` ile doğrulanabilir özellikler (`verifiable == True`).
- $V_{\text{nonver}}$ (**10** özellik): Doğrulanamayan sezgisel durum-makinesi özellikleri (`bulk` 6 + `subflow` 4; sistem çıktısında `non_verifiable` statüsüyle korunur, koşullu regresör ve doğrulanmış yer-gerçeği dışında tutulur).
- $V_{\text{urg}}$ (**3** özellik): `train` (`1.260.508` satır) içinde `%100` sabit `0.0` olan (`uniq=1`) doğrulanabilir TCP URG özellikleri (`fwd_urg_flags`, `bwd_urg_flags`, `urg_flag_cnt`). Bunlar GBDT yerine deterministik `R10` kuralı ($x_j \neq 0$) ile denetlenir.
- $V_{\text{active}} = V_{\text{ver}} \setminus V_{\text{urg}}$ (**63** özellik): Tam-$x_{-j}$ OOF GBDT modellerinin eğitildiği aktif doğrulanabilir hedefler.
- $\mathcal{C}_T \subset V_{\text{active}}$ (**27** özellik): Çapraz-grup (cross-group) koşullu tahmin modellerinin eğitildiği **Klik T (Zaman–Oran Kapalı Cebirsel Kliği)**: `duration_iat (15) ∪ rates (4) ∪ active_idle (8)`.
- $P_{\text{universe,schema}} = V_{\text{ver}} \cup \{\text{protocol}\}$ (**67** sütun): Sözleşme / şema katmanındaki toplam evren (`63` aktif + `3` sabit-sıfır URG + `1` `protocol`; `protocol ∉ V_ver`).
- $X_{\text{gbdt\_universe}} = V_{\text{active}} \cup \{\text{protocol}\}$ (**64** sütun): **GBDT model girdi matrisi katmanı** — 3 sabit-sıfır URG özelliği şemada ve `R10` kuralında korunur ancak **GBDT girdi matrisine kesinlikle verilmez** ($X_{\text{gbdt\_universe}} \cap V_{\text{urg}} = \emptyset$).

#### `27 + 40` (Sözleşme) ve `37` Etkin GBDT Tahmin Edicisi Ayrımının Kesin Çözümü
- **Doğrulanabilir özellik uzayında (`66` özellik):** $\mathcal{C}_T$ (`27`) ile zaman-dışı doğrulanabilir özellikler $V_{\text{ver}} \setminus \mathcal{C}_T$ (`39` = `36` aktif + `3` sabit-sıfır URG) **kesin ayrık parçalanma** oluşturur:
  $$|\mathcal{C}_T| + |V_{\text{ver}} \setminus \mathcal{C}_T| = 27 + 39 = \mathbf{66} = |V_{\text{ver}}|$$
- **Sözleşme / şema katmanında (`67` sütun = `66` doğrulanabilir + `1` `protocol`):** Çapraz-grup sözleşme uzayı $P_{\text{cross,schema}} = (V_{\text{ver}} \setminus \mathcal{C}_T) \cup \{\text{protocol}\}$ toplam $39 + 1 = \mathbf{40}$ sütun içerir (`protocol ∉ V_ver` olduğu için birleşim `67`'dir):
  $$|\mathcal{C}_T| + |P_{\text{cross,schema}}| = 27 + 40 = \mathbf{67} = |P_{\text{universe,schema}}|$$
- **GBDT model matrisi katmanında (`64` sütun = `63` aktif + `1` `protocol`; URG kesinlikle hariç!):**
  - **Tam-$x_{-j}$ GBDT girdi matrisi ($\forall j \in V_{\text{active}}$):** $X_{\text{full}}(j) = (V_{\text{active}} \setminus \{j\}) \cup \{\text{protocol}\}$ = **`63` etkin tahmin edici** (`62` aktif + `1` `protocol`).
  - **Klik-T çapraz-grup GBDT girdi matrisi ($\forall j \in \mathcal{C}_T$):** $X_{\text{cross}} = (V_{\text{active}} \setminus \mathcal{C}_T) \cup \{\text{protocol}\}$ = **`37` etkin tahmin edici** (`36` aktif zaman-dışı + `1` `protocol`):
    $$|\mathcal{C}_T| + |X_{\text{cross}}| = 27 + 37 = \mathbf{64} = |X_{\text{gbdt\_universe}}|, \qquad X_{\text{cross}} \cap V_{\text{urg}} = \emptyset, \qquad X_{\text{full}}(j) \cap V_{\text{urg}} = \emptyset$$
  - Böylece `40` sütunluk sözleşme tanımı (şema bütünlüğü + `R10` URG kuralı) ile `37` etkin tahmin edicilik GBDT model matrisi birbirinden kesin olarak ayrılır ve 3 URG özelliğinin hiçbir GBDT matrisine sızmadığı otomatik birim testleriyle doğrulanır.

#### Küme İlişkileri, Kesişim ve Birleşim Doğrulama Tablosu

| Küme İşlemi | Formül | Eleman Sayısı | Açıklama / Otomatik Test Şartı |
| :--- | :--- | :---: | :--- |
| Doğrulanabilir + Doğrulanamaz | $\|V_{\text{ver}} \cup V_{\text{nonver}}\|$ / $\|V_{\text{ver}} \cap V_{\text{nonver}}\|$ | `76` / **`0`** | Kanonik özelliklerin ayrık parçalanması |
| Aktif GBDT + Sabit URG | $\|V_{\text{active}} \cup V_{\text{urg}}\|$ / $\|V_{\text{active}} \cap V_{\text{urg}}\|$ | `66` / **`0`** | $63 + 3 = 66$ (`D-IP3-1`) |
| Klik T $\subset$ Aktif GBDT | $\|\mathcal{C}_T \cap V_{\text{active}}\|$ / $\|\mathcal{C}_T \cap V_{\text{urg}}\|$ | `27` / **`0`** | Tüm Klik-T hedefleri aktif GBDT kümesindedir |
| Doğrulanabilir Parçalanma | $\|\mathcal{C}_T \cup (V_{\text{ver}} \setminus \mathcal{C}_T)\|$ / $\|\mathcal{C}_T \cap (V_{\text{ver}} \setminus \mathcal{C}_T)\|$ | **`66`** / **`0`** | $27 + 39 = 66$ (tam örtü, 0 çakışma) |
| Sözleşme Evreni (Şema) | $\|\mathcal{C}_T \cup P_{\text{cross,schema}}\|$ / $\|\mathcal{C}_T \cap P_{\text{cross,schema}}\|$ | **`67`** / **`0`** | $27 + 40 = 67$ (`40` sütunluk sözleşme; `3` URG şemada) |
| **GBDT Model Matrisi Evreni** | $\|\mathcal{C}_T \cup X_{\text{cross}}\|$ / $\|\mathcal{C}_T \cap X_{\text{cross}}\|$ | **`64`** / **`0`** | **$27 + 37 = 64$ (`37` etkin GBDT tahmin edicisi)** |
| **URG → GBDT Dışlama Koruması** | $\|X_{\text{gbdt\_universe}} \cap V_{\text{urg}}\|$ / $\|X_{\text{cross}} \cap V_{\text{urg}}\|$ | **`0`** / **`0`** | **3 URG sütunu hiçbir GBDT matrisine girmez** |
| Tam-$x_{-j}$ Öz-Sızıntı Koruması | $\forall j \in V_{\text{active}}:\; \|X_{\text{full}}(j)\|$ ve $\|\{j\} \cap X_{\text{full}}(j)\|$ | **`63`** / **`0`** | $X_{\text{full}}(j) = (V_{\text{active}}\setminus\{j\})\cup\{\text{protocol}\}$; testli |
| Çapraz-Grup Öz-Sızıntı Koruması | $\forall j \in \mathcal{C}_T:\; \|X_{\text{cross}}\|$ ve $\|\{j\} \cap X_{\text{cross}}\|$ | **`37`** / **`0`** | $\mathcal{C}_T \cap X_{\text{cross}} = \emptyset$; testli |
| Doğrulanamaz Sızıntı Koruması | $\|P_{\text{universe,schema}} \cap V_{\text{nonver}}\|$ | **`0`** | `10 non_verifiable` hiçbir tahmin edicide yer almaz |

### 2.2 Klik T'nin 27 Özelliği ve Çapraz-Grup Modelinin 40 Tahmin Edicisi (Tek Tek Liste)

#### (A) Klik T ($\mathcal{C}_T$) — 27 Hedef Özellik (Zaman–Oran Kapalı Cebirsel Kliği)

| # | Grup (`3` Grup) | Özellik Adı (`contracts/feature_contract.yaml`) | # | Grup | Özellik Adı |
|---:|:---|:---|---:|:---|:---|
| 1 | `duration_iat` (1/15) | `flow_duration` | 15 | `duration_iat` (15/15) | `bwd_iat_min` |
| 2 | `duration_iat` (2/15) | `flow_iat_mean` | 16 | `rates` (1/4) | `flow_byts_s` |
| 3 | `duration_iat` (3/15) | `flow_iat_std` | 17 | `rates` (2/4) | `flow_pkts_s` |
| 4 | `duration_iat` (4/15) | `flow_iat_max` | 18 | `rates` (3/4) | `fwd_pkts_s` |
| 5 | `duration_iat` (5/15) | `flow_iat_min` | 19 | `rates` (4/4) | `bwd_pkts_s` |
| 6 | `duration_iat` (6/15) | `fwd_iat_tot` | 20 | `active_idle` (1/8) | `active_mean` |
| 7 | `duration_iat` (7/15) | `fwd_iat_mean` | 21 | `active_idle` (2/8) | `active_std` |
| 8 | `duration_iat` (8/15) | `fwd_iat_std` | 22 | `active_idle` (3/8) | `active_max` |
| 9 | `duration_iat` (9/15) | `fwd_iat_max` | 23 | `active_idle` (4/8) | `active_min` |
| 10 | `duration_iat` (10/15) | `fwd_iat_min` | 24 | `active_idle` (5/8) | `idle_mean` |
| 11 | `duration_iat` (11/15) | `bwd_iat_tot` | 25 | `active_idle` (6/8) | `idle_std` |
| 12 | `duration_iat` (12/15) | `bwd_iat_mean` | 26 | `active_idle` (7/8) | `idle_max` |
| 13 | `duration_iat` (13/15) | `bwd_iat_std` | 27 | `active_idle` (8/8) | `idle_min` |
| 14 | `duration_iat` (14/15) | `bwd_iat_max` | | | **Toplam: `15 + 4 + 8 = 27`** |

#### (B) Çapraz-Grup Sözleşme Uzayı ($P_{\text{cross,schema}}$ = `40` Sütun) vs Etkin GBDT Girdisi ($X_{\text{cross}}$ = `37` Sütun)

| # | Grup (`4` Grup + `protocol`) | Sütun Adı (GBDT Matrisi Durumu) | # | Grup | Sütun Adı (GBDT Matrisi Durumu) |
|---:|:---|:---|---:|:---|:---|
| 1 | `fwd_bwd_counts` (1/6) | `tot_fwd_pkts` *(GBDT #1)* | 21 | `length_stats` (15/16) | `fwd_seg_size_avg` *(GBDT #21)* |
| 2 | `fwd_bwd_counts` (2/6) | `tot_bwd_pkts` *(GBDT #2)* | 22 | `length_stats` (16/16) | `bwd_seg_size_avg` *(GBDT #22)* |
| 3 | `fwd_bwd_counts` (3/6) | `totlen_fwd_pkts` *(GBDT #3)* | 23 | `flags` — aktif (1/9) | `fwd_psh_flags` *(GBDT #23)* |
| 4 | `fwd_bwd_counts` (4/6) | `totlen_bwd_pkts` *(GBDT #4)* | 24 | `flags` — aktif (2/9) | `bwd_psh_flags` *(GBDT #24)* |
| 5 | `fwd_bwd_counts` (5/6) | `down_up_ratio` *(GBDT #5)* | 25 | `flags` — aktif (3/9) | `fin_flag_cnt` *(GBDT #25)* |
| 6 | `fwd_bwd_counts` (6/6) | `fwd_act_data_pkts` *(GBDT #6, Karar 1)* | 26 | `flags` — aktif (4/9) | `syn_flag_cnt` *(GBDT #26)* |
| 7 | `length_stats` (1/16) | `fwd_pkt_len_max` *(GBDT #7)* | 27 | `flags` — aktif (5/9) | `rst_flag_cnt` *(GBDT #27)* |
| 8 | `length_stats` (2/16) | `fwd_pkt_len_min` *(GBDT #8)* | 28 | `flags` — aktif (6/9) | `psh_flag_cnt` *(GBDT #28)* |
| 9 | `length_stats` (3/16) | `fwd_pkt_len_mean` *(GBDT #9)* | 29 | `flags` — aktif (7/9) | `ack_flag_cnt` *(GBDT #29)* |
| 10 | `length_stats` (4/16) | `fwd_pkt_len_std` *(GBDT #10)* | 30 | `flags` — aktif (8/9) | `cwe_flag_cnt` *(GBDT #30)* |
| 11 | `length_stats` (5/16) | `bwd_pkt_len_max` *(GBDT #11)* | 31 | `flags` — aktif (9/9) | `ece_flag_cnt` *(GBDT #31)* |
| 12 | `length_stats` (6/16) | `bwd_pkt_len_min` *(GBDT #12)* | 32 | `flags` — sabit-0 URG (1/3) | `fwd_urg_flags` **`[ŞEMA/R10 — GBDT DIŞI]`** |
| 13 | `length_stats` (7/16) | `bwd_pkt_len_mean` *(GBDT #13)* | 33 | `flags` — sabit-0 URG (2/3) | `bwd_urg_flags` **`[ŞEMA/R10 — GBDT DIŞI]`** |
| 14 | `length_stats` (8/16) | `bwd_pkt_len_std` *(GBDT #14)* | 34 | `flags` — sabit-0 URG (3/3) | `urg_flag_cnt` **`[ŞEMA/R10 — GBDT DIŞI]`** |
| 15 | `length_stats` (9/16) | `pkt_len_min` *(GBDT #15)* | 35 | `header_window` (1/5) | `fwd_header_len` *(GBDT #32)* |
| 16 | `length_stats` (10/16) | `pkt_len_max` *(GBDT #16)* | 36 | `header_window` (2/5) | `bwd_header_len` *(GBDT #33)* |
| 17 | `length_stats` (11/16) | `pkt_len_mean` *(GBDT #17)* | 37 | `header_window` (3/5) | `init_fwd_win_byts` *(GBDT #34)* |
| 18 | `length_stats` (12/16) | `pkt_len_std` *(GBDT #18)* | 38 | `header_window` (4/5) | `init_bwd_win_byts` *(GBDT #35, Karar 1)* |
| 19 | `length_stats` (13/16) | `pkt_len_var` *(GBDT #19)* | 39 | `header_window` (5/5) | `fwd_seg_size_min` *(GBDT #36)* |
| 20 | `length_stats` (14/16) | `pkt_size_avg` *(GBDT #20)* | 40 | `protocol_header` (`∉ V_ver`) | `protocol` *(GBDT #37)* |

*(Ayrı tutulan `10` doğrulanamayan özellik $V_{\text{nonver}}$: `fwd_byts_b_avg`, `fwd_pkts_b_avg`, `fwd_blk_rate_avg`, `bwd_byts_b_avg`, `bwd_pkts_b_avg`, `bwd_blk_rate_avg`, `subflow_fwd_pkts`, `subflow_fwd_byts`, `subflow_bwd_pkts`, `subflow_bwd_byts`.)*

### 2.3 Bölme İzolasyonu: T1 (Geliştirme/Pilot) vs T2 (Tek Seferlik Mühürlü Test)

Dondurulmuş `weekly_split_manifest.csv.gz` + `ip2_val_partition.parquet` (`2.100.814` B-merkezli akış, `2.083.032` benzersiz `weekly_group_id` oturumu) İP3'te katı faz izolasyonuyla kullanılır:

| Bölme (`four_way_split`) | Akış Sayısı | Gün Dağılımı | T1 Pilot Rolü (20 Ara) | T2 Kapanış Rolü (27 Ara) |
| :--- | ---: | :--- | :--- | :--- |
| **`train`** | `1.260.508` | Pzt `%29,5`, Sal `%25,3`, Çar `%32,9`, Per `%0,1`, Cum `%12,2` | Koşullu regresörler (`63`+`27`), baz hatları, `train`-içi sentetik birleştirici eğitimi, kural 0-FP denetimi. | **Dondurulmuş** (yeniden eğitim yok). |
| **`val_calib`** | `210.135` | Per `%76,3` (`160.288`), Cum `%12,2` (`25.649`), Çar `%11,2` (`23.500`), Sal `%0,3` (`698`), Pzt `0` | **Yalnızca önceden tanımlı konformal kalibrasyon (`C0`, `C1`, `C2`)** ve birleştirici kalibrasyon aktarımı. | **Dondurulmuş** (yeniden kalibrasyon yok). |
| **`val_select`** | `210.130` | Per `%76,3` (`160.287`), Cum `%12,2` (`25.648`), Çar `%11,2` (`23.498`), Sal `%0,3` (`697`), Pzt `0` | **Tüm T1 geliştirme ve pilot değerlendirmeleri:** hiperparametre/DAG/`C0-C1-C2`/`w_cap` seçimi, 96-senaryo pilot (`EXP-3A-Pilot`), `val_select` gerçek A pilotu (`EXP-3B-Pilot`), temiz kontrol (`EXP-3C-Pilot`). | Yalnızca geliştirme referansı olarak arşivlenir. |
| **`test`** *(Özellik-Görülmemiş / T2'ye Mühürlü)* | `420.041` | Cum `%81,6` (`342.728`), Per `%9,6` (`40.521`), Çar `%8,4` (`35.399`), Sal `%0,3` (`1.393`), Pzt `0` | **T1 boyunca `test` özellik değerleri, tahminleri ve performans sonuçları kesinlikle yüklenmez/kullanılmaz** (Parquet `filters` ile disk düzeyinde dışlanır). | Tüm model, eşik ve kurallar `git tag` + SHA-256 ile dondurulduktan sonra **yalnızca 1 kez değerlendirilir** (`EXP-3A` 960 senaryo, `EXP-3B` `706` `unbiased` birincil + `200` `error_enriched` keşifsel, `EXP-3C/3D/3E`). |

### 2.4 `test` Kümesinin Erişim Geçmişi ve T2 Öncesi Dondurma Protokolü

Bilimsel şeffaflık gereği **`test` kümesinin "tamamen erişilmemiş / hiç dokunulmamış" olduğu iddiası kullanılmaz**. Proje geçmişinde `test` bölmesine ilişkin erişilen ve erişilmeyen kapsam aşağıda kesin olarak belgelenmiştir:

| Aşama | `test` Üzerinde Erişilen Kapsam | `test` Özellikleri ($X_{\text{test}}$) & İP3 Tahminleri |
| :--- | :--- | :--- |
| **İP1 (`main @ 1464927`)** | Haftalık 60/20/20 bölme manifestosu, sınıf/gün/oturum dağılımları ve 5 günlük `dpkt` hakemlik sayım raporları. | **Erişilmedi** (İP3 modeli mevcut değil). |
| **İP2 (`ip2 @ 1cf725e`)** | `D-IP2-6` kaydındaki keşifsel 6 pilot saldırı tespit modeli ve 90 referans saldırı sınıflandırıcısının İP2 nihai değerlendirmesi. | **İP3 için kullanılmadı** (İP2 saldırı sınıflandırıcıları İP3 güvenilirlik katmanından bağımsızdır). |
| **İP3 Tasarım Denetimi (`19.12.2026`)** | Yalnızca **agrega metadata ve hakemlik sayım özetleri**: `420.041` satır, gün dağılımı, `906` doğrulanmış çift (`706` `unbiased`, `200` `error_enriched`), `0` çapraz-split çakışması ve agrega hücre sayıları (`52.660 both_correct`, `6.334 a_error`, `34 b_error`, `768 needs_review`) — yalnızca sızıntı kontrolü ve istatistiksel güç (`b_error n=34`) tespiti için. | **`0` `test` özellik değeri incelendi; `0` kural eşiği/dönüşüm parametresi `test`'ten öğrenildi; `0` İP3 model tahmini, artık, konformal skor veya performans metriği hesaplandı.** |

- **Kesin Tanım:** İP3 açısından `test` kümesi **"agrega bölme/etiket-sayımı denetlenmiş, ancak özellik değerleri ($X_{\text{test}}$) ve İP3 model tahmin/performans sonuçları hiç görülmemiş (`feature-unseen & IP3-prediction-unseen`)"** kümedir.
- **T1 Yasağı ve Zorunlu Dondurma:** T1 boyunca `test` özellik değerlerinin, tahminlerinin ve performans metriklerinin okunması/kullanılması yasaktır. T2 `test` değerlendirmesinden önce tüm kaynak kodlar, `48` kural, eşikler, hiperparametreler, konformal seçim ve eğitilmiş modeller `git tag ip3-t1-frozen-v1.0` + `reports/ip3/ip3_t1_freeze_manifest.json` (SHA-256) ile zorunlu olarak dondurulur.

---

## 3. Bağımsız `dpkt` Gerçek Hata Doğrulaması, Split Dağılımı ve AUROC Etiket Tanımı

### 3.1 Split Bazında `dpkt` Doğrulanmış Eşleşme Dağılımı ve Sıfır Sızıntı Kanıtı

İP1'de 5 iş gününün tamamından (`unbiased` ve `error_enriched` tabakalarından) 1:1 eşleşmiş toplam **`5.254`** `(Extractor A, Extractor B)` akış çifti (`346.764` özellik hücresi) ham L3/L4 PCAP paketlerinden bağımsız `dpkt` ayrıştırıcısı ile doğrulanmıştır (`weekly_verified_errors.parquet`, `adjudication_A == adjudication_B: True`, `0` eşleşmeyen satır).

**Çapraz-Bölme Sızıntı Doğrulaması (Doğrudan Hesaplandı):** Hem `2.100.814` akışın tamamında hem `5.254` doğrulanmış çiftte tüm 6 bölme ikilisi (`train × val_select`, `train × val_calib`, `train × test`, `val_select × val_calib`, `val_select × test`, `val_calib × test`) için **`weekly_pair_id` çakışması = `0`** ve **`weekly_group_id` (oturum) çakışması = `0`** olarak doğrulanmıştır.

| Bölme (`four_way_split`) | Bağımsız Çift (`pairs`) | Oturum (`sessions`) | Akış (`flows`) | Özellik Hücresi (`cells = ×66`) | `both_correct` | `a_error` | `b_error` | `needs_review` (`both_err` + `3way`) | İP3 Faz Rolü |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| **`train`** | `3.192` | `3.192` | `3.192` | `210.672` | `184.349` | `23.295` | `149` | `2.879` (`2.760` + `119`) | Karar 1 eğitim maskesi (A verisi eğitimde **kullanılmaz**) |
| **`val_select`** | **`508`** | **`508`** | **`508`** | **`33.528`** | **`29.328`** | **`3.720`** | **`27`** | **`453`** (`430` + `23`) | **T1 Gerçek A Pilotu** (`unbiased`: `256` çift / `1.833` `a_err`; `enriched`: `252` / `1.887`) |
| **`val_calib`** | `648` | `648` | `648` | `42.768` | `38.497` | `3.803` | `113` | `355` (`336` + `19`) | Karar 1 kalibrasyon maskesi (yalnızca B kalibrasyonu) |
| **`test`** *(Mühürlü)* | **`906`** | **`906`** | **`906`** | **`59.796`** | **`52.660`** | **`6.334`** | **`34`** | **`768`** (`739` + `29`) | **T2 Tek Seferlik Gerçek Veri Doğrulaması** (`unbiased`: `706` çift / `4.910` `a_err`; `enriched`: `200` / `1.424`) |
| **TOPLAM** | **`5.254`** | **`5.254`** | **`5.254`** | **`346.764`** | **`304.834`** | **`37.152`** | **`323`** | **`4.455`** (`4.265` + `190`) | `0` çift çakışması, `0` oturum çakışması |

- **Sayım Birimi Netliği:** `6.334` A hatası ve `34` B hatası (ve `val_select`'teki `3.720` A hatası / `27` B hatası) **akış sayısı değil, `(akış çifti, doğrulanabilir özellik)` hücre sayısıdır**. Her doğrulanmış çift farklı bir oturuma (`pairs == sessions == flows`) karşılık gelir; ancak bir akış içindeki 66 hücre istatistiksel olarak bağımlı olduğundan tüm bootstrap yeniden örneklemeleri `weekly_group_id` (oturum) düzeyinde yapılır.
### 3.2 `weekly_verified_errors.parquet` Şeması, 5-Yönlü `dpkt` Hakemliği ve Anonim Kayıt Örnekleri

#### (a) Bağımsız `dpkt` Doğrulamasının Gerçekleştirildiği Aşama
Bağımsız paket-düzeyi doğrulama, **İP1 Aşama S3**'te (`src/sezgi/ip1/verify_dpkt.py` ve `src/sezgi/ip1/adjudicate.py`) gerçekleştirilmiştir: (1) Sabit Docker imajlarıyla Extractor A (`9d91f721`) ve Extractor B (`bdd9644`) çalıştırılmış, (2) 1:1 akış eşleştirmesi yapılmış, (3) her gün için `unbiased` ve `error_enriched` tabakalarından eşleşmiş akış çiftleri örneklenmiş, (4) Java/CICFlowMeter kaynak koduyla **sıfır ortak kod paylaşan** bağımsız Python `dpkt` ayrıştırıcısı doğrudan ham `.pcap` dosyalarından ilgili akışın `[start_epoch_us, end_epoch_us]` aralığındaki ham L3/L4 paketlerini okuyarak 66 doğrulanabilir özelliği her iki çıkarıcı için bağımsız olarak (`x_ref_a`, `x_ref_b`) yeniden hesaplamıştır. Yalnızca `self_check_passed == True` geçen **`5.254`** çift (`346.764` özellik hücresi) `weekly_verified_errors.parquet` dosyasına yazılmıştır.

#### (b) `weekly_verified_errors.parquet` Sütun Şeması (`693.528` Satır, `16` Sütun)

| Sütun Adı | Veri Tipi | Açıklama |
| :--- | :--- | :--- |
| `pair_id` | `object (str)` | Gün içi benzersiz eşleşmiş akış çifti kimliği (`<day>` bazlı). |
| `feature` | `object (str)` | 66 doğrulanabilir kanonik özellikten biri (`contracts/feature_contract.yaml`). |
| `extractor` | `object (str)` | Uzun format çıkarıcı etiketi: `"extractor_a"` veya `"extractor_b"`. |
| `x` | `float64` | İlgili çıkarıcının (`extractor`) o `(pair_id, feature)` için ürettiği ham özellik değeri. |
| `x_ref` | `float64` | Bağımsız Python `dpkt` ayrıştırıcısının ham PCAP paketlerinden yeniden hesapladığı referans değer. |
| `abs_err` | `float64` | Mutlak sapma $|x - x_{\text{ref}}|$ (`NaN`/`±inf` varsa `NaN`). |
| `rel_err` | `float64` | Göreli sapma $|x - x_{\text{ref}}| / (|x_{\text{ref}}| + \varepsilon_j)$ (`contracts/feature_contract.yaml`). |
| `adjudication` | `object (str)` | Çift düzeyinde 5-yönlü hakemlik sonucu (`both_correct`, `a_error`, `b_error`, `both_error_agree`, `three_way_disagree`). |
| `is_error` | `bool` | Çıkarıcıya özgü ikili hata bayrağı: `extractor_a` için `adjudication == "a_error"`, `extractor_b` için `adjudication == "b_error"`. |
| `needs_review` | `bool` | Çözülemeyen uyuşmazlık bayrağı: `adjudication ∈ {"both_error_agree", "three_way_disagree"}`. |
| `usable_as_error_label` | `bool` | Kesin hata yer-gerçeği olarak kullanılabilirlik bayrağı (`not needs_review`). |
| `day` | `object (str)` | İş günü (`monday`..`friday`). |
| `weekly_pair_id` | `object (str)` | Haftalık benzersiz çift anahtarı (`<day>:<pair_id>`). |
| `weekly_split` | `object (str)` | Haftalık bölme (`train`, `val`, `test`; `ip2_val_partition.parquet` ile `val_select`/`val_calib` eklenir). |
| `sample_kind` | `string` | İP1 örnekleme tabakası: `"unbiased"` (tarafsız) veya `"error_enriched"` (hata-zenginleştirilmiş). |
| `pilot_inspected_session` | `bool` | Çarşamba pilotunda görülen oturum işareti (`test` bölümünde `%100` `False`). |

#### (c) `adjudication_A == adjudication_B` İfadesinin Tam Anlamı
`weekly_verified_errors.parquet` **uzun formatta (long format)** saklanır: her benzersiz `(weekly_pair_id, feature)` hücresi için biri `extractor == "extractor_a"`, diğeri `extractor == "extractor_b"` olmak üzere **iki satır** bulunur (`2 × 346.764 = 693.528` satır). `adjudicate.py` (satır 165–194) her iki satıra da çift düzeyindeki **aynı** 5-yönlü `adjudication` kararını yazarken, `x`, `x_ref`, `abs_err`, `rel_err` ve `is_error` sütunlarını ilgili çıkarıcıya özgü doldurur. Dolayısıyla `adjudication_A == adjudication_B` kontrolü, A ve B'nin değerlerinin eşit olduğu anlamına **gelmez**; aynı `(weekly_pair_id, feature)` çiftine ait iki uzun-format satırın tutarlı biçimde aynı hakemlik kararını taşıdığını doğrulayan **veri bütünlüğü değişmezidir**.

#### (d) Beş Hakemlik Kategorisinin Matematiksel Tanımı ve A/B Etiket Üretimi (`adjudicate.py`)
`contracts/feature_contract.yaml` içindeki sabit a priori toleranslarla $(\tau_{\text{abs},j}, \tau_{\text{rel},j})$ eşitlik testi ($\text{NaN}=\text{NaN}$, $+\infty=+\infty$, $-\infty=-\infty$; gözcü değerlerde tam eşitlik; sonlu değerlerde):
$$\operatorname{eq}_j(u, v) \iff |u - v| \le \max\!\Bigl(\tau_{\text{abs},j},\; \tau_{\text{rel},j}\cdot \max\bigl(|u|,\, |v|\bigr)\Bigr)$$
Her `(pair, feature)` hücresi için $a_{\text{ok}} = \operatorname{eq}_j(x_A, x_{\text{ref},A})$, $b_{\text{ok}} = \operatorname{eq}_j(x_B, x_{\text{ref},B})$ ve $ab_{\text{agree}} = \operatorname{eq}_j(x_A, x_B)$ hesaplanır:

| Kategori (`adjudication`) | Matematiksel Koşul | `is_error` (A) | `is_error` (B) | `needs_review` | `usable_as_error_label` |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **`both_correct`** | $a_{\text{ok}} \land b_{\text{ok}}$ | `False` | `False` | `False` | `True` |
| **`a_error`** | $\neg a_{\text{ok}} \land b_{\text{ok}}$ | **`True`** | `False` | `False` | `True` |
| **`b_error`** | $a_{\text{ok}} \land \neg b_{\text{ok}}$ | `False` | **`True`** | `False` | `True` |
| **`both_error_agree`** | $\neg a_{\text{ok}} \land \neg b_{\text{ok}} \land ab_{\text{agree}}$ | `False` | `False` | **`True`** | `False` |
| **`three_way_disagree`** | $\neg a_{\text{ok}} \land \neg b_{\text{ok}} \land \neg ab_{\text{agree}}$ | `False` | `False` | **`True`** | `False` |

*(Görüldüğü üzere `¬ab_agree` yani A/B uyuşmazlığı tek başına asla hata etiketi üretmez; kimin hatalı olduğuna yalnızca bağımsız `dpkt` referansları $x_{\text{ref},A}, x_{\text{ref},B}$ karar verir.)*

#### (e) Beş Hakemlik Kategorisinden Birer Anonim Gerçek Kayıt Örneği (`train` Bölmesinden, IP/Kimliksiz)

| Kategori (`adjudication`) | Anonim Çift (`day`, `split`, `sample_kind`) | Özellik | Extractor A (`x` / `x_ref` / `abs_err` / `is_error`) | Extractor B (`x` / `x_ref` / `abs_err` / `is_error`) | `needs_review` / `usable` |
| :--- | :--- | :--- | :--- | :--- | :---: |
| **`both_correct`** | `ANON_BOTH_OK` (`mon`, `train`, `enriched`) | `flow_duration` | `525.0` / `525.0` / `0.0` / `False` | `525.0` / `525.0` / `0.0` / `False` | `False` / `True` |
| **`a_error`** | `ANON_A_ERR` (`mon`, `train`, `enriched`) | `pkt_len_mean` | `57.6667` / `63.0` / `5.3333` / **`True`** | `63.0` / `63.0` / `0.0` / `False` | `False` / `True` |
| **`b_error`** | `ANON_B_ERR` (`mon`, `train`, `unbiased`) | `init_bwd_win_byts` | `42408.0` / `42408.0` / `0.0` / `False` | `332.0` / `42408.0` / `42076.0` / **`True`** | `False` / `True` |
| **`both_error_agree`** | `ANON_BOTH_ERR` (`mon`, `train`, `enriched`) | `fwd_act_data_pkts` | `0.0` / `1.0` / `1.0` / `False` | `0.0` / `1.0` / `1.0` / `False` | **`True`** / `False` |
| **`three_way_disagree`** | `ANON_3WAY` (`mon`, `train`, `unbiased`) | `init_fwd_win_byts` | `972.0` / `0.0` / `972.0` / `False` | `0.0` / `33285.0` / `33285.0` / `False` | **`True`** / `False` |

### 3.3 Özellik-Bazlı AUROC Etiket Tanımı ve Örneklem/Bootstrap İstatistik Protokolü

Her akış $i$ ve doğrulanabilir özellik $j \in V_{\text{ver}}$ için İP3 anomali (hata olasılığı) skoru $\hat{q}_{ij} = 1 - r_j(x_i) \in [0, 1]$ olarak tanımlanır.

1. **Gerçek Extractor A (`EXP-3B` — `unbiased` Birincil, `error_enriched` Ayrı Keşifsel):** Değerlendirilebilir hücre kümesi $\Omega_A = \{(i, j) : j \in V_{\text{ver}},\; \texttt{usable\_as\_error\_label}_{ij} = \text{True}\}$ üzerinde:
   $$y_{ij}^{(A)} = \begin{cases} 1 & \text{eğer } \text{adj}_{ij} = \texttt{a\_error} \\ 0 & \text{eğer } \text{adj}_{ij} \in \{\texttt{both\_correct},\; \texttt{b\_error}\} \end{cases}$$
   - **Örneklem Ayrımı (T1 ve T2'de Zorunlu):** Hem T1 (`val_select`) hem T2 (`test`) gerçek veri değerlendirmelerinde **birincil sonuç yalnızca `sample_kind == "unbiased"` örneklemi üzerinden** (`val_select`: `256` çift / `1.833` `a_error`; `test`: `706` çift / `4.910` `a_error`) hesaplanır. **`sample_kind == "error_enriched"` örneklemi** (`val_select`: `252` çift / `1.887` `a_error`; `test`: `200` çift / `1.424` `a_error`) **ayrı keşifsel sonuç** olarak raporlanır ve birincil tarafsız metrikle karıştırılmaz.
2. **Gerçek Extractor B (`EXP-3B` — Keşifsel Plan B):** Aynı `unbiased` / `error_enriched` ayrımıyla $\Omega_B = \Omega_A$ üzerinde $y_{ij}^{(B)} = \mathbb{I}(\text{adj}_{ij} = \texttt{b\_error})$.
3. **Sentetik Enjeksiyon (`EXP-3A` — Birincil 2209-A H2):** Karar 1 temiz uygun hücre kümesi $\Omega_{\text{syn}} = \{(i, j) : j \in V_{\text{ver}},\; \text{mask}_{ij} \notin \{\texttt{natural\_b\_error}, \texttt{needs\_review}\}\}$ üzerinde:
   $$y_{ij}^{(\text{syn})} = \mathbb{I}\!\Bigl((i, j) \in M_{\text{root}} \cup M_{\text{prop}} \;\land\; \Delta_{ij} > 0\Bigr)$$
4. **AUROC ve Kümeli Bootstrap Protokolü (66 Hücre ve Çoklu Senaryo Bağımlılığı Koruması):**
   $$\text{AUROC}(\Omega) = \frac{1}{|\Omega^+|\,|\Omega^-|} \sum_{(i,j)\in\Omega^+} \sum_{(i',j')\in\Omega^-} \Bigl[\mathbb{I}\!\bigl(\hat{q}_{ij} > \hat{q}_{i'j'}\bigr) + \tfrac{1}{2}\,\mathbb{I}\!\bigl(\hat{q}_{ij} = \hat{q}_{i'j'}\bigr)\Bigr]$$
   - **66 Özellik Hücresi Bağımsız Sayılmaz:** Aynı akış içindeki 66 özellik hücresi ve aynı oturumdaki (`weekly_group_id`) akışlar bağımlıdır; hücre-düzeyi i.i.d. bootstrap veya DeLong varyansı kullanılmaz.
   - **Akış/Oturum Bazlı Çoklu-Senaryo Kümeli Bootstrap:** Her bootstrap yinelemesinde $b \in \{1,\dots,B\}$ (`T1: B=2.000`, `T2: B=10.000`) değerlendirme kümesindeki benzersiz temel oturumlar $g \in \mathcal{G}_{\text{eval}}$ (`weekly_group_id`) yerine koyarak çekilir ve her oturum $m_g^{(b)} \in \{0, 1, 2, \dots\}$ çoğulluk ağırlığı alır. O oturuma ait **tüm akışlar, 66 özellik hücresinin tamamı ve sentetik enjeksiyonlarda aynı temel akıştan türeyen TÜM senaryolar (`96` veya `960` senaryo) aynı bootstrap kümesinde tutulur ve aynı $m_g^{(b)}$ ağırlığıyla eşleştirilmiş olarak yeniden örneklenir.** Böylece ne 66 hücrenin iç-akış korelasyonu ne de aynı akışın çoklu senaryolardaki kopyaları güven aralıklarını yapay daraltabilir.
   - **Kesin Ayrıştırma Kuralı:** Sentetik enjeksiyon AUROC'u ($\Omega_{\text{syn}}$), gerçek Extractor A (`unbiased` birincil / `error_enriched` keşifsel) ve Extractor B (Plan B) **kesinlikle tek bir AUROC altında birleştirilmez**.

---

## 4. Altı Bileşenin Matematiksel Yöntemleri, Girdi/Çıktı ve Test Yaklaşımı

### 4.1 Bileşen 1 — 48 Deterministik Tutarlılık Kuralının Tam Kataloğu (`contracts/consistency_rules.yaml`)

> **Eşik Sızıntısı Yasağı:** Aşağıdaki 48 kuralın tamamı RFC standartlarından, CICFlowMeter V4 kaynak kodundan, `contracts/feature_contract.yaml` (`v1.0.0`) sözleşmesinden ve `train`-only (`1.260.508` satır) doğrulamasından türetilmiştir. **Hiçbir kural eşiği veya toleransı `test` verisinden öğrenilmez.**

| ID | Matematiksel İfade | İlgili Özellikler | Protokol Koşulu | Tolerans | Hata Türü | İstisnalar / Önkoşullar | Doğrulama Kaynağı |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `R01` | $\operatorname{fin}(x) \land x \ge 0$ | `flow_duration` | Tümü | `0.0` | `E3, E6` | Doğal E6 negatif süre (`31` akış) bilinçli yakalanır | `feature_contract.yaml` + CICFlowMeter V4 |
| `R02` | $\operatorname{fin}(x) \land x \ge 1 \land |x-\text{round}(x)|\le \tau$ | `tot_fwd_pkts` | Tümü | `1e-6` | `E1, E3, E5` | Yok (her akış $\ge 1$ ileri paketle başlar) | `feature_contract.yaml` + CICFlowMeter V4 |
| `R03` | $\operatorname{fin}(x) \land x \ge 0 \land |x-\text{round}(x)|\le \tau$ | `tot_bwd_pkts` | Tümü | `1e-6` | `E1, E3, E5` | Tek yönlü akışlarda `0` geçerli | `feature_contract.yaml` + CICFlowMeter V4 |
| `R04` | $\operatorname{fin}(x) \land x \ge 0$ | `totlen_fwd_pkts`, `totlen_bwd_pkts` | Tümü | `0.0` | `E3, E5` | Sıfır yüklü (SYN/ACK) akışlarda `0` geçerli | `feature_contract.yaml` + RFC 791/793 |
| `R05` | $\forall j \in \text{length\_stats}: \operatorname{fin}(x_j) \land x_j \ge 0$ | Tüm `length_stats` (`16`) | Tümü | `0.0` | `E3, E5` | Yok | `feature_contract.yaml` + Uzunluk/varyans tanımı |
| `R06` | $\forall j \in \text{flags}: \operatorname{fin}(x_j) \land x_j \ge 0 \land |x_j-\text{round}(x_j)|\le\tau$ | Tüm `flags` (`12`) | Tümü | `1e-6` | `E1, E3, E5` | Yok | `feature_contract.yaml` + RFC 793 |
| `R07` | $\forall j \in \text{rates}: \operatorname{fin}(x_j) \land x_j \ge 0$ | `flow_byts_s`, `flow_pkts_s`, `fwd_pkts_s`, `bwd_pkts_s` | Tümü | `0.0` | `E3, E6` | `flow_duration == 0` IEEE-754 `inf/NaN` artefaktı bilinçli yakalanır | `feature_contract.yaml` (`preserve_nonfinite_for_e3`) |
| `R08` | $\forall j \in \text{IAT}\cup\text{active\_idle}: \operatorname{fin}(x_j) \land x_j \ge 0$ | `14` IAT + `8` `active_idle` | Tümü | `0.0` | `E3, E6` | Doğal E6 `flow_iat_min < 0` (`2.922` akış) bilinçli yakalanır | `feature_contract.yaml` + Engelen vd. (2021) |
| `R09` | $\operatorname{fin}(x) \land x \ge 0 \land |x-\text{round}(x)|\le\tau$ | `fwd_header_len`, `bwd_header_len`, `fwd_seg_size_min` | Tümü | `1e-6` | `E3, E5` | `tot_bwd_pkts == 0 \Rightarrow bwd_header_len == 0` | `feature_contract.yaml` + RFC 793/768 |
| `R10` | $x_{\text{fwd\_urg}}=0 \land x_{\text{bwd\_urg}}=0 \land x_{\text{urg\_cnt}}=0$ | `fwd_urg_flags`, `bwd_urg_flags`, `urg_flag_cnt` | Tümü | `0.0` | `E3, E5` | `D-IP3-1`: `train`'de `%100` sabit `0`; dış kümede (İP6) yeniden kontrol | `D-IP3-1` + `train`-only tarama (`0 / 1.260.508`) |
| `R11` | $\text{min} \le \text{mean}+\tau \land \text{mean} \le \text{max}+\tau$ | `fwd_pkt_len_{min,mean,max}` | Tümü | $\max(10^{-5}, 10^{-5}\text{max})$ | `E1, E3, E5` | Yok | Sıra istatistiği aksiyomu + `train` 0-FP |
| `R12` | $\text{min} \le \text{mean}+\tau \land \text{mean} \le \text{max}+\tau$ | `bwd_pkt_len_{min,mean,max}` | Tümü | $\max(10^{-5}, 10^{-5}\text{max})$ | `E1, E3, E5` | `tot_bwd_pkts == 0` iken üçü de `0` | Sıra istatistiği aksiyomu + `train` 0-FP |
| `R13` | $\text{min} \le \text{mean}+\tau \land \text{mean} \le \text{max}+\tau$ | `pkt_len_{min,mean,max}` | Tümü | $\max(10^{-5}, 10^{-5}\text{max})$ | `E1, E3, E5, Gerçek A` | Yok | Sıra istatistiği aksiyomu + `train` 0-FP |
| `R14` | $\text{min} \le \text{mean}+\tau \land \text{mean} \le \text{max}+\tau$ | `flow_iat_{min,mean,max}` | Tümü | $\max(1.0, 10^{-5}\text{max})$ | `E3, E4, E5` | Tek paketli akışta hepsi `0` | Sıra istatistiği aksiyomu + `feature_contract.yaml` |
| `R15` | $\text{min} \le \text{mean}+\tau \land \text{mean} \le \text{max}+\tau$ | `fwd_iat_{min,mean,max}` | Tümü | $\max(1.0, 10^{-5}\text{max})$ | `E1, E3, E4, E5` | `tot_fwd_pkts <= 1` iken hepsi `0` | Sıra istatistiği aksiyomu + `feature_contract.yaml` |
| `R16` | $\text{min} \le \text{mean}+\tau \land \text{mean} \le \text{max}+\tau$ | `bwd_iat_{min,mean,max}` | Tümü | $\max(1.0, 10^{-5}\text{max})$ | `E1, E3, E4, E5` | `tot_bwd_pkts <= 1` iken hepsi `0` | Sıra istatistiği aksiyomu + `feature_contract.yaml` |
| `R17` | $\text{min} \le \text{mean}+\tau \land \text{mean} \le \text{max}+\tau$ | `active_{min,mean,max}` | Tümü | $\max(1.0, 10^{-5}\text{max})$ | `E3, E4, E5` | Aktif blok yoksa hepsi `0` | Sıra istatistiği aksiyomu + `train` 0-FP |
| `R18` | $\text{min} \le \text{mean}+\tau \land \text{mean} \le \text{max}+\tau$ | `idle_{min,mean,max}` | Tümü | $\max(1.0, 10^{-5}\text{max})$ | `E3, E4, E5, Gerçek A` | Boşta blok yoksa hepsi `0` | Sıra istatistiği aksiyomu + `train` 0-FP |
| `R19` | $|\text{pkt\_len\_var} - \text{pkt\_len\_std}^2| \le \tau$ | `pkt_len_var`, `pkt_len_std` | Tümü | $\max(10^{-4}, 10^{-4}\text{var})$ | `E3, E5` | Yok | Varyans tanımı + `train` 0-FP |
| `R20` | $\text{max}-\text{min}\le 10^{-6} \Rightarrow \text{std}\le 10^{-6}$ (fwd/bwd/all) | `{fwd_,bwd_,}pkt_len_{min,max,std}` | Tümü | `1e-6` | `E1, E5` | Sabit uzunluklu akışlar | Popoviciu eşitsizliği + `train` 0-FP |
| `R21` | $\text{max}-\text{min}\le 1.0 \Rightarrow \text{std}\le 1.0$ (IAT & active/idle) | `{flow,fwd,bwd}_iat_*`, `{active,idle}_*` | Tümü | `1.0 us` | `E1, E4, E5` | `<= 2` paketli akışta `std == 0` | Popoviciu eşitsizliği + `feature_contract.yaml` |
| `R22` | `bwd>0` $\Rightarrow$ $\text{min}\le\min(f,b)\land \text{max}\ge\max(f,b)$; `bwd==0` $\Rightarrow$ $\text{all}=\text{fwd}$ | `pkt_len_{min,max}`, `{fwd,bwd}_pkt_len_{min,max}`, `tot_bwd_pkts` | Tümü | `1e-6` | `E1, E5` | `tot_bwd_pkts == 0` tek-yön dalı | Ekstremum birleşim aksiyomu + `train` 0-FP |
| `R23` | $|\text{fwd\_pkt\_len\_mean} - \frac{\text{totlen\_fwd}}{\text{tot\_fwd}}| \le \tau$ | `fwd_pkt_len_mean`, `totlen_fwd_pkts`, `tot_fwd_pkts` | Tümü | $\max(10^{-4}, 10^{-4}|\text{ref}|)$ | `E1, E5` | `tot_fwd_pkts <= 0` ise `R02` devrede | CICFlowMeter V4 + `train` 0-FP |
| `R24` | `bwd>0` $\Rightarrow |\text{bwd\_mean} - \frac{\text{totlen\_bwd}}{\text{tot\_bwd}}| \le \tau$; `bwd==0` $\Rightarrow 0$ | `bwd_pkt_len_mean`, `totlen_bwd_pkts`, `tot_bwd_pkts` | Tümü | $\max(10^{-4}, 10^{-4}|\text{ref}|)$ | `E1, E5` | `tot_bwd_pkts == 0` dalı | CICFlowMeter V4 + `train` 0-FP |
| `R25` | $|\text{fwd\_seg\_size\_avg} - \text{fwd\_pkt\_len\_mean}| \le \tau$ | `fwd_seg_size_avg`, `fwd_pkt_len_mean` | Tümü | $\max(10^{-4}, 10^{-4}|\text{ref}|)$ | `E1, E5` | Yok | CICFlowMeter V4 (`getAvgFwdSegmentSize`) + `train` 0-FP |
| `R26` | $|\text{bwd\_seg\_size\_avg} - \text{bwd\_pkt\_len\_mean}| \le \tau$ | `bwd_seg_size_avg`, `bwd_pkt_len_mean` | Tümü | $\max(10^{-4}, 10^{-4}|\text{ref}|)$ | `E1, E5` | Yok | CICFlowMeter V4 (`getAvgBwdSegmentSize`) + `train` 0-FP |
| `R27` | $|\text{pkt\_len\_mean} - \frac{\text{totlen\_f}+\text{totlen\_b}}{\text{tot\_f}+\text{tot\_b}}| \le \tau$ | `pkt_len_mean`, `totlen_{fwd,bwd}_pkts`, `tot_{fwd,bwd}_pkts` | Tümü | $\max(10^{-4}, 10^{-4}|\text{ref}|)$ | `E1, E5, Gerçek A` | `tot_f + tot_b <= 0` ise `R02` devrede | Engelen vd. (2021) PR #1 + `train` 0-FP |
| `R28` | $|\text{pkt\_size\_avg} - \text{pkt\_len\_mean}| \le \tau$ | `pkt_size_avg`, `pkt_len_mean` | Tümü | $\max(10^{-4}, 10^{-4}|\text{ref}|)$ | `E1, E5, Gerçek A` | Yok (Extractor A `n+1` bölen hatasını yakalar) | Engelen vd. (2021) + `train` 0-FP |
| `R29` | $\text{dur}>0 \Rightarrow |\text{flow\_byts\_s} - \frac{\text{totlen\_f}+\text{totlen\_b}}{\text{dur}/10^6}| \le \tau$ | `flow_byts_s`, `totlen_{fwd,bwd}_pkts`, `flow_duration` | Tümü | $\max(10^{-3}, 10^{-4}|\text{ref}|)$ | `E3, E4 (raw/single), E5` | `flow_duration <= 0` ise atlanır (`R01/R07`) | `feature_contract.yaml` + `train` 0-FP |
| `R30` | $\text{dur}>0 \Rightarrow |\text{flow\_pkts\_s} - \frac{\text{tot\_f}+\text{tot\_b}}{\text{dur}/10^6}| \le \tau$ | `flow_pkts_s`, `tot_{fwd,bwd}_pkts`, `flow_duration` | Tümü | $\max(10^{-3}, 10^{-4}|\text{ref}|)$ | `E1, E3, E4 (raw/single), E5` | `flow_duration <= 0` ise atlanır | `feature_contract.yaml` + `train` 0-FP |
| `R31` | $\text{dur}>0 \Rightarrow |\text{fwd\_pkts\_s}-\frac{\text{tot\_f}}{\text{dur}/10^6}|\le\tau \land |\text{bwd\_pkts\_s}-\frac{\text{tot\_b}}{\text{dur}/10^6}|\le\tau$ | `{fwd,bwd}_pkts_s`, `tot_{fwd,bwd}_pkts`, `flow_duration` | Tümü | $\max(10^{-3}, 10^{-4}|\text{ref}|)$ | `E1, E3, E4 (raw/single), E5` | `flow_duration <= 0` ise atlanır | `feature_contract.yaml` + `train` 0-FP |
| `R32` | $|\text{flow\_pkts\_s} - (\text{fwd\_pkts\_s}+\text{bwd\_pkts\_s})| \le \tau$ | `flow_pkts_s`, `fwd_pkts_s`, `bwd_pkts_s` | Tümü | $\max(10^{-3}, 10^{-4}|\text{ref}|)$ | `E3, E4 (raw), E5` | Sonlu olmayan hızlarda `R07` devrede | Doğrusallık özdeşliği + `train` 0-FP |
| `R33` | $\text{tot\_f}>0 \Rightarrow |\text{down\_up\_ratio} - \frac{\text{tot\_b}}{\text{tot\_f}}| \le \tau$ | `down_up_ratio`, `tot_bwd_pkts`, `tot_fwd_pkts` | Tümü | $\max(10^{-4}, 10^{-4}|\text{ref}|)$ | `E1, E5, Gerçek A` | **`D-IP3-5` bayraklı:** Gerçek A'da aktif; sentetik `EXP-3A`'da **kapalı = birincil**, açık = duyarlılık (`propagation.py` satır 70 `floor` farkı) | Engelen vd. (2021) PR #2 + `train` `0 / 1.260.508` |
| `R34` | $\text{fwd\_iat\_tot} \le \text{flow\_duration} + 1.0$ | `fwd_iat_tot`, `flow_duration` | Tümü | `1.0 us` | `E1, E3, E4 (raw), E5` | `flow_duration < 0` ise `R01` devrede | Alt-aralık aksiyomu + `train` 0-FP |
| `R35` | $\text{bwd\_iat\_tot} \le \text{flow\_duration} + 1.0$ | `bwd_iat_tot`, `flow_duration` | Tümü | `1.0 us` | `E1, E3, E4 (raw), E5` | `tot_bwd_pkts <= 1` iken `bwd_iat_tot == 0` | Alt-aralık aksiyomu + `train` 0-FP |
| `R36` | $\text{flow\_iat\_max} \le \text{flow\_duration} + 1.0$ | `flow_iat_max`, `flow_duration` | Tümü | `1.0 us` | `E3, E4 (raw), E5` | `flow_duration < 0` ise `R01` devrede | Maks fark $\le$ toplam süre + `train` 0-FP |
| `R37` | $\text{idle\_max} \le \text{dur}+1.0 \land \text{active\_max} \le \text{dur}+1.0$ | `idle_max`, `active_max`, `flow_duration` | Tümü | `1.0 us` | `E3, E4 (raw), E5, Gerçek A` | Extractor A epoch-ts `idle_*` hatasını yakalar | Engelen vd. (2021) PR #3 + `train` 0-FP |
| `R38` | `tot_f<=1` $\Rightarrow \text{fwd\_iat}_*=0$; `tot_f>=2` $\Rightarrow |\text{mean}-\frac{\text{tot}}{\text{tot\_f}-1}|\le\tau$ | `tot_fwd_pkts`, `fwd_iat_{tot,mean,std,max,min}` | Tümü | $\max(1.0, 10^{-4}|\text{ref}|)$ | `E1, E4 (raw), E5` | İki dal (`<=1` ve `>=2`) ayrı işlenir | CICFlowMeter V4 + `feature_contract.yaml` |
| `R39` | `tot_b<=1` $\Rightarrow \text{bwd\_iat}_*=0$; `tot_b>=2` $\Rightarrow |\text{mean}-\frac{\text{tot}}{\text{tot\_b}-1}|\le\tau$ | `tot_bwd_pkts`, `bwd_iat_{tot,mean,std,max,min}` | Tümü | $\max(1.0, 10^{-4}|\text{ref}|)$ | `E1, E4 (raw), E5` | İki dal (`<=1` ve `>=2`) ayrı işlenir | CICFlowMeter V4 + `feature_contract.yaml` |
| `R40` | $\sum_{j \in \text{flags}} |x_j| = 0$ | Tüm `flags` (`12`), `protocol` | `UDP (17)` | `0.0` | `E3, E5` | Yalnızca `protocol == 17` | RFC 768 + `train` 0-FP |
| `R41` | $\text{init\_fwd\_win\_byts}=0 \land \text{init\_bwd\_win\_byts}=0$ | `init_fwd_win_byts`, `init_bwd_win_byts`, `protocol` | `UDP (17)` | `0.0` | `E3, E5` | Yalnızca `protocol == 17` (`train`'de `%100` `0.0`) | RFC 768 + CICFlowMeter `bdd9644` + `train` `0 / 24.803` |
| `R42` | $0 \le \text{init\_fwd\_win} \le 65535 \land 0 \le \text{init\_bwd\_win} \le 65535$ | `init_fwd_win_byts`, `init_bwd_win_byts`, `protocol`, `tot_bwd_pkts` | `TCP (6)` | `0.0` | `E3 (low -1), E5` | `init_fwd_win == -1` her TCP'de ihlal; `init_bwd_win == -1` yalnızca `tot_bwd_pkts > 0` için ihlal (`tot_bwd_pkts == 0` ise `0` veya `-1` istisna — `known_extractor_issues.md`) | RFC 793 (16-bit pencere) + `known_extractor_issues.md` + `train` 0-FP |
| `R43` | $\text{fwd\_header\_len} \ge \text{tot\_fwd\_pkts} \cdot \text{fwd\_seg\_size\_min}$ | `fwd_header_len`, `tot_fwd_pkts`, `fwd_seg_size_min` | Tümü | `0.0` | `E1, E5` | Yok | Minimum toplam eşitsizliği + `train` 0-FP |
| `R44` | $\text{fwd\_hdr} \ge 20\cdot\text{tot\_f} \land \text{bwd\_hdr} \ge 20\cdot\text{tot\_b}$ | `{fwd,bwd}_header_len`, `tot_{fwd,bwd}_pkts`, `protocol` | `TCP (6)` | `0.0` | `E1, E3, E5` | Yalnızca `protocol == 6`; `tot_b == 0 \Rightarrow bwd_hdr >= 0` | RFC 793 (min TCP başlığı `20 B`) + `train` 0-FP |
| `R45` | $\text{fwd\_hdr} = 8\cdot\text{tot\_f} \land \text{bwd\_hdr} = 8\cdot\text{tot\_b}$ | `{fwd,bwd}_header_len`, `tot_{fwd,bwd}_pkts`, `protocol` | `UDP (17)` | `0.0` | `E1, E3, E5` | Yalnızca `protocol == 17` | RFC 768 (sabit UDP başlığı `8 B`) + `train` 0-FP |
| `R46` | $\text{fwd\_psh}+\text{bwd\_psh}\le\text{psh\_cnt} \land \max(\text{bayrak})\le\text{tot\_p} \land \text{fwd\_act\_data}\le\text{tot\_f}$ | `9` aktif bayrak, `fwd_act_data_pkts`, `tot_{fwd,bwd}_pkts` | `TCP (6)` (üst sınır: Tümü) | `0.0` | `E1, E5, Gerçek A` | Extractor A `fwd/bwd_psh_flags` mantık hatasını yakalar | RFC 793 + Engelen vd. (2021) + `train` 0-FP |
| `R47` | $\text{tot\_f}+\text{tot\_b} \ge 2 \Rightarrow \neg(0 < \text{flow\_duration} < 1.0)$ | `flow_duration`, `tot_{fwd,bwd}_pkts` | Tümü | `0.0` | `E4 (medium/high, physically_consistent)` | `flow_duration == 0` (eşzamanlı yakalama) geçerli; kesirli `(0, 1) us` fiziksel imkânsız | PCAP tam-mikrosaniye çözünürlüğü + `feature_contract.yaml` |
| `R48` | $\text{flow\_byts\_s}\le 1.25\times 10^{10} \land \max(\text{pkt\_len\_max}, \text{fwd/bwd\_max})\le 65535$ | `flow_byts_s`, `{,fwd_,bwd_}pkt_len_max` | Tümü | `0.0` | `E4 (physically_consistent), E5 (high)` | Sonlu olmayan hızda `R07` devrede; 100 Gbps & IPv4 65.535 B üst sınırı | RFC 791 (16-bit IPv4 uzunluk) + fiziksel hat sınırı |

- **Kademeli İhlal Şiddeti ve Özellik Şüphe Skoru:**
  $$v_k(x) = \begin{cases} 0 & d_k(x) \le \tau_k \\ \min\!\left(1,\; \frac{\log(1 + d_k(x) - \tau_k)}{\log(1 + \kappa_k)}\right) & d_k(x) > \tau_k \end{cases}, \qquad q_j^{\text{rule}}(x) = 1 - \prod_{k \in K(j)} \bigl(1 - w_{kj}\, v_k(x)\bigr)$$
  Tek-özellik kurallarında $w_{kj} = 1$, $m$-özellikli denklem kurallarında $w_{kj} = 1/\sqrt{m}$ alınır; $n_j^{\text{rule}}(x) = \sum_{k \in K(j)} \mathbb{I}(v_k(x) > 0)$.

---

### 4.2 Bileşen 2 — Koşullu Tahmin Modelleri ($\hat{g}_j, \hat{\sigma}_j$ ve Klik-T Çapraz-Grup Tamamlayıcı)

- **Tam-$x_{-j}$ (`63` Aktif Hedef):** Her $j \in V_{\text{active}}$ için GBDT girdi matrisi $X_{\text{full}}(j) = (V_{\text{active}} \setminus \{j\}) \cup \{\text{protocol}\}$ (**`63` etkin tahmin edici**; `j ∉ X_full(j)` ve **`V_urg ∩ X_full(j) = ∅`** otomatik testli!).
- **Çapraz-Grup (`27` Klik-T Hedefi, `D-IP3-2`):** Sözleşme uzayı $P_{\text{cross,schema}}$ = `40` sütun (`3` URG şemada/`R10`'da korunur); GBDT girdi matrisi $X_{\text{cross}} = (V_{\text{active}} \setminus \mathcal{C}_T) \cup \{\text{protocol}\}$ (**`37` etkin tahmin edici**; $\mathcal{C}_T \cap X_{\text{cross}} = \emptyset$ ve **`V_urg ∩ X_cross = ∅`** otomatik testli!).
- **Hedef Dönüşümü (`train`-only):** $T_j(y) = \operatorname{sign}(y)\,\log(1 + |y|/\lambda_j)$, $\lambda_j = \max(1.0,\; \text{median}_{train}(|y_j|_{y_j \neq 0}))$.
- **3-Katlı Oturum-Ayrık OOF Eğitim + Karar 1 Maskelemesi:**
  1. `train` (`1.260.508`) üzerinden `weekly_group_id` katmanlı `250.000` satırlık deterministik havuz (`seed=42`, 5 gün ve 3 protokol korunur).
  2. Hedef `(weekly_pair_id, j)` `natural_b_error`, `needs_review` veya sonlu-olmayan ise satır düşürülür; tahmin edici `(weekly_pair_id, k)` hatalı/belirsiz/`±inf` ise yalnızca o hücre `NaN` maskelenir.
  3. `GroupKFold(n_splits=3)` (`groups = weekly_group_id`) ile 3 katlı OOF ortalama modelleri $\hat{g}_j^{(-k)}$ (`XGBRegressor(tree_method="hist", objective="reg:absoluteerror")`) ve tarafsız OOF artıkları $e_{ij}^{\text{OOF}} = |T_j(y_{ij}) - \hat{g}_j^{(-k)}(x_{i,-j})|$ üzerinde ölçek modeli $\hat{\sigma}_j(x_{-j}) = \max(\tilde{\sigma}_j(x_{-j}), \varepsilon_j)$ (`objective="reg:pseudohubererror"`) eğitilir; $\varepsilon_j = \max(10^{-4},\; 0.05\cdot\text{IQR}_{train}(T_j(y_j)))$.
  4. Normal ve çapraz-grup modelleri birebir aynı `train` alt-örneklemi, katları, maskeleri ve hiperparametreleriyle eğitilerek adil karşılaştırılır (`D-IP3-2`).

---

### 4.3 Bileşen 3 — Normalize Artık ve Konformal Kalibrasyon (`C0`, `C1`, ve Keşifsel `C2`, `D-IP3-3`)

#### (a) Normalize Uyumsuzluk Skoru (Denklem 2)
$$s_j(x) = \begin{cases} \dfrac{\bigl|T_j(x_j) - \hat{g}_j(x_{-j})\bigr|}{\hat{\sigma}_j(x_{-j}) + \varepsilon_j} & x_j \text{ sonlu ise} \\[8pt] +\infty & x_j \in \{\text{NaN}, \pm\infty\} \end{cases}$$

#### (b) Yöntemlerin Teorik Sınıflandırması ve Matematiksel Tanımları

| Kod | Yöntem | Teorik Statü | Geçerlilik Varsayımı |
| :--- | :--- | :--- | :--- |
| **`C0`** | **Marjinal Bölünmüş Konformal** (2209-A Denklem 3) | **Teorik Referans Yöntem** | Değişebilirlik (exchangeability) altında sonlu-örnek marjinal kapsama $\ge 1-\alpha$. |
| **`C1`** | **Protokol-Mondrian Konformal** (`n_min_group = 500`) | **Grup-Koşullu Konformal Referans** | Her protokol grubu $g \in \{\text{TCP}, \text{UDP}, \text{Other}\}$ içinde değişebilirlik altında grup-koşullu kapsama $\ge 1-\alpha$ (`n_g < 500` ise `C0`'a loglu geri-düşüş). |
| **`C2`** | **Üst-Sınırlı Gün-Dengeli Ağırlıklı (`w_cap`)** | **Keşifsel / Sezgisel Kayma Azaltma Yöntemi (Teorik Garantisi YOK)** | Tibshirani vd. (2019) varsayımları karşılanmadığı için **garantili konformal yöntem olarak sunulmaz**; yalnızca `val_calib` Perşembe yoğunlaşmasını azaltan ampirik bir sezgisel alternatif olarak incelenir. |

#### (c) `C2` Ağırlıklı Yöntemin Matematiksel Gerekçesi, Hedef Dağılım İlişkisi ve Teorik Sınırları
Tibshirani vd. (2019) ağırlıklı konformal tahmininin sonlu-örnek kapsama garantisi ($\mathbb{P}(Y_{n+1} \in \hat{C}(X_{n+1})) \ge 1 - \alpha$) şu üç koşulun **aynı anda** sağlanmasını gerektirir:
1. Koşullu dağılım değişmezliği (pure covariate shift): $P_{\text{test}}(X_j \mid X_{-j}) = P_{\text{cal}}(X_j \mid X_{-j})$.
2. Ağırlıkların gerçek hedef/kalibrasyon Radon–Nikodym yoğunluk oranına eşit olması: $w^*(x) = \dfrac{dP_{\text{test}}(x)}{dP_{\text{cal}}(x)}$.
3. Çıkarım anında test noktasının gerçek ağırlığı $w^*(X_{\text{test}})$'in bilinmesi.

**SEZGİ veri mimarisinde bu üç koşul neden sağlanmaz?**
- Mühürlü `test` kümesi (`%81,6` Cuma) bilinmediği ve `test` verisine bakılması yasak olduğu için $P_{\text{test}}(x)$ ve $P_{\text{test}}(\text{day})$ **bilinmemektedir**.
- Bu nedenle `C2`, bilinmeyen $P_{\text{test}}$ yerine yalnızca kalibrasyon günlerini eşitleyen bir **vekil hedef dağılım (surrogate uniform-day target)** $\tilde{P}_{\text{surr}}(\text{day}) = \frac{1}{D}$ üzerinden kalibrasyon ağırlığı tanımlar ve varyans patlamasını önlemek için $w_{\text{cap}}$ ile üstten sınırlar:
  $$w_i^{\text{ideal}} = \frac{\tilde{P}_{\text{surr}}(\text{day}_i)}{P_{\text{cal}}(\text{day}_i)} \propto \frac{1}{n_{\text{day}(i)}}, \qquad w_i(w_{\text{cap}}) = \min\!\left(\frac{n_{\max\_\text{day}}}{n_{\text{day}(i)}},\; w_{\text{cap}}\right)$$
- Üç teorik sapma açıkça belgelenir: (i) $\tilde{P}_{\text{surr}} \neq P_{\text{test}}$, (ii) $w_{\text{cap}}$ kırpması `Salı` günü (`698` satır) üzerinde yoğunluk oranını değiştirir, (iii) test anında $w^*(X_{\text{test}})$ yerine muhafazakâr $w_{\max, g}$ kullanılır ve günler arası farklı saldırı aileleri koşullu dağılım kayması ($P_{\text{test}}(X_j \mid X_{-j}) \neq P_{\text{cal}}(X_j \mid X_{-j})$) yaratabilir.
- **Sonuç:** `C2`, kesinlikle **"keşifsel ağırlıklı konformal sezgisel yöntemi"** olarak etiketlenir; teorik garanti iddiası **yalnızca** değişebilirlik varsayımı altında `C0` ve protokol-içi değişebilirlik altında `C1` için geçerlidir (ve bu varsayımların da zamansal bölmede ampirik olarak test edildiği vurgulanır).

#### (d) `w_cap` Duyarlılık Analizi, `val_calib` Gerçek Protokol × Gün Dağılımı ve ESS Tablosu (`N = 210.135`)
`val_calib` içindeki doğrudan ölçülmüş gün × protokol dağılımı (test verisine hiç dokunulmadan):
- **`TCP (6)`:** `151.436` (`Per: 105.284`, `Cum: 25.649`, `Çar: 19.805`, `Sal: 698`).
- **`UDP (17)`:** `58.554` (`Per: 54.875`, `Çar: 3.679`, **`Cum: 0`**, **`Sal: 0`** — `val_calib`'de Cuma UDP desteği sıfırdır; bu da `C2`'nin neden teorik garantili değil **keşifsel** sınıflandırılması gerektiğinin ek ampirik kanıtıdır!).
- **`Other (0)`:** **`145`** (`Per: 129`, `Çar: 16`, `Cum: 0`, `Sal: 0` — `n = 145 < n_min_group = 500` ve `ESS = 64,9 < 300` olduğundan hem `C1` hem `C2` deterministik olarak loglu global geri-düşüş yapar!).

| `w_cap` | Ağırlıklar `(Per / Cum / Çar / Sal)` | Genel `ESS` (`%N`) | `TCP (6)` `ESS` (`n=151.436`) | `UDP (17)` `ESS` (`n=58.554`) | `Other (0)` `ESS` (`n=145`, Fallback!) | Yorum |
| :---: | :---: | ---: | ---: | ---: | ---: | :--- |
| `1.0` (`C0`) | `1,00 / 1,00 / 1,00 / 1,00` | `210.135` (`%100,0`) | `151.436` | `58.554` | `145,0` *(<500 → C0)* | Ağırlıksız referans (`Per %76,3`) |
| `2.0` | `1,00 / 2,00 / 2,00 / 2,00` | `187.921` (`%89,4`) | `134.674` | `55.653` | `134,3` *(<300 → Fallback)* | Hafif düzeltme (`Per %61,7`) |
| `5.0` | `1,00 / 5,00 / 5,00 / 5,00` | `119.242` (`%56,8`) | `89.689` | `36.558` | `82,6` *(<300 → Fallback)* | Orta düzeltme |
| **`10.0` (Varsayılan)** | `1,00 / 6,25 / 6,82 / 10,00` | **`102.359` (`%48,7`)** | **`79.197`** | **`28.292`** | `64,9` *(<300 → Fallback)* | **3 ana günde tam denge (`%32,9` her biri)** |
| `20.0` | `1,00 / 6,25 / 6,82 / 20,00` | `96.609` (`%46,0`) | `74.498` | `28.292` | `64,9` *(<300 → Fallback)* | Azalan getiri |
| `∞` (Sınırsız) | `1,00 / 6,25 / 6,82 / 229,64` | **`10.523` (`%5,0`)** | **`8.102`** | `28.292` | `64,9` *(<300 → Fallback)* | **698 Salı satırı TCP ESS'sini ~10× çökertir!** |

- **Zorunlu Duyarlılık & Grup Denetimi:** T1 aşamasında `val_select` üzerinde $w_{\text{cap}} \in \{2, 5, 10, 20, \infty\}$ grid'i çalıştırılarak her `w_cap` ve her protokol grubu (`TCP`, `UDP`, `Other`) için ham örnek sayısı $n_{j,g}$, ağırlık özetleri (`min, median, p95, max`), $\text{ESS}_{j,g}$, `ess_min_group = 300` geri-düşüş durumu ve `val_select` kapsama profili `reports/ip3/ip3_conformal_calibration_audit.csv` dosyasına yazılır. `C1` için `n_min_group = 500` ($p$-değeri çözünürlüğü $\le 0.002$) şartı ve geri-düşüş bayrağı aynı tabloda raporlanır.

---

### 4.4 Bileşen 4 & 5 — 66-Düğümlü Bağımlılık DAG'ı ve Ağırlıklı Greedy Set Cover

- **DAG ($G = (V, E)$):** `66` doğrulanabilir düğüm, İP2 `PHYSICAL_DEPENDENCIES` (5 kök) üst-kümesi olan tam CICFlowMeter deterministik kenarları, Kahn topolojik sıralamasıyla 0 çevrim doğrulaması, ön-hesaplı erişilebilirlik kümeleri $R_{\text{det}}(u) = \{u\} \cup \text{Descendants}_G(u)$ (`networkx` gerekmez).
- **Anomali Ağırlığı ve Açgözlü Küme Kapsama:**
  $$a_j(x) = \max\!\Bigl(q_j^{\text{rule}}(x),\; \mathbb{I}\!\bigl(p_j^{\text{eff}}(x) < \alpha_{\text{rc}}\bigr)\cdot \bigl(1 - p_j^{\text{eff}}(x)\bigr)\Bigr), \qquad \text{Gain}(u \mid U_{t-1}) = \frac{\sum_{v \in R_{\text{det}}(u) \cap U_{t-1}} a_v(x)}{\bigl(1 + \beta |R_{\text{det}}(u) \setminus A(x)|\bigr)\bigl(1 + \gamma\,\text{in\_deg}(u)\bigr)}$$
  $(\alpha_{\text{rc}}, \tau_{\text{rc}}, \beta, \gamma)$ yalnızca `val_select` üzerinde seçilir; `root_cause_top3_features` ve `root_cause_top3_groups` (`7` doğrulanabilir grup; rastgele şans `%42,9`) üretilir.

---

### 4.5 Bileşen 6 — Lojistik Regresyon Birleştiricisi (Denklem 4 & 8) ve Baz Hatları

- **10 Kanıt Özniteliği ($z_{ij}$):** `[rule_suspicion, log1p(rule_count), -log(p_full), I(p_full < 0.05), log1p(min(s_full, 1e4)), -log(p_cross_or_1), dag_root_score, dag_desc_anom_frac, dag_parent_anom_max, is_nonfinite]`.
- **Denklem 4 & 8:** $r_j(x_i) = 1 - \sigma(w_0 + \mathbf{w}^\top z_{ij}) \in [0, 1]$, $U(x_i) = \max_{j \in V_{\text{ver}}}[1 - r_j(x_i)] \in [0, 1]$ (`R10` URG deterministik geçersiz kılması dahil).
- **Eğitim & Kalibrasyon Güvenliği:** Birleştirici **yalnızca `train`** sentetik enjeksiyonları üzerinde eğitilir (`val_calib`, `test`, `extractor_a` = `0` satır); $C \in \{0.01, 0.1, 1.0, 10.0\}$ `val_select`'te seçilir; olasılık kalibrasyonu yalnızca Temperature/Platt için `val_select -> val_calib` aktarım kontrolünden geçirilir, aksi halde `Identity` (`is_post_calibrated=False`) korunur; **`IsotonicRegression` yasaktır**.
- **Baz Hatları:** `IsolationForest` (`train` temiz), `LedoitWolf` Mahalanobis (`train` temiz) ve özellik-bazlı Z-skor.

---

## 5. Veri Akışı ve İP3 → İP4 Çıktı Sözleşmesi

```mermaid
flowchart TD
    subgraph T1_DEV["FAZ T1 — Gelistirme, Kalibrasyon ve Pilot (TEST KULLANILMAZ)"]
        TR["train (1.26M) + Karar 1 Maskesi"] --> COND["63 Tam + 27 Klik-T Capraz-Grup OOF GBDT"]
        TR --> INJ["train-ici Sentetik Enjeksiyon + Birlestirici Fit"]
        TR --> BL["IsolationForest + Mahalanobis + Z-skor"]
        VC["val_calib (210k) + Karar 1 Maskesi"] --> CONF["Konformal: C0 (Ref), C1 (Mondrian), C2 (Kesifsel w_cap)"]
        COND --> CONF
        COND --> INJ
        VS["val_select (210k) + val_select dpkt Ciftleri"] --> SEL["T1 Pilot (96 Senaryo + Gercek A Pilot) & Yontem/Hiperparametre Secimi"]
        CONF --> SEL
        INJ --> SEL
    end

    SEL --> FREEZE["DONDURMA KAPISI: Git Tag + SHA-256 Manifest (Sifir Degisiklik)"]

    subgraph T2_TEST["FAZ T2 — Tek Seferlik Muhurlu Bagimsiz Test Degerlendirmesi"]
        FREEZE --> TS["test (420k) + 906 dpkt Cifti + n=105 Temiz Kontrol"]
        TS --> EXP["EXP-3A (960) + EXP-3B (906) + EXP-3C/3D/3E + B=10.000 Bootstrap"]
        EXP --> IP4["IP3 Kapanis Raporu & IP4 Kontrat Ciktisi (r_j, U, [L_j, U_j], Top-3)"]
    end
```

### İP3 → İP4 Sabit Çıktı Sözleşmesi (`ReliabilityOutput`)
`ReliabilityPipeline.score_batch(df)` deterministik olarak `r_matrix: float32 (N, 66)`, `u_score: float32 (N,)`, `p_values_full: float32 (N, 66)`, `p_values_cross: float32 (N, 27)`, `g_hat / sigma_hat: float32 (N, 66)`, `conformal_intervals_95: float32 (N, 66, 2)`, `root_cause_top3_features`, `root_cause_top3_groups`, `non_verifiable_features` (`10` `bulk/subflow`) ve `provenance` (`git_commit`, `config_sha256`, `rules_sha256`, `conformal_method`, `r33_enabled`) alanlarını üretir.

---

## 6. İki Fazlı Deney Tasarımı (`T1` Geliştirme/Pilot → `T2` Mühürlü Test)

| Deney | T1 Fazı (`val_select`, `test=0`, 20 Ara) | T2 Fazı (Mühürlü `test`, 1 Kez, 27 Ara) | Zorunlu Kırılımlar & İstatistik |
| :--- | :--- | :--- | :--- |
| **`EXP-3A` (Sentetik Enjeksiyon)** | `val_select` üzerinde `96` deterministik senaryo (`48` hücre × 2 oran, `seed=42`). **`R33` kapalı = birincil**, `R33` açık = duyarlılık (`D-IP3-5`). | `test` (`420.041`) üzerinde **`960` tam senaryo** (`5 seed`, temiz-önbellek + enjekte-dilim optimizasyonu). **`R33` kapalı = birincil**, açık = duyarlılık. | `E1/E3/E4/E5`, `raw` vs `physically_consistent`, `single` vs `multi`, normal vs cross-group (`D-IP3-2`); Pooled & Macro Özellik AUROC, Akış AUROC, Grup & Özellik `Hit@3`. |
| **`EXP-3B` (Gerçek Çıkarıcı — Zero-Shot)** | `val_select`: **Birincil = `unbiased`** (`256` çift / `1.833` `a_error`; `AUROC ≥ 0.80` T1 pilot eşiği); **Keşifsel = `error_enriched`** (`252` çift / `1.887` `a_error`); Extractor B (`15` `unbiased` / `12` `enriched`) Plan B. | `test`: **Birincil = `unbiased`** (`706` çift / `4.910` `a_error`, `R33` aktif); **Keşifsel = `error_enriched`** (`200` çift / `1.424` `a_error`); Extractor B (`25` `unbiased` / `9` `enriched`) Plan B. | `n_sessions`, `n_flows`, `n_cells` ayrı; `unbiased` vs `error_enriched` ayrı; 66 hücre tek oturum kümesinde bootstrap'lenir; Extractor A eğitimde `0` kez görülür. |
| **`EXP-3C` (Temiz Kontrol)** | `val_select` içindeki `verified_clean` akışlar. | `test` içindeki `n=105` `test-only verified_clean` (ve toplam `567` referans özeti). | Temiz yanlış alarm oranı (`FPR @ alpha=0.05`), ortalama $r_j$ ve $U(x)$, seçilim yanlılığı notu. |
| **`EXP-3D` (Ablasyon & Baz Hatları)** | `val_select` 96-senaryo + `val_select` gerçek A (`unbiased` birincil) üzerinde 9 kol (Kural-only, Tam-Konformal-only, Cross-only, Tam+Cross, Kural+Konf, Tam SEZGİ `C0/C1/C2`, `IsolationForest`, `Mahalanobis`, `Z-skor`). | `test` üzerinde aynı 9 kol (dondurulmuş modellerle). | **Akış/oturum bazlı çoklu-senaryo kümeli bootstrap** (`T1: B=2.000`, `T2: B=10.000`; aynı temel akıştan türeyen tüm senaryolar ve 66 hücre aynı kümede!) + Holm-Bonferroni. |
| **`EXP-3E` (Konformal Kapsam & `w_cap`)** | `val_select` üzerinde `C0` vs `C1` (`n_min=500`) vs keşifsel `C2` (`w_cap ∈ {2,5,10,20,∞}`, `ESS` ve ağırlık dağılımı) yöntem seçimi. | Bağımsız `test` üzerinde `C0`, `C1` ve (seçilse de seçilmese de karşılaştırmalı) `C2` için **marjinal, gün bazlı (`Sal/Çar/Per/Cum`) ve protokol bazlı (`TCP/UDP/Other`)** nihai kapsam + 63 özellik Plan B tablosu. | $\alpha \in \{0.01, 0.05, 0.10\}$ ampirik kapsama, en kötü grup kapsaması, aralık genişliği, `n_raw`, `ESS`, geri-düşüş oranları. |

---

## 7. Bağlayıcı 2209-A H2 Başarı Kriterleri, Ayrı Gerçek Veri Doğrulaması ve T1 Pilot Eşiği

> **Kesin Ayrıştırma (2209-A Uyumluluğu):**
> 1. **Birincil H2 Başarı Kriterleri (Bağlayıcı — Sentetik Enjeksiyonlar `EXP-3A`):** `2209/2209A_SON_YUKLENECEK.pdf` kapsamında H2 için tanımlanan **`AUROC ≥ 0.90`** ve **`Root Cause Hit Rate@3 ≥ %80`** hedefleri, bağımsız tutulmuş sentetik enjeksiyon senaryoları üzerindeki başarı kriterleridir.
> 2. **Ayrı Gerçek Veri Doğrulaması (`EXP-3B` — Extractor A, Sıfır-Örnek):** Extractor A gerçek hataları bağımsız bir gerçek veri doğrulaması olarak **ayrı** raporlanır; **`AUROC ≥ 0.80`** yalnızca T1 (`val_select`, `508` çift) **pilot uygulanabilirlik eşiği**dir ve başarı hedefi olarak sunulmaz.
> 3. **Ayrı Keşifsel Plan B (`EXP-3B` — Extractor B):** Extractor B (`val_select`: `27` hücre, `test`: `34` hücre) keşifsel Plan B tablosu olarak ayrı kalır.
> 4. **Birleştirme Yasağı:** Sentetik (`EXP-3A`) ve gerçek veri (`EXP-3B`) sonuçları **hiçbir zaman tek bir AUROC altında birleştirilmez**.

| Değerlendirme Kanalı | T1 Pilot Kontrolü (`val_select`, `test` OKUNMAZ, 20 Ara) | T2 Nihai Değerlendirme (Mühürlü `test`, 1 Kez, 27 Ara) |
| :--- | :--- | :--- |
| **Yazılım & Bütünlük** | `104` İP1/İP2 + `≥ 55` İP3 birim/sızıntı/URG-dışlama/değişmezlik testi = **`≥ 159` test %100 yeşil**. | Aynı + dondurulmuş T2 paket doğrulaması; 0 İP1/İP2 regresyonu. |
| **Birincil H2 — Sentetik Enjeksiyon (`EXP-3A`, `R33` kapalı birincil)** | `val_select` 96 senaryo pilotunda **`AUROC ≥ 0.90`** ve Grup **`Hit Rate@3 ≥ %80`** (`R33` açık duyarlılık raporlu). | **Bağlayıcı 2209-A H2 Hedefi:** `test` 960 senaryoda **`AUROC ≥ 0.90`** ve Grup **`Hit Rate@3 ≥ %80`** (%95 kümelenmiş GA ile). |
| **Ayrı Gerçek Veri Doğrulaması — Extractor A (`EXP-3B`, `R33` aktif, sıfır-örnek)** | `val_select` **`unbiased` birincil** (`256` çift / `1.833` `a_error`) üzerinde **`AUROC ≥ 0.80`** *(T1 pilot uygulanabilirlik eşiği; başarı hedefi değil)*; `error_enriched` (`252` çift) ayrı keşifsel tablo. | `test` **`unbiased` birincil** (`706` çift / `4.910` `a_error`) ve **`error_enriched` ayrı keşifsel** (`200` çift / `1.424` `a_error`) olarak ayrı raporlanır; sentetik AUROC ile asla birleştirilmez. |
| **Ayrı Keşifsel Plan B — Extractor B (`EXP-3B`)** | `val_select` (`15` `unbiased` / `12` `enriched` `b_error` hücresi). | `test` (`25` `unbiased` / `9` `enriched` `b_error` hücresi). |
| **Konformal Kapsam (`EXP-3E`)** | `val_select` üzerinde `C0/C1/C2`, `w_cap` duyarlılığı, `n_min_group`, `ESS` ve ağırlık dağılımı seçimi. | Mühürlü `test` üzerinde `C0` (teorik referans), `C1` (protokol-Mondrian) ve keşifsel `C2` için **gün ve protokol bazlı** kapsam tablosu. |
| **Baz Hattı Üstünlüğü (`EXP-3D`)** | `val_select` üzerinde SEZGİ > `IsolationForest` & `Mahalanobis` (`B=2.000`). | Mühürlü `test` üzerinde Holm-Bonferroni düzeltmeli `B=10.000` oturum-kümelenmiş bootstrap ile istatistiksel üstünlük. |

---

## 8. Metodolojik Karar Kayıtları ve Açık Kalan Riskler

### 8.1 Onaylı Karar Kayıtları (`D-IP3-1` – `D-IP3-6`)

| Kod | Konu | Onay / Revizyon Durumu (19.12.2026) | Tasarıma İşlenen Kesin Kural |
| :--- | :--- | :--- | :--- |
| **`D-IP3-1`** | Tahmin edici uzayı & URG ayrımı | **ONAYLANDI + NETLEŞTİRİLDİ** | Sözleşme `66+1=67` sütun (`3` URG şemada/`R10`'da korunur); **GBDT girdi matrisi `63+1=64` sütun** (3 URG GBDT'ye **girmez**; otomatik testli); `10 non_verifiable` çıktıda korunur, regresör/yer-gerçeği dışındadır. |
| **`D-IP3-2`** | Çapraz-grup tamamlayıcı | **ONAYLANDI + NETLEŞTİRİLDİ** | `27` Klik-T hedefi (`15+4+8`); **`40` sütunluk sözleşme** (`27+40=67`) vs **`37` etkin GBDT tahmin edicisi** (`27+37=64`, URG hariç); öz-sızıntı ve URG-dışlama otomatik testli; normal vs cross-group ayrı ablate edilir. |
| **`D-IP3-3`** | Konformal kalibrasyon | **REVİZE ONAY** | `C0` teorik marjinal referans, `C1` protokol-Mondrian (`n_min_group=500`; `Other n=145` loglu fallback), **`C2` keşifsel/sezgisel kayma azaltma yöntemi** (`UDP` Cuma=`0` ek kanıtı; `w_cap ∈ {2,5,10,20,∞}`, `ESS`, ağırlık dağılımı zorunlu). Seçim `val_select`, nihai kapsam mühürlü `test`'te gün & protokol bazlı. |
| **`D-IP3-4`** | H2 sentetik vs gerçek veri & `unbiased` ayrımı | **REVİZE ONAY + AYRIŞTIRILDI** | **Birincil H2 (`AUROC ≥ 0.90`, `Hit@3 ≥ %80`) = sentetik `EXP-3A`.** Gerçek Extractor A birincil = **`unbiased`** (`val_select` `256` / `test` `706` çift; `0.80` yalnızca T1 pilot eşiği); `error_enriched` (`252` / `200` çift) ayrı keşifsel; Extractor B Plan B; sentetik ve gerçek AUROC **asla birleştirilmez**. |
| **`D-IP3-5`** | `R33 down_up_ratio` | **ONAYLANDI** | Gerçek Extractor A'da aktif; sentetik `EXP-3A`'da **`R33` kapalı birincil**, açık duyarlılık; İP2 `propagation.py` değiştirilmez. |
| **`D-IP3-6`** | `T1 → T2` takvimi & Test erişim protokolü | **ONAYLANDI + ŞEFFAFLAŞTIRILDI** | `test` erişim geçmişi (§2.4: yalnızca agrega bölme/sayım denetimi, `0` özellik/tahmin erişimi) belgelenir; T1'de `test` özellikleri/tahminleri/metrikleri yasak; T2 öncesi zorunlu dondurma + tek seferlik değerlendirme; 66 hücre & çoklu senaryolar akış/oturum kümeli bootstrap ile değerlendirilir. |

### 8.2 Açık Kalan Metodolojik Riskler (Şeffaf Takip Listesi)
1. **`test` Bölmesinin Önceki Agrega Denetimi ve İP2 Geçmişi:** İP1/İP2/İP3-tasarım denetiminde `test` bölmesinin agrega satır/gün/etiket-sayım özetleri görüldüğü için `test` "tamamen erişilmemiş" olarak sunulmaz; yalnızca `feature-unseen & IP3-prediction-unseen` olduğu ve T2 öncesi zorunlu dondurma uygulandığı raporlanır (dış genelleme nihai olarak İP6 CSE-CIC-IDS2018'de doğrulanacaktır).
2. **`val_calib` Protokol ve Gün Boşlukları:** `val_calib` (`%76,3` Perşembe) ile `test` (`%81,6` Cuma) arasındaki kaymaya ek olarak, doğrudan ölçülen `val_calib` tablosunda **`UDP (17)` için Cuma=`0` ve Salı=`0`**, **`Other (0)` için yalnızca `145` satır** (`n_min_group = 500` ve `ESS = 64,9 < 300` → loglu fallback) bulunduğu saptanmıştır. Bu nedenle `C0`/`C1` ampirik kapsamı Cuma UDP üzerinde sapma gösterebilir; `C2` ise keşifseldir ve teorik garantisi yoktur (`EXP-3E` gün/protokol tablosuyla şeffaf ölçülecek).
3. **Gerçek Extractor A (`unbiased`) vs Sentetik H2 Farkı:** Bağlayıcı 2209-A H2 hedefleri (`AUROC ≥ 0.90`, `Hit@3 ≥ %80`) sentetik `EXP-3A` üzerinde ölçülürken, sıfır-örnek gerçek Extractor A doğrulaması (`EXP-3B`, `unbiased` birincil) ayrı raporlanır; düşük-genlikli kenar sapmalar gerçek veri AUROC'unu sentetik skorun altında tutabilir ve hiçbir zaman sentetik AUROC ile birleştirilmeyecektir.
4. **`E1/E4 low physically_consistent` Gizlilik Riski:** Düşük şiddetli fiziksel tutarlı enjeksiyonlarda tüm cebirsel kurallar sağlandığı için tespit yalnızca koşullu modellere (`full` + `Klik-T cross-group`) dayanır; alt-dilim zayıflığı ayrı kırılımda izlenecektir.
5. **Aşırı Seyrek ve Artık Hatalı Özellikler:** `cwe_flag_cnt` (`%0,038`), `ece_flag_cnt` (`%0,036`), `fwd_act_data_pkts` (`%52,89` `needs_review`) ve `init_bwd_win_byts` (`%30,95` `needs_review`, `281` `b_error`) diğer özelliklerden zayıf tahmin edilebilir; 2209-A Bölüm 3.2 Plan B kapsamında *"gözlemlenemeyen / kısmen gözlemlenemeyen"* özellikler olarak açıkça sınıflandırılacaktır.
6. **Extractor B Gerçek Hata Güçsüzlüğü (`unbiased` `test`: `n = 25` hücre; toplam `34`):** İstatistiksel güç yetersiz olduğundan kesin performans iddiası yerine Plan B keşifsel bulgu olarak sunulacaktır.
7. **T1 Süre Baskısı (20 Aralık Pazar):** `63` tam + `27` çapraz-grup OOF modelin (`360` GBDT fit'i) eğitimi CPU'da uzayabilir; RTX 4070/5060 GPU `tree_method="hist"` ile hızlandırılacak, GPU erişim sorunu yaşanırsa `max_rows=150_000` / `n_estimators=150` T1 bütçesi sabitlenip T2 öncesi `val_select`'te doğrulanacaktır.
