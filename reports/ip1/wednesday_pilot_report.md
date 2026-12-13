# İP1 Çarşamba Pilot Raporu — Eşlenik Çok-Çıkarıcılı Referans Veri Kümesi

- **Tarih:** 13 Aralık 2026
- **Pilot Gün:** Çarşamba (`Wednesday-workingHours.pcap`, 5 Temmuz 2017 — DoS Slowloris, DoS Slowhttptest, DoS Hulk, DoS GoldenEye, Heartbleed + Benign)
- **Bilimsel Referans:** TÜBİTAK 2209-A Son Sürüm (`2209/2209A_SON_YUKLENECEK.pdf`) ve onaylı İP1 tasarım dokümanı (`docs/superpowers/specs/2026-12-13-ip1-paired-reference-design.md`)
- **Genel Kapı Sonucu:** **`all_pilot_gates_passed = true`** (Tüm S1–S5 başarı ölçütleri ve engelleyici teknik kontroller istisnasız geçildi.)

---

## Bölüm 1: Bilimsel Doğrulama Raporu

### 1.1 Veri Edinimi ve Kaynak İzlenebilirliği
- **`Wednesday-workingHours.pcap`:** `13.420.789.612` bayt (~12,50 GiB), UNB resmî MD5 değeri (`a8c9cd0ea22e3df6acc1c5972f38f0bf`) ile bit düzeyinde birebir eşleşti; SHA-256: `cd2674db7559a53f24bc03be3239b315700174ccaef72d10f5edc4c1a08f6186`.
- **`wednesday.csv` (DistriNet Referans CSV):** `291.290.505` bayt (`496.641` satır, `91` sütun), kaynak URL: `https://www.kaggle.com/datasets/ernie55ernie/improved-cicids2017-and-csecicids2018` (KU Leuven DistriNet IEEE CNS 2022 sürümü), SHA-256: `bf46c5f3c792e8817381f724511229569606918eaf07ac986d7a2592b6341bc2`.
- **Şema Ayrımı (Koşul 5):** Referans CSV'deki `5` CNS 2022 ek özelliği (`Fwd RST Flags`, `Bwd RST Flags`, `ICMP Code`, `ICMP Type`, `Total TCP Flow Time`) ve `2` üst veri sütunu (`id`, `Attempted Category`), `contracts/feature_contract.yaml` dosyasında `ignored_duplicate_columns` altında değil, ayrı bir **`non_canonical_extra_columns`** alanında belgelenmiştir. Karşılaştırma ve model veri kümesi mevcut **76 kanonik özellik** üzerinden yapılmıştır.

### 1.2 Çıkarıcı B Commit Uyumlaştırması ve Engelleyici Kontrol (B ↔ DistriNet)
- **Extractor A (Sabit):** `ahlashkari/CICFlowMeter` @ `9d91f721cc3ef588f0d82ec0f19970660904812b` → `692.703` akış (`13.788.878` paket: `13.741.835` geçerli, `47.043` atılan).
- **Extractor B Arşivlenen Sürüm (`acf4e47c`, Mayıs 2021):** `496.779` akış üretti; satır farkı `%0,0278` ile geçse de yalnızca DistriNet'in Ekim–Kasım 2021 PR #1–#3 yamalarına karşılık gelen tam `11` özellikte (6 bulk, `down_up_ratio`, `pkt_len_mean/std/var`, `pkt_size_avg`) uyum `%99` altında kaldığı için (`min = %5,65`, birlikte `%1,41`) engelleyici kapıda durduruldu. Tüm `acf4e47c` çıktıları silinmeden `data/archive/extractor_b_acf4e47c/` ve `reports/ip1/archive/extractor_b_acf4e47c/` altına arşivlendi.
- **Extractor B Ana Deney Sürümü (`bdd9644d446a962dde63e44fc960d5523cf5a8f3`, 26 Ekim 2021):** Ekip onayıyla (Seçenek A) DistriNet 2021 PR #1–#3 düzeltmeleriyle uyumlaştırıldı; A ile birebir aynı **84 sütunluk** şemayı korur ve Java çıkarım mantığına ekip tarafından yeni müdahale yapılmamıştır.

| Kontrol Metriği (B ↔ DistriNet `wednesday.csv`) | `acf4e47c` (Arşiv) | `bdd9644` (Ana) | Eşik | Sonuç |
|---|---:|---:|---:|---|
| B Satır Sayısı | 496.779 | 496.779 | — | — |
| DistriNet Satır Sayısı | 496.641 | 496.641 | — | — |
| Satır Sayısı Farkı | %0,0278 | **%0,0278** | ≤ %1,00 | **GEÇTİ** |
| Hizalanan Akış Sayısı | 496.600 | **496.600** | — | — |
| En Düşük Tekil Özellik Uyumu (76 özellik) | %5,65 (`pkt_len_mean`) | **%99,79 (`flow_iat_min`)** | ≥ %99,00 | **GEÇTİ** |
| `< %99` Olan Kanonik Özellik Sayısı | 11 | **0** | 0 | **GEÇTİ** |
| Tüm 76 Özelliğin Birlikte Uyumu (Joint) | %1,41 | **%99,70** | Raporlanır (≥ %99) | **GEÇTİ** |

- **Eşleşmeyen Kayıtların Analizi (`reports/ip1/wednesday_distrinet_consistency.json`):**
  - B tarafında eşleşmeyen `179` satır: `94`'ü DistriNet CSV'sinde bulunmayan 5'li (`0`: 13, `6/TCP`: 50, `17/UDP`: 116), `85`'i aynı 5'lide çokluk farkı (2022 TCP kesme/yeniden kullanım farkı).
  - DistriNet tarafında eşleşmeyen `41` satır: `40`'ı B'de bulunmayan 5'li (`1/ICMP`: 24 — CNS 2022 PR #9 ile eklenen ICMP akışları; `6/TCP`: 1; `17/UDP`: 16), `1`'i çokluk farkı.
- **NaN, Inf ve Eksik Değer Davranışı:** Hizalanmış `496.600` akışta B'de `311` adet `NaN` ve `99` adet `+Inf` (`0` `-Inf`), DistriNet'te `0` adet `NaN` ve `2` adet `+Inf` (`2` ortak `+Inf` uyumlu, `408` sonlu/sonlu-olmayan fark) gözlemlendi. Farkın tamamı `68` adet tek paketli / `0` süreli akıştan kaynaklanmaktadır (`flow_byts_s`: 39 NaN + 29 +Inf; `flow_pkts_s`: 68 +Inf; `flow_iat_mean/std/max/min`: her biri 68 NaN — CNS 2022 commit `c9d0050` tek paketli akışları sıfırlarken 2021 `bdd9644` E3 `NaN/Inf` değerlerini korur).

### 1.3 Yönlü Akış Eşleme (S2) ve Kardinalite Analizi (`reports/ip1/wednesday_match_report.json`)
- **Eşleşen Benzersiz 1:1 Çift Sayısı:** `480.416` (`581` adet yön terslemesi / `direction_flip`).

| Yön / Metrik | Pay (Eşleşen) | Payda (Toplam Akış) | Oran | Açıklama |
|---|---:|---:|---:|---|
| **B → A (S2 Birincil Ölçütü)** | `480.416` | `496.779` | **`%96,71`** | TÜBİTAK 2209-A `≥ %90` hedefini geçti |
| **A → B (1:1 Birincil Eşleşme)** | `480.416` | `692.703` | **`%69,35`** | Yalnızca 1:1 birincil çiftler; A'nın ürettiği parçalar payda dışındadır |
| **A Toplam Kapsama (1:1 + Aralık Bağlı)** | `480.416 + 212.287 = 692.703` | `692.703` | `%100,00` | Eşleşmeyen `212.287` A akışının tamamı bir B akışına aralık bağlıdır |

- **`%69,35` A→B Oranı ile `0` Bağlantısız A Arasındaki Semantik Fark (Koşul 5):** A→B oranı (`480.416 / 692.703 = %69,35`), yalnızca başlangıç zamanı `±1 s` içinde **bire bir birincil çift** (`matched_pairs`) olarak eşleşen benzersiz A akışlarını sayar. Geriye kalan `212.287` A akışı (`140.150` `tcp_appendix` + `72.137` `split_flow`) 1:1 eşleşmeye girmez; ancak tamamı aynı yönsüz 5'lide kapsayıcı bir B akışının zaman aralığı içine düştüğü için `parent_flow_uid_b` ile aralık bağlantılıdır. Bu nedenle hiçbir B karşılığı veya kapsayıcı aralığı bulunmayan **tamamen bağlantısız (yetim) A akışı sayısı `0`** çıkmıştır.
- **Kardinalite Dağılımı:**
  - **Bire bir (1:1):** `308.809` çift (ne ekstra A parçası ne ekstra B parçası bağlı)
  - **Bire çok (1 B → çok A):** `163.418` B akışı (toplam `212.287` eşleşmeyen A parçası aralık bağlı: **`140.150` `tcp_appendix`** + **`72.137` `split_flow`**)
  - **Çoka bir (çok B → 1 A):** `8.116` A akışı (`16.300` eşleşmeyen B parçası `split_flow` olarak aralık bağlı)
  - **Çoka çok:** `73` çift
  - **Tamamen bağlantısız (unlinked):** A tarafında **`0`**, B tarafında **`63`** (`62` `time_out_of_window`, `1` `no_candidate`).

### 1.4 Denklem (1) Göreli Uyumsuzluk ($\delta_j$) Özeti (`reports/ip1/wednesday_delta_feature_summary.csv`)
`480.416 × 76 = 36.511.616` akış × özellik hücresi bellek taşması olmadan doğrudan `deltas.parquet` dosyasına yazıldı. En yüksek tolerans aşım oranları:
- `idle_mean`, `idle_max`: **`%100,00`** (`480.416 / 480.416`, medyan $\delta \approx 1{,}5 \times 10^{15}$ — A'nın mutlak Unix epoch zaman damgası hatası).
- `pkt_len_mean/std/var` (`%93,14–%93,16`), `pkt_size_avg` (`%92,75`), `idle_min` (`%80,45`), `bwd_byts_b_avg` & `bwd_blk_rate_avg` (`%71,68`), `down_up_ratio` (`%53,94`), `fwd_psh_flags` (`%53,41`), `bwd_psh_flags` (`%52,62`), `flow_duration` (`%52,10`).
- E3 sonlu-olmayan (`NaN/Inf`) kayıt sayısı: `flow_byts_s` (`801`), `flow_pkts_s` (`801`).

### 1.5 Sızıntısız 60/20/20 Veri Bölmesi (S5) ve Örnekleme Ayrımı
- **Bölme Manifestosu (`data/splits/pilot_wednesday_split_manifest.csv.gz`):** `495.218` oturum grubu (`session_gap_s = 5,0 s`, `random_seed = 42`), `22` çok-etiketli grup.
  - **Train:** `298.076` B akışı (`%60,00`) | **Val:** `99.352` (`%20,00`) | **Test:** `99.351` (`%20,00`).
  - `verify_no_group_leakage` doğrulaması: **`0` grup sızıntısı**.
- **Tabakalı Doğrulama Örneklemi ve Pilot Öğrenimi (`reports/ip1/wednesday_sampling_report.json`):**
  - **Protokol İyileştirmesi (Koşul 6):** İlk Çarşamba pilot çalıştırmasında tam `1.000` aday çekildiğinde `1` UDP akışı (`pair_0349258`, CICFlowMeter port takası bozulması) `dpkt` öz-denetiminden elendiği için S3 sayısı `999 / 1.000` kalmıştır. Bu **Çarşamba pilotundan öğrenilen bir protokol iyileştirmesi** olarak `sample_oversample_ratio = 0,05` (`%5` ön-örnekleme fire tamponu → `1.050` aday çift / `315` tarafsız test adayı) eklenmiş ve **sonraki dört gün (Pazartesi, Salı, Perşembe, Cuma) için önceden sabitlenmiştir** (ilk pilot öncesinde belirlenmiş bir parametre değildir).
  - **Tarafsız (`unbiased`) vs Hata-Zenginleştirilmiş (`error_enriched`) ayrımı korundu:** `682` tarafsız (`315` test + `367` train/val) ve `368` hata-zenginleştirilmiş (yalnızca train/val; test tarafsız kümesinde zaten `315 / 315` çift tolerans aşımı içerdiği için `test_delta_exceed_shortfall = 0` ve test zenginleştirme eklemesi `0`).

### 1.6 Bağımsız `dpkt` Paket Düzeyinde Doğrulama ve 5'li Hakemlik (S3)
- **Tek Geçişli PCAP Taraması:** `13.788.878` paket tarandı (`18.441` eşleşen paket, `83.323` IPv4-dışı atlandı, `214` IPv4 parçası atlandı, `0` bozuk çerçeve).
- **S3 Öz-Denetim:** `1.050 / 1.050` çiftin tamamı bağımsız `dpkt` öz-denetimini geçti (`s3_self_check_failed_count = 0`). *(Not: İlk `1.000`'lik çalıştırmada tespit edilen `pair_0349258` UDP akışındaki CICFlowMeter port takası bozulması da ayrıca raporlanarak öz-denetim korumasının etkinliği kanıtlandı.)*
- **69.300 Hücrede (1.050 çift × 66 doğrulanabilir özellik) 5'li Hakemlik Dağılımı (Tarafsız ve Zenginleştirilmiş Ayrı — Koşul 10):**

| Örneklem Türü | Çift | Hücre (×66) | `both_correct` | `a_error` | `b_error` | `both_error_agree` | `three_way_disagree` |
|---|---:|---:|---:|---:|---:|---:|---:|
| **`unbiased` (Tarafsız)** | `682` | `45.012` | `39.508` (%87,77) | `4.831` (%10,73) | `113` (%0,25) | `547` (%1,22) | `13` (%0,03) |
| **`error_enriched` (Zenginleştirilmiş)** | `368` | `24.288` | `21.166` (%87,15) | `2.756` (%11,35) | `43` (%0,18) | `312` (%1,28) | `11` (%0,05) |
| **Toplam (Çarşamba Pilot)** | **`1.050`** | **`69.300`** | **`60.674` (%87,55)** | **`7.587` (%10,95)** | **`156` (%0,23)** | **`859` (%1,24)** | **`24` (%0,03)** |

> **Genelleme Uyarısı (Koşul 10):** Yukarıdaki hata oranları yalnızca **Çarşamba pilot gününe** (DoS Hulk/GoldenEye/Slowloris/Slowhttptest + Heartbleed ağırlıklı trafik profili) ve belirtilen örneklem katmanlarına aittir; tüm haftalık CIC-IDS2017 veri kümesinin genel hata oranı olarak genellenemez. Tarafsız test değerlendirmesinde yalnızca `sample_kind == "unbiased"` (`315` test çifti: `67 verified_b_error`, `5 verified_clean`, `243 verified_needs_review`) kullanılır.

- **Doğrulanamayan 10 Kanonik Özellik (Koşul 9):** `6` bulk (`fwd/bwd_byts_b_avg`, `fwd/bwd_pkts_b_avg`, `fwd/bwd_blk_rate_avg`) ve `4` subflow (`subflow_fwd/bwd_pkts`, `subflow_fwd/bwd_byts`) özelliği sezgisel durum makinesi/yuvarlama tanımları nedeniyle bağımsız `dpkt` kapsamı dışındadır; tam matris ve deney kullanım kuralları `reports/ip1/weekly_feature_verifiability_matrix.csv` dosyasında belgelenmiştir.
- **Bilinen Çıkarıcı Hataları (Koşul 7 & 8):** `init_bwd_win_byts` ve `fwd_act_data_pkts` için kaynak kodu kanıtları ve minimum yeniden üretilebilir örnekler `reports/ip1/known_extractor_issues.md` dosyasında belgelenmiştir; A (`9d91f721`) ve B (`bdd9644`) kaynak kodlarında düzeltme yapılmamıştır.
- **PR #1–#3 Kapsamındaki 5 Doğrulanabilir Özellik (Koşul 7 — Otomatik Etiketleme Yok, Tamamen Bağımsız `dpkt`):**
  - `pkt_len_mean`: `859 a_error`, `191 both_correct`, `0 b_error`, `0 needs_review`
  - `pkt_len_std` & `pkt_len_var`: `857 a_error`, `193 both_correct`, `0 b_error`, `0 needs_review`
  - `pkt_size_avg`: `475 a_error`, `575 both_correct`, `0 b_error`, `0 needs_review`
  - `down_up_ratio`: `409 a_error`, `641 both_correct`, `0 b_error`, `0 needs_review`
  - *(6 bulk özelliği sözleşmede `verifiable = false` olarak işaretlidir; otomatik `a_error` atanmamış, yalnızca $\delta_j$ farkları saklanmıştır.)*
- **`> %5` `needs_review` Eşiğini Aşan ve Kaynak Koddan Teyit Edilen 2 Gerçek Artık Hata (Hem A hem B'de!):**
  1. **`init_bwd_win_byts` (`%38,76` `needs_review` + `151 b_error`):** `BasicFlow.addPacket()` her ters pakette `Init_Win_bytes_backward` değerini üzerine yazıyor (yalnızca 2023 PR #14'te düzeltilmiş). A erken FIN ile kapandığında bazen ilk ters paket penceresini korurken B sonraki paketle üzerine yazdığı için `151` akışta gerçek **`b_error`** yakalandı!
  2. **`fwd_act_data_pkts` (`%45,14` `needs_review`, `473 both_error_agree`):** `BasicFlow.firstPacket()` metodu ilk ileri pakette `Act_data_pkt_forward++` artırımını unutmuş; bu yüzden yük taşıyan tüm UDP/DNS akışlarında hem A hem B tam `1` eksik sayıyor.
  - Diğer **64 / 66** doğrulanabilir özelliğin tamamında `needs_review` oranı `%0,00–%0,10` arasındadır (`62` özellikte tam `%0,00`).
- **Bağımsız TCP Sınır Denetimi:**
  - `1.050 / 1.050` doğrulanmış B akışının tamamında `boundary_ok_b = True` (`0` sınır ihlali).
  - İP2 E2 analizi için örneklenen `50` `tcp_appendix` A parçasının tamamı öz-denetimden geçti (`50 / 50`); **`16 / 50` (`%32,0`)** tanesinde `premature_single_fin` ihlali bağımsız olarak doğrulandı.
- **B Merkezli Veri Kümesi Durum Ayrımı (`data/processed/wednesday/b_centric_dataset.parquet`, `496.779 × 107`):**
  - `unverified`: `495.729` | `verified_needs_review`: `877` | `verified_b_error`: `153` | `verified_clean`: `20`.
  - Etiket dağılımı (DistriNet WTMC2021 kuralları, `Attempted` korunarak): `Benign: 319.216`, `DoS Hulk: 158.469`, `DoS GoldenEye: 7.567`, `DoS slowloris: 4.001`, `DoS Slowhttptest - Attempted: 3.369`, `DoS Slowhttptest: 1.742`, `DoS slowloris - Attempted: 1.731`, `DoS Hulk - Attempted: 593`, `DoS GoldenEye - Attempted: 80`, `Heartbleed: 11` (`Attack` toplam: `177.563`).

---

## Bölüm 2: Teknik Performans Raporu

### 2.1 Çalışma Ortamı ve Konteyner Provenance Kayıtları
- **Donanım / Ortam:** Windows 11, Python `3.11.18` (`sezgi` Conda ortamı), Docker Desktop WSL2 (`16` vCPU, `7,61 GiB` RAM, `linux/amd64`), OpenJDK `1.8.0_514`.
- **Extractor A (`sezgi-cfm-a:pinned`):**
  - Commit: `9d91f721cc3ef588f0d82ec0f19970660904812b`
  - Docker Image ID: `sha256:42673e1190a3d3351ff23bfd59b72fa77ac73a03d78f12326b56a484ac2e4ce8`
  - JAR SHA-256: `21437216b1d6fbbe9824c3ab9ca1727d364aaa81d3e0605a257d8847dec548e6`
  - Applied Patch Diff SHA-256: `69adcd235291140dd97535c9cfd3c4152240c60f0558d689bac0ff34f7a3ac57`
  - Output CSV SHA-256: `328c410fde2cb92db88544e839b7c59654f4356b2fe5988373993c7d6ac3b178` (`436,1 MB`)
- **Extractor B (`sezgi-cfm-b:pinned`):**
  - Commit: `bdd9644d446a962dde63e44fc960d5523cf5a8f3`
  - Docker Image ID: `sha256:8ccb8ec9543cd6a314dc0fd9187de958c8eef7d8e7f658cd46e3acabb5051fc3`
  - JAR SHA-256: `7e25ed900a6278aadd12f1a5fbf415fa52c1d4ec0d542dce1134e3bd5d6ce1f5`
  - Applied Patch Diff SHA-256: `5b4616973947103c90db3baad2502d1ac62b07340236f0ec5e3e4536e819deac`
  - Output CSV SHA-256: `976c0037767a6285d10de1815f95c1228254341c8706e57388351200cf1a1056` (`311,9 MB`)
- **Ortak Parametreler:** `flow_timeout_s = 120`, `activity_timeout_s = 5`, `apply_output_patches.py` SHA-256: `c8b732bdd4075937f225e254f5e86b8a3733ba4e52e0cb397945efc0bece9f9e`.

### 2.2 Altyapı Optimizasyonları ve Aşama Süreleri
- **9p/NTFS → Yerel `ext4` Staging (`docker/cicflowmeter/entrypoint.sh`):** `libpcap` 1 KB okuma (`7,4 MB/sn`) ve `InsertCsvRow` akış başına `open/write/close` darboğazı, `dd bs=4M` (`233 MB/sn`) + konteyner içi `/tmp` staging ile Java koduna dokunulmadan **~30× hızlandırıldı** (~2 saat/çıkarıcı → ~4–5 dk/çıkarıcı).
- **6 GiB G1GC Heap (`JAVA_OPTS="-Xms1g -Xmx6g -XX:+UseG1GC"`):** Extractor B'nin tamamlanmış TCP akışlarını 5'li yeniden kullanımına veya EOF'a kadar `currentFlows` içinde tutması nedeniyle `~1,9 GiB` varsayılan heap'te oluşan `OutOfMemoryError` tamamen giderildi.

| Aşama | Süre | Çıktı Boyutu / Not |
|---|---:|---|
| `sezgi-cfm-b:pinned` (`bdd9644`) Docker derleme | `97 sn` | Gradle `installDist`, 0 hata |
| Extractor A (`9d91f721`) — 13,42 GB PCAP çıkarımı | `~240 sn` | `436,1 MB` (`692.703` akış) |
| Extractor B (`bdd9644`) — 13,42 GB PCAP çıkarımı | `307,80 sn` | `311,9 MB` (`496.779` akış) |
| Tam İP1 pilot boru hattı (`run-pilot`, 1.050 çift + 50 appendix) | `373,33 sn` | `669,8 MB` Parquet + `7,5 MB` bölme manifestosu |
| Otomatik test paketi (`pytest tests/ip1/ -v`) | `7–8 sn` | **37/37 geçti, 0 uyarı** |

### 2.3 Üretilen Veri Kümesi Çıktıları (`data/processed/wednesday/` ve `data/splits/`)
| Dosya | Boyut | İçerik |
|---|---:|---|
| `b_centric_dataset.parquet` | `105,3 MB` | İP2/İP3 birincil B merkezli tablo (`496.779 × 107`) |
| `matched_a_features.parquet` | `103,0 MB` | Eşleşen A özellikleri (`480.416` çift) |
| `deltas.parquet` | `422,8 MB` | Denklem (1) akışlı $\delta_j$ tablosu (`36.511.616` satır) |
| `matched_pairs.parquet` | `22,8 MB` | 1:1 eşleşme indeksi (`480.416` çift) |
| `unmatched_a_e2.parquet` | `7,9 MB` | E2 analizi için eşleşmeyen A parçaları (`212.287` satır) |
| `verified_errors.parquet` | `0,9 MB` | Bağımsız `dpkt` 5'li hakemlik sonuçları (`138.600` satır = A+B) |
| `unmatched_a_appendix_audit.parquet` | `4,1 KB` | `50` adet `tcp_appendix` bağımsız `dpkt` sınır denetimi |
| `pilot_wednesday_split_manifest.csv.gz` | `7,5 MB` | Sızıntısız 60/20/20 oturum bölme manifestosu (Git'te sürümlü) |

---

## Bölüm 3: Başarı Ölçütleri ve Onay Koşulları Tablosu

| Kod / Koşul | Ölçüt Tanımı | Hedef / Eşik | Gerçekleşen (Çarşamba Pilot) | Durum |
|---|---|---|---|---|
| **S1** | Sabit commit'li Docker çıkarıcı sayısı | ≥ 2 (A + B) | `2` (`9d91f721` + `bdd9644`, tam provenance + `acf4e47c` arşivli) | **GEÇTİ** |
| **Engelleyici Kontrol** | B ↔ DistriNet satır farkı & tekil özellik uyumu | ≤ %1 satır, her özellik ≥ %99 | `%0,0278` satır, min `%99,79` (`0` özellik < %99), birlikte `%99,70` | **GEÇTİ** |
| **S2** | Akış eşleşme oranı (B→A, TÜBİTAK hedefi) | ≥ %90,00 | **%96,71** (B→A), `%69,35` (A→B), tam kardinalite raporlu | **GEÇTİ** |
| **S3** | Bağımsız `dpkt` paket düzeyinde doğrulanmış akış | ≥ 1.000 çift | **1.050** doğrulanmış çift (`0` öz-denetim hatası) + `50` appendix | **GEÇTİ** |
| **Koşul 11 (Test)** | Tarafsız test çifti & tolerans aşan test hedefi | ≥ 300 tarafsız; ≥ 100 aşım | **315** doğrulanmış tarafsız test; **315** tolerans aşımı (`shortfall = 0`) | **GEÇTİ** |
| **S4** | Kanonik özellik sözleşmesi | Repoda sürümlü, tanımlayıcılar yasak | `contracts/feature_contract.yaml` `v1.0.0` (`76` özellik, `non_canonical_extra_columns` ayrı) | **GEÇTİ** |
| **S5** | Sızıntısız 60/20/20 oturum+zaman bölmesi | 0 grup sızıntısı, repoda sürümlü | `0` sızıntı (`495.218` grup), `pilot_wednesday_split_manifest.csv.gz` | **GEÇTİ** |
| **Koşul 7** | B otomatik doğru sayılmadan 5'li hakemlik | Bağımsız `dpkt`, çözülemeyen `needs_review` | `156 b_error` + `859 both_error_agree` + `24 three_way_disagree` korundu | **GEÇTİ** |
| **Test & Hijyen** | Smoke test + tam `pytest` + atomik Git commit'leri | 0 hata, tek yazar, 0 AI ortak yazar | Smoke test 0 hata, **37/37 pytest** (0 uyarı), tüm commit'ler `Mustafa-Aydin69` | **GEÇTİ** |
