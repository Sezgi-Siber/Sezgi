# SEZGİ — İP1 Çalışma Oturumu Devir Teslim Belgesi (`ip1_session_handover.md`)

- **Oturum Tarihi:** 13–14 Aralık 2026
- **Mevcut Faz:** İP1 Haftalık Referans Veri Kümesi Tamamlandı (İP1 Kapanış Denetimi & Ekip/Danışman Onayı Bekleniyor — İP2 Henüz Başlatılmadı)
- **Git Branch:** `ip1` (`origin/ip1` ile senkron; `main` ile birleştirilmedi; Draft PR açık)
- **Pilot Etiketi:** `ip1-wednesday-pilot-v1.0`

---

## 1. Projenin Amacı, Bilimsel Kapsamı ve TÜBİTAK 2209-A İlişkisi

**SEZGİ (*Feature-Reliability-Aware Network Intrusion Detection*)**, ağ saldırı tespit sistemlerinde (NIDS) kullanılan akış özelliklerinin "hatasız fiziksel ölçüm" değil, sezgisel kurallar uygulayan çıkarıcı yazılımların (ör. CICFlowMeter) hatalı olabilen çıktıları olduğu temel tezine dayanır.

- **Bağlayıcı Bilimsel Referans:** Yerel `2209/2209A_SON_YUKLENECEK.pdf` (Git dışında, değiştirilmez).
- **Korunan Bilimsel Çerçeve:** E1–E6 hata taksonomisi, Denklem (1) göreli uyumsuzluk ($\delta_j$), Lojistik Regresyon / Random Forest / XGBoost modelleri, konformal kalibrasyon, hata yayılım grafiği, SHAP ön elemesi, KKS, birleşik risk skoru $S(x)$ ve B0–B5 karşılaştırma yöntemleri aynen korunur.
- **Kesin Kapsam Dışı:** LLM tabanlı açıklama, otomatik trafik engelleme ve hasmane (adversarial) saldırılar proje kapsamına kesinlikle eklenmeyecektir.
- **Danışman Yönergesi:** Bitirme projesi kapsamında İP1, İP2 ve İP3 sırayla yürütülür; her iş paketi kapanış denetimi ve ekip onayı olmadan bir sonrakine geçilmez.

---

## 2. İP1 Kapsamında Tamamlanan Bütün Çalışmalar

1. **Tekrarlanabilir Altyapı:**
   - Python `3.11.18` tabanlı `sezgi` Conda ortamı (`environment.yml`, `pyproject.toml`).
   - İki ayrı sabitlenmiş Docker çıkarıcı imajı (`docker/cicflowmeter/Dockerfile`, `entrypoint.sh`, `patches/apply_output_patches.py`) — yalnızca çıktı biçimi yaması (`Start Epoch Us`, `End Epoch Us`, UTC); akış/özellik çıkarım mantığına ekip müdahalesi yok.
   - 12 modüllü `src/sezgi/ip1/` paketi (`config`, `contract`, `acquire`, `extract`, `label`, `match`, `delta`, `split`, `sample`, `pcap_reader`, `reference_features`, `adjudicate`, `dataset`, `cli`, `weekly`) ve **40/40 geçen `pytest`** test paketi (`tests/ip1/`).
2. **Çarşamba Pilotu (`ip1-wednesday-pilot-v1.0`):**
   - Önce `Wednesday-workingHours.pcap` üzerinde uçtan uca çalıştırıldı; Extractor B `acf4e47c` sürümünün DistriNet 2021 PR #1–#3 yamaları eksikliği nedeniyle engelleyici kapıda durması üzerine ekip onayıyla (Seçenek A) `bdd9644`'e uyumlaştırıldı ve önceki `acf4e47c` çıktıları arşivlendi.
   - Tüm pilot kapıları (`S1–S5`, `B ↔ DistriNet`, `test_unbiased ≥ 300`) geçildikten sonra `ip1-wednesday-pilot-v1.0` etiketiyle sabitlendi.
3. **5 Günlük Haftalık Genişletme ve Kapanış:**
   - `Monday`, `Tuesday`, `Thursday`, `Friday` ham PCAP + `.md5` ve DistriNet CSV dosyaları indirilip MD5/SHA-256 ile doğrulandı (`data/manifest.yaml`).
   - Her gün ayrı ayrı çalıştırıldı; **5 / 5 gün** tüm engelleyici kontrollerden geçti.
   - `src/sezgi/ip1/weekly.py` ile haftalık birleşik B merkezli veri kümesi, ayrı bağımsız doğrulanmış temiz referans tablosu, sıfırdan 60/20/20 haftalık oturum bölmesi (pilot-incelenmiş oturumlar testten izole edilerek) ve Bölüm D'deki **10 kapanış raporu** üretildi.

---

## 3. Çıkarıcı Sürüm ve Commit Bilgileri (Değiştirilmedi)

| Çıkarıcı | Repo & Sabit Commit | Docker İmajı & Digest | JAR SHA-256 | Şema |
|---|---|---|---|---|
| **Extractor A (Orijinal)** | `ahlashkari/CICFlowMeter` @ `9d91f721cc3ef588f0d82ec0f19970660904812b` | `sezgi-cfm-a:pinned` (`sha256:42673e11...`) | `21437216...` | 84 + 2 epoch = 86 sütun |
| **Extractor B (Engelen 2021)** | `GintsEngelen/CICFlowMeter` @ `bdd9644d446a962dde63e44fc960d5523cf5a8f3` | `sezgi-cfm-b:pinned` (`sha256:8ccb8ec9...`) | `7e25ed90...` | 84 + 2 epoch = 86 sütun |
| **Arşivlenen B (İlk Pilot)** | `GintsEngelen/CICFlowMeter` @ `acf4e47ca6cb186aaffc700de1bcbe87cab11c4a` | Arşiv: `reports/ip1/archive/extractor_b_acf4e47c/` | `8a371b19...` | 84 + 2 epoch = 86 sütun |

- Ortak parametreler: `flow_timeout_s = 120`, `activity_timeout_s = 5`, `OpenJDK 1.8.0_514`, `apply_output_patches.py` SHA-256: `c8b732bd...`.

---

## 4. Beş Günlük Veri Çıkarım, Engelleyici Kontrol ve Eşleme Sonuçları

| Gün | PCAP Boyut | Toplam Paket | A Akış | B Akış | DistriNet CSV | Satır Farkı (≤%1) | Min Özellik (≥%99) | 76 Birlikte | B→A (S2 ≥%90) | A→B (1:1) | S3 Doğrulanan | Durum |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **Monday** | 10,08 GiB | 11.709.971 | 529.918 | 371.749 | 371.624 | %0,034 | %99,79 | %99,76 | %99,73 | %69,97 | 1.048 / 1.050 | **GEÇTİ** |
| **Tuesday** | 10,29 GiB | 11.551.954 | 445.908 | 322.003 | 322.078 | %0,023 | %99,79 | %99,75 | %99,68 | %71,98 | 1.053 / 1.054 | **GEÇTİ** |
| **Wednesday** | 12,50 GiB | 13.788.878 | 692.703 | 496.779 | 496.641 | %0,028 | %99,79 | %99,70 | %96,71 | %69,35 | 1.050 / 1.050 | **GEÇTİ** |
| **Thursday** | 7,73 GiB | 9.322.025 | 458.967 | 362.368 | 362.076 | %0,081 | %99,77 | %99,71 | %97,80 | %77,22 | 1.054 / 1.054 | **GEÇTİ** |
| **Friday** | 8,23 GiB | 9.997.874 | 703.283 | 547.915 | 547.557 | %0,065 | %99,85 | %99,83 | %97,46 | %75,93 | 1.049 / 1.050 | **GEÇTİ** |
| **TOPLAM** | **48,83 GiB** | **56.370.702** | **2.830.779** | **2.100.814** | **2.099.976** | **%0,040** | **≥ %99,77** | **≥ %99,70** | **%98,08** | **%72,79** | **5.254** | **5/5 GEÇTİ** |

- **Kardinalite (Haftalık):** `1.416.585` bire bir (`1:1`), `624.739` bire çok (`1 B → çok A`), `18.529` çoka bir (`çok B → 1 A`), `676` çoka çok; `770.250` eşleşmeyen A akışının tamamı (`668.287 tcp_appendix` + `101.963 split_flow`) kapsayıcı B akışına aralık bağlıdır (`0` yetim A, `196` yetim B).

---

## 5. Alınan Teknik/Metodolojik Kararlar ve Karşılaşılan Sorunların Çözümleri

### Temel Kararlar
1. **Extractor B → `bdd9644` uyumlaştırması (Ekip Onayı — Seçenek A):** `acf4e47c` sürümünde yalnızca DistriNet 2021 PR #1–#3 kapsamındaki 11 özellik `%99` altında kaldığı için `bdd9644`'e geçildi (84 sütun şeması korundu, `acf4e47c` silinmeden arşivlendi).
2. **`non_canonical_extra_columns` ayrımı:** Referans CNS 2022 DistriNet CSV'lerindeki 5 ek özellik (`Fwd/Bwd RST Flags`, `ICMP Code/Type`, `Total TCP Flow Time`) ve `id`/`Attempted Category` sütunları `ignored_duplicate_columns` yerine ayrı `non_canonical_extra_columns` alanında belgelendi.
3. **Pilot öğrenimi `%5` ön-örnekleme tamponu (`sample_oversample_ratio: 0.05`):** İlk Çarşamba pilotunda tek bir UDP port-takası kaydı (`pair_0349258`) öz-denetimden elenip S3'ü `999/1.000` bıraktığı için `%5` tampon eklendi ve sonraki 4 gün için önceden sabitlendi (Monday'de `2`, Tuesday'de `1`, Friday'de `1` fire kaydına karşı S3'ü korudu).
4. **Sıfırdan haftalık 60/20/20 bölme + pilot izolasyonu:** Pilot bölmeleri birleştirilmedi; `2.083.032` oturum grubu üzerinde sıfırdan kronolojik bölme üretildi ve Çarşamba pilotunda incelenen `1.101` oturum grubunun tamamı test kümesinden izole edildi (`pilot_inspected_flows_in_weekly_test = 0`, `109` grup `val`'a taşındı).

### İP1 Kapanışında Onaylanan İP2/İP3 Metodolojik Kararları (14 Aralık 2026)

5. **Karar 1 — Özellik Düzeyinde Maskeleme (Onaylandı — 14 Aralık 2026):**
   - İP2 ve İP3 kapsamında yalnızca `567` satırlık `verified_clean` alt kümesiyle sınırlı kalmak yerine bağımsız doğrulama sonuçlarına dayalı **özellik düzeyinde maskeleme** yaklaşımı kullanılabilir.
   - **Bağlayıcı koşullar:**
     - `needs_review` değerleri temiz veya hatalı olarak kabul edilmeyecektir.
     - `b_error` değerleri temiz referans olarak kullanılmayacaktır.
     - `a_error` durumunda B değeri yalnızca bağımsız doğrulamayla destekleniyorsa temiz kabul edilecektir.
     - Doğrulanamayan `10` özellik (`6` bulk + `4` subflow) ayrı statüde tutulacaktır.
     - Doğrulanmamış B değerleri kesin temiz referans olarak etiketlenmeyecektir.
     - İP2 enjeksiyonlarında kök neden ve etkilenen bağımlı özelliklerin başlangıç değerlerinin güvenilirliği kontrol edilecektir.
     - İP3 koşullu regresyon modellerinde hem hedef özelliğin hem de tahmin edici özelliklerin güvenilirliği dikkate alınacaktır.
     - Bağımsız doğrulama maskeleri çalışma zamanı model girdisi olarak kullanılmayacaktır.
     - Eğitim, kalibrasyon ve test bölmelerindeki özellik bazlı kullanılabilir örnek sayıları ayrı raporlanacaktır.
     - `567` `verified_clean` akış korunacak ve yüksek güvenilirlikli kontrol alt kümesi olarak ayrıca değerlendirilecektir.
     - Özellik düzeyinde maskelemenin oluşturabileceği örneklem seçilim yanlılığı incelenecektir.
   - Bu yöntem İP2 ve İP3 tasarım belgelerinde açıkça tanımlanıp danışman değerlendirmesine sunulacaktır.

6. **Karar 2 — Nadir Saldırı Sınıfları (Onaylandı — 14 Aralık 2026):**
   - Mevcut oturum ve zaman bütünlüğüne dayalı haftalık veri bölmesi (`data/splits/weekly_split_manifest.csv.gz`) aynen korunacaktır.
   - `Heartbleed` sınıfının `11` örneğinin yalnızca eğitim kümesinde bulunması kabul edilen bir veri kümesi sınırlılığıdır.
   - Test temsilini yapay olarak sağlamak için oturum bütünlüğü bozulmayacak, yeniden rastgele bölme yapılmayacak ve test performansına ilişkin desteklenmeyen iddialarda bulunulmayacaktır.
   - Çok sınıflı değerlendirmelerde test desteği bulunmayan sınıflar açıkça işaretlenecek ve metrik hesaplama politikası belgelenecektir.

### Çözülen Teknik Problemler
- **Windows `SEZGİ` klasör adı (`\u0130`):** `pip install -e .` Windows `cp1252` `.pth` hatası verdi → `pyproject.toml` `pythonpath = ["src"]` + `$env:PYTHONPATH = "src"` ile çözüldü.
- **Docker OpenJDK 11 / `unzip` zip-bomb / `jnetpcap` JNI hataları:** `JAVA_HOME` OpenJDK 8'e sabitlendi, `./gradlew installDist` kullanıldı, `libpcap.so -> libpcap.so.0.8` sembolik bağı ve `/etc/ld.so.conf.d/cicflowmeter.conf` + `ldconfig` eklendi.
- **9p/NTFS 31× I/O yavaşlığı:** `entrypoint.sh` içinde `dd bs=4M` ile yerel `ext4` `/tmp` staging eklendi (~2 saat/çıkarıcı → ~4–5 dk/çıkarıcı, bit düzeyinde birebir aynı CSV SHA-256).
- **Extractor B `OutOfMemoryError`:** `acf4e47c`/`bdd9644` tamamlanan TCP akışlarını `currentFlows`'da tuttuğu için `entrypoint.sh` içine `JAVA_OPTS="-Xms1g -Xmx6g -XX:+UseG1GC"` eklendi (Java koduna dokunulmadan).

---

## 6. Bağımsız `dpkt` Doğrulama, Bilinen Hatalar ve Sınırlılıklar

- **Haftalık 5'li Hakemlik (`5.254` çift × `66` doğrulanabilir özellik = `346.856` hücre):**
  - `unbiased` (`225.020` hücre): `197.845 both_correct` (%87,92), `23.987 a_error` (%10,66), `219 b_error` (%0,10), `2.755 both_error_agree` (%1,22), `122 three_way_disagree` (%0,05).
  - `error_enriched` (`121.836` hücre): `106.989 both_correct` (%87,81), `13.165 a_error` (%10,81), `104 b_error` (%0,09), `1.510 both_error_agree` (%1,24), `68 three_way_disagree` (%0,06).
- **5 günün tamamında `> %5` `needs_review` aşan 2 kaynak-doğrulanmış artık hata (`reports/ip1/known_extractor_issues.md`):**
  1. `fwd_act_data_pkts` (`%52,89` `needs_review`, `2.778 both_error_agree`) — `BasicFlow.firstPacket()` ilk ileri paketi saymıyor.
  2. `init_bwd_win_byts` (`%30,95` `needs_review`, `281 b_error`, `1.462 both_error_agree`) — `BasicFlow.addPacket()` her ters pakette pencereyi üzerine yazıyor.
  - Diğer `64 / 66` doğrulanabilir özellikte haftalık `needs_review ≤ %0,30`.
- **Doğrulanamayan 10 kanonik özellik (`reports/ip1/weekly_feature_verifiability_matrix.csv`):** `6` bulk + `4` subflow özelliği; yalnızca $\delta_j$ analizi için kullanılır, doğrulanmış gerçek hata etiketi atanmaz.
- **Sınırlılıklar (`reports/ip1/ip1_limitations.md`):** Tek-gün saldırı yoğunlaşması, aşırı nadir sınıflar (`Heartbleed` `11/0/0`, `SSH-Patator - Attempted` `5/2/1`, `Web Attack - Sql Injection` `8/2/2`), yalnızca `567` satırın tüm 66 özellikte sıfır `needs_review` / sıfır `b_error` ile `verified_clean` olması (`4.384` satır `verified_needs_review` — özellikle iki artık hata nedeniyle), ve `35.399` incelenmemiş Çarşamba akışının haftalık testte bulunması (`pilot_day_session = True`, `pilot_inspected_session = False`).

---

## 7. Veri Kümelerinin Konumları, Boyutları ve Kullanım Amaçları

| Konum (Repo Göreli) | Boyut | Git Durumu | Kullanım Amacı |
|---|---:|---|---|
| `data/raw/{monday..friday}/*.pcap` + `.md5` + `*.csv` | `~50,0 GiB` | Git dışı (`manifest.yaml` sürümlü) | Ham CIC-IDS2017 PCAP'ler ve DistriNet CNS 2022 referans CSV'leri |
| `data/interim/{monday..friday}/extractor_{a,b}/*.csv` | `~3,1 GiB` | Git dışı | Sabit Docker A ve B çıkarıcı CSV çıktıları |
| `data/archive/extractor_b_acf4e47c/` | `~312 MB` | Git dışı | Arşivlenen ilk pilot `acf4e47c` B çıktısı |
| `data/processed/weekly/weekly_b_centric_dataset.parquet` | `472,7 MB` | Git dışı | İP2/İP3 birincil B merkezli tablo (`2.100.814` satır, `verification_status` + `weekly_split` + `pilot_inspected_session`) |
| `data/processed/weekly/weekly_verified_clean_reference.parquet` | `157 KB` | Git dışı | Yalnızca bağımsız doğrulanmış temiz referans (`567` akış, sıfır `needs_review`/`b_error`) |
| `data/processed/weekly/weekly_verified_errors.parquet` | `4,1 MB` | Git dışı | `5.254` çift × `66` özellik A+B 5'li `dpkt` hakemlik tablosu |
| `data/processed/weekly/weekly_unmatched_a_e2.parquet` | `31,8 MB` | Git dışı | İP2 E2 analizi için `770.250` eşleşmeyen A parçası (`tcp_appendix` + `split_flow`) |
| `data/processed/weekly/weekly_unmatched_a_appendix_audit.parquet` | `6,7 KB` | Git dışı | `250` adet `tcp_appendix` bağımsız `dpkt` sınır denetimi |
| `data/splits/weekly_split_manifest.csv.gz` | `32,8 MB` | **Git'te sürümlü** | Sızıntısız 60/20/20 haftalık oturum bölme manifestosu (`2.083.032` grup) |
| `reports/ip1/*` | `~180 KB` | **Git'te sürümlü** | Bölüm D'deki tüm 10 haftalık kapanış raporu + günlük raporlar + `acf4e47c` arşivi |

---

## 8. Git, Test ve Başarı Ölçütleri Durumu

- **Branch:** `ip1` (`origin/ip1` ile birebir senkron; `main` `dfecdee` üzerinde dokunulmamış).
- **Tag:** `ip1-wednesday-pilot-v1.0` (`b06e9b4` — Çarşamba pilot v1.0).
- **Pull Request:** `main ← ip1` Draft PR açık (henüz merge edilmedi).
- **Testler:** `pytest tests/ip1/ -v` → **40 passed, 0 failed, 0 warnings** (`3,50 sn`).
- **Başarı Ölçütleri (2209-A):** S1 (**GEÇTİ**), B ↔ DistriNet (**5/5 GEÇTİ**), S2 (**%98,08 ≥ %90 GEÇTİ**), S3 (**5.254 ≥ 1.000 GEÇTİ**), S4 (**GEÇTİ**), S5 (**0 sızıntı, 0 pilot-incelenmiş test GEÇTİ**).

---

## 9. Açık Kalan Bilimsel Denetim Maddeleri ve Bir Sonraki Oturumun Başlangıç Noktası

Bir sonraki çalışma oturumunda **sırasıyla** ele alınacak bekleyen görevler (bu oturumda başlatılmamıştır):

1. [ ] **İP1 nihai bilimsel kapanış denetimi:** `reports/ip1/weekly_ip1_report.md`, `weekly_gate_report.json`, `weekly_class_distribution.csv`, `known_extractor_issues.md` ve `ip1_limitations.md` dosyalarının ekip ve danışman tarafından incelenmesi.
2. [ ] **Haftalık veri bölmesi ve doğrulama örneklemlerinin kontrolü:** `weekly_split_manifest.csv.gz` (`0` sızıntı, `0` pilot-incelenmiş test akışı) ile `unbiased` / `error_enriched` ayrımının ve nadir sınıfların (`Heartbleed`, `Web Attack - Sql Injection`) değerlendirilmesi.
3. [x] **`567` doğrulanmış temiz akış ve özellik düzeyinde maskeleme kararı:** Onaylandı (14 Aralık 2026 — Karar 1); bir sonraki oturumda İP2/İP3 tasarım belgelerinde 11 bağlayıcı koşuluyla tanımlanacak ve `567` `verified_clean` kontrol alt kümesi ayrıca değerlendirilecek.
4. [x] **Nadir saldırı sınıfları ve haftalık bölmenin korunması kararı:** Onaylandı (14 Aralık 2026 — Karar 2); `weekly_split_manifest.csv.gz` korunacak, test desteği bulunmayan sınıflar (`Heartbleed`) açıkça işaretlenecek.
5. [ ] **İP1 kapanış onayı ve Draft PR merge kararı:** Ekip ve danışman nihai kapanış onayı sonrası `ip1` → `main` merge edilmesi.
6. [ ] **İP2 brainstorming ve tasarım:** `brainstorming` süreci ile E1–E6 hata taksonomisi, hata enjeksiyonu, Karar 1 maskeleme kuralları ve referans modelleme tasarım dokümanının hazırlanması.
7. [ ] **İP2 implementasyon planı:** `writing-plans` ile adım adım TDD planının oluşturulup onaylanması.
8. [ ] **Kontrollü hata enjeksiyon kütüphanesinin geliştirilmesi:** İP1'de ölçülen gerçek hata dağılımlarına dayalı kontrollü E1–E6 enjeksiyon mekanizması.
9. [ ] **Referans modellerin eğitimi:** Lojistik Regresyon, Random Forest ve XGBoost modellerinin `weekly_split_manifest.csv.gz` üzerinde sızıntısız eğitimi ve değerlendirmesi.

### Yeni Oturum Başlangıç Komutları (Referans)
```powershell
conda activate sezgi
$env:PYTHONPATH = "src"
git status
python -X utf8 -m pytest tests/ip1/ -v
```
