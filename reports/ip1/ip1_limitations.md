# İP1 Bilimsel ve Teknik Sınırlılıklar Raporu (`ip1_limitations.md`)

Bu belge, İP1 haftalık referans veri kümesinin (`CIC-IDS2017`, 5 iş günü) dürüst metodolojik sınırlarını ve İP2/İP3 deney tasarımlarında dikkat edilmesi gereken kısıtları açıkça kayıt altına alır.

---

## 1. Veri Kümesi Yapısı ve Sınıf Dağılımı Sınırlılıkları (Rastgele Bölmeyle Gizlenmemiştir)
- **Tek güne yığılmış saldırı aileleri:** CIC-IDS2017'de her saldırı ailesi neredeyse tamamen tek bir günde üretilmiştir (ör. `FTP/SSH-Patator` yalnızca Salı; `DoS Hulk/GoldenEye/slowloris/Slowhttptest` ve `Heartbleed` yalnızca Çarşamba; `Web Attack` ve `Infiltration` yalnızca Perşembe; `Bot`, `PortScan`, `DDoS` yalnızca Cuma). Oturum + zaman bütünlüğünü koruyan kronolojik bölmede bu yapı korunmuş, rastgele bölme ile yapay olarak gizlenmemiştir.
- **Aşırı nadir sınıflarda test temsili (`reports/ip1/weekly_class_distribution.csv`):**
  - **`Heartbleed` (`11` akış toplam):** Kronolojik oturum bütünlüğü korunduğu için tüm `11` akış `train` kümesinde kalmıştır (`val = 0`, `test = 0`). Bu sınıf için çok-sınıflı test genellemesi iddia edilemez.
  - **`Infiltration - Attempted` (`16` akış):** `train = 15`, `val = 0`, `test = 1`.
  - **`SSH-Patator - Attempted` (`8` akış):** `train = 5`, `val = 2`, `test = 1`.
  - **`FTP-Patator - Attempted` (`11` akış):** `train = 7`, `val = 2`, `test = 2`.
  - **`Web Attack - Sql Injection` (`12` akış):** `train = 8`, `val = 2`, `test = 2`.
- **Sonuç:** İP2 ve İP3 değerlendirmelerinde ikili (`Benign` vs `Attack`) ve yeterli destekli saldırı aileleri birincil metrik olmalı; nadir sınıflar destek sayısı (`n`) ile birlikte ayrıca raporlanmalıdır.

## 2. Çarşamba Pilot Günü ve Bağımsız Test İzolasyonu
- Çarşamba pilotunda örneklenip incelenen `1.101` oturum grubunun tamamı haftalık `test` kümesinden çıkarılmıştır (`pilot_inspected_flows_in_weekly_test = 0`, `109` grup `val`'a taşınmıştır).
- Ancak `DoS Hulk`, `DoS GoldenEye`, `DoS slowloris` ve `DoS Slowhttptest` saldırıları yalnızca Çarşamba gününde bulunduğu için bu saldırıların **daha önce incelenmemiş** `35.399` Çarşamba akışı haftalık `test` kümesinde yer almaktadır (`pilot_day_session = True`, `pilot_inspected_session = False`). İP2/İP3'te istenirse `pilot_day_session == False` filtresiyle tamamen Çarşamba-dışı hassasiyet analizi de kolayca yapılabilir.

## 3. Bağımsız `dpkt` ile Doğrulanamayan 10 Kanonik Özellik
- `6` bulk özelliği (`fwd/bwd_byts_b_avg`, `fwd/bwd_pkts_b_avg`, `fwd/bwd_blk_rate_avg`) ve `4` subflow özelliği (`subflow_fwd/bwd_pkts`, `subflow_fwd/bwd_byts`), protokol-tanımlı değil CICFlowMeter durum makinesi / tam sayı yuvarlama tanımlı olduğu için `verifiable = false` olarak işaretlenmiştir (`reports/ip1/weekly_feature_verifiability_matrix.csv`).
- Bu 10 özellik için yalnızca $\delta_j$ uyumsuzlukları mevcuttur; İP3'te doğrulanmış gerçek hata etiketi (`a_error`/`b_error`) olarak kullanılamazlar.

## 4. Her İki Çıkarıcıda Kalan Artık Hatalar ve `needs_review` Kovası
- `init_bwd_win_byts` (`%30,95` haftalık `needs_review`, `281 b_error`) ve `fwd_act_data_pkts` (`%52,89` haftalık `needs_review`, `2.778 both_error_agree`) özellikleri hem Extractor A (`9d91f721`) hem Extractor B (`bdd9644`) kaynak kodunda bilinen artık hatalar içerir (`reports/ip1/known_extractor_issues.md`).
- Bu iki özellik nedeniyle `5.254` doğrulanmış çiftin `4.384`'ü satır düzeyinde `verified_needs_review` olarak işaretlenmiştir; **`verified_clean` (`567` akış)** kümesi `weekly_verified_clean_reference.parquet` altında ayrı tutulmuştur. `needs_review` kayıtları İP2/İP3'te kesin doğru veya kesin hatalı olarak kullanılmamalıdır.

## 5. DistriNet Referans CSV Sürüm Farkları (CNS 2022 vs WTMC 2021 `bdd9644`)
- Referans `monday..friday.csv` dosyaları DistriNet'in CNS 2022 sürümüdür (`91` sütun). Ek `5` CNS 2022 özelliği (`Fwd/Bwd RST Flags`, `ICMP Code/Type`, `Total TCP Flow Time`) kanonik 76 özellik dışında `non_canonical_extra_columns` olarak belgelenmiştir.
- CNS 2022'nin tek paketli / 0-süreli akışları sıfırlaması (`c9d0050`) ile ICMP akış desteği (`PR #9`) nedeniyle her günde `~40–180` satır (`%0,023–%0,081`) ve `~68` tek paketli akışta `NaN/Inf` farkı oluşmaktadır; bu fark tüm günlerde `≤ %1` satır ve `≥ %99` tekil özellik kapılarının çok altında kalmıştır.

## 6. Örnekleme ve Genelleme Sınırı
- `5.254` doğrulanmış akış çifti (`3.409` tarafsız + `1.845` hata-zenginleştirilmiş), tüm `2.100.814` akışın `%0,25`'idir. Doğrulama hata oranları tarafsız (`unbiased`) ve zenginleştirilmiş (`error_enriched`) olarak ayrı raporlanır; tek bir günün (ör. DoS ağırlıklı Çarşamba'nın) hata oranı tüm haftaya veya başka ağ ortamlarına doğrudan genellenemez.
- `sample_oversample_ratio = 0,05` tamponu ilk Çarşamba pilotunda gözlenen öz-denetim firesinden (`pair_0349258`) öğrenilip kalan 4 gün için önceden sabitlenmiş bir protokol iyileştirmesidir.
