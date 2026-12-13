# Bilinen Çıkarıcı Hataları Raporu (`known_extractor_issues.md`)

- **Kapsam:** Extractor A (`ahlashkari/CICFlowMeter` @ `9d91f721cc3ef588f0d82ec0f19970660904812b`) ve Extractor B (`GintsEngelen/CICFlowMeter` @ `bdd9644d446a962dde63e44fc960d5523cf5a8f3`).
- **Metodolojik İlke (Koşul 8):** A ve B commit'leri sabittir; burada belgelenen artık hatalar çıkarıcı Java kaynak kodunda **düzeltilmemiştir**. Bağımsız `dpkt` doğrulaması bu hataları `b_error` veya `needs_review` (`both_error_agree` / `three_way_disagree`) olarak izole eder ve İP2/İP3'te kesin doğru ya da kesin hatalı olarak körü körüne kullanılmasını engeller.

---

## 1. `init_bwd_win_byts` — Her Ters Pakette İlk TCP Penceresinin Üzerine Yazılması

### 1.1 Kaynak Kodu Kanıtı (`BasicFlow.java` — hem `9d91f721` hem `bdd9644`)
`BasicFlow.addPacket(BasicPacketInfo packet)` içinde ters yönde (`!Arrays.equals(this.src, packet.getSrc())`) gelen **her** TCP paketinde `Init_Win_bytes_backward` koşulsuz olarak üzerine yazılmaktadır:

```java
// src/main/java/cic/cs/unb/ca/jnetpcap/BasicFlow.java (addPacket, backward branch)
Init_Win_bytes_backward = packet.getTCPWindow();
this.bwdPktStats.addValue((double) packet.getPayloadBytes());
this.bHeaderBytes += packet.getHeaderBytes();
this.backward.add(packet);
```

*(Bu hata upstream `GintsEngelen/CICFlowMeter` deposunda ancak 20 Temmuz 2023 tarihli PR #14 / commit `2ad81fd` ile düzeltilmiştir.)*

### 1.2 Bağımsız `dpkt` Referans Tanımı (`src/sezgi/ip1/reference_features.py`)
```python
init_bwd_win = float(bwd[0].tcp_win) if (is_tcp and bwd) else 0.0
```
Bağımsız referans, özelliğin resmi tanımına uygun biçimde yalnızca **ilk ters yönlü TCP paketinin** pencere boyutunu alır; ters paket yoksa veya protokol TCP değilse `0.0` döndürür.

### 1.3 Çarşamba Pilot ve 5 Günlük Haftalık Gözlem + Minimum Yeniden Üretilebilir Örnekler
- **Çarşamba pilot (`n = 1.050`):** `492 both_correct`, `0 a_error`, **`151 b_error`**, **`386 both_error_agree`**, `21 three_way_disagree` (`%38,76` `needs_review`).
- **5 günlük haftalık toplam (`n = 5.254`):** `3.337 both_correct`, `10 a_error`, **`281 b_error`**, **`1.462 both_error_agree`**, `164 three_way_disagree` (**`%30,95` `needs_review`**; 5 günün tamamında `> %5` eşiğini aştı).

- **Örnek 1 (`b_error` — A ilk FIN'de erken kapandığı için ilk pencereyi korumuş, B sonraki RST/FIN paketinde üzerine yazmış):**
  - `pair_0033037` | `172.16.0.1:50092 -> 192.168.10.50:80` (TCP, `start=1499261611579586`, `end=1499261719258331`)
  - `x_a = 28960.0`, `x_b = 0.0`, `dpkt_ref_a = 28960.0`, `dpkt_ref_b = 28960.0` → **`b_error`**
- **Örnek 2 (`b_error`):**
  - `pair_0046721` | `172.16.0.1:48670 -> 192.168.10.50:80` (TCP, `start=1499262306043350`, `end=1499262311057643`)
  - `x_a = 28960.0`, `x_b = 227.0`, `dpkt_ref_a = 28960.0`, `dpkt_ref_b = 28960.0` → **`b_error`**
- **Örnek 3 (`both_error_agree` → `needs_review` — hem A hem B son ters paket penceresini yazmış):**
  - `pair_0010012` | `172.16.0.1:54380 -> 192.168.10.50:80` (TCP, `start=1499258951621685`, `end=1499259058643486`)
  - `x_a = 235.0`, `x_b = 235.0`, `dpkt_ref_a = 28960.0`, `dpkt_ref_b = 28960.0` → **`both_error_agree`**

---

## 2. `fwd_act_data_pkts` — İlk İleri Paketin Aktif Veri Paketi Sayımından Düşülmesi

### 2.1 Kaynak Kodu Kanıtı (`BasicFlow.java` — hem `9d91f721` hem `bdd9644`)
`BasicFlow.addPacket()` ileri yönde gelen 2. ve sonraki paketlerde `if (packet.getPayloadBytes() >= 1) { this.Act_data_pkt_forward++; }` kontrolünü çalıştırırken, **`BasicFlow.firstPacket()`** metodu ilk pakette bu artırımı **hiç yapmamaktadır**:

```java
// src/main/java/cic/cs/unb/ca/jnetpcap/BasicFlow.java (firstPacket, forward branch)
if (Arrays.equals(this.src, packet.getSrc())) {
    this.min_seg_size_forward = packet.getHeaderBytes();
    Init_Win_bytes_forward = packet.getTCPWindow();
    this.fwdPktStats.addValue((double) packet.getPayloadBytes());
    this.fHeaderBytes = packet.getHeaderBytes();
    this.forwardLastSeen = packet.getTimeStamp();
    this.forwardBytes += packet.getPayloadBytes();
    this.forward.add(packet);
    // BUG: if (packet.getPayloadBytes() >= 1) { this.Act_data_pkt_forward++; } EKSİK!
```

TCP bağlantıları genelde 0 bayt yüklü `SYN` ile başladığından çoğu TCP akışında gizli kalır; ancak ilk paketi yük taşıyan **tüm UDP (DNS/NTP) akışlarında** ve ortadan yakalanan TCP akışlarında hem A hem B sayıyı tam `1` eksik üretir.

### 2.2 Bağımsız `dpkt` Referans Tanımı (`src/sezgi/ip1/reference_features.py`)
```python
fwd_act_data = float(sum(1 for p in fwd if p.payload_len >= 1))
```

### 2.3 Çarşamba Pilot ve 5 Günlük Haftalık Gözlem + Minimum Yeniden Üretilebilir Örnekler
- **Çarşamba pilot (`n = 1.050`):** `576 both_correct`, `0 a_error`, `0 b_error`, **`473 both_error_agree`**, `1 three_way_disagree` (`%45,14` `needs_review`).
- **5 günlük haftalık toplam (`n = 5.254`):** `2.470 both_correct`, `5 a_error`, `0 b_error`, **`2.778 both_error_agree`**, `1 three_way_disagree` (**`%52,89` `needs_review`**; 5 günün tamamında `> %5` eşiğini aştı).

- **Örnek 1 (UDP/NTP — ilk paket yük taşıyor):**
  - `pair_0000226` | `192.168.10.12:123 -> 208.81.1.244:123` (UDP, `start=1499255137809565`, `end=1499255204852575`)
  - `x_a = 1.0`, `x_b = 1.0`, `dpkt_ref_a = 2.0`, `dpkt_ref_b = 2.0` → **`both_error_agree`**
- **Örnek 2 (TCP ortadan yakalanan akış — ilk paket yük taşıyor):**
  - `pair_0007819` | `198.252.206.25:443 -> 192.168.10.50:36522` (TCP, `start=1499258210774792`, `end=1499258210809492`)
  - `x_a = 0.0`, `x_b = 0.0`, `dpkt_ref_a = 1.0`, `dpkt_ref_b = 1.0` → **`both_error_agree`**

---

## 3. Gözlemlenen Nadir Akış Anahtarı Bozulması (UDP Port Takası — Öz-Denetim Koruması)

İlk `1.000` çiftlik Çarşamba pilot çalıştırmasında `pair_0349258` (`192.168.10.17:53 -> 192.168.10.3:10008`, UDP, `start=1499260870078511`) akışı bağımsız `dpkt` öz-denetiminde `0` paket eşleştiği için elenmiştir. İncelemede hemen `52 µs` önce biten `192.168.10.17:10008 -> 192.168.10.3:53` DNS akışının ardından gelen yanıt paketinde CICFlowMeter'ın IP adreslerini koruyup portları ters çevirdiği (PCAP'ta var olmayan hayali 5'li ürettiği) tespit edilmiştir. Bu olay `self_check_passed` korumasının gerekliliğini kanıtlamış ve haftalık protokol için `%5` ön-örnekleme tamponunun (`sample_oversample_ratio: 0.05`) sabitlenmesine gerekçe oluşturmuştur.
