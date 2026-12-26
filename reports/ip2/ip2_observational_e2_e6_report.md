# İP2 Gözlemsel E2 ve E6 Raporu (`ip2_observational_e2_e6_report.md`)

Bu rapor, `2209A_SON_YUKLENECEK.pdf` Bölüm 2.4 gereği sentetik olarak **enjekte edilmeyen** `E2` (akış sınırı bölünme/birleşme) ve `E6` (yakalama kaynaklı bozulma) hata türlerinin İP1 çoklu-çıkarıcı çıktılarındaki gözlemsel özetini sunar.

## 1. E2 — Akış Sınırı Parçalanması (`weekly_unmatched_a_e2.parquet`)
- Toplam eşleşmeyen A akış parçası: **770,250**

### Gün Bazında Dağılım
```
unmatched_reason  split_flow  tcp_appendix
day                                       
friday                 28772        140518
monday                   565        158592
thursday                 419        104147
tuesday                   70        124880
wednesday              72137        140150
```

### Haftalık Bölme Bazında Dağılım
```
unmatched_reason  split_flow  tcp_appendix
weekly_split                              
test                   11632        130827
train                  70254        431010
val                    20077        106450
```

## 2. Gerçek Çıkarıcı Uyumsuzlukları (A vs B — En Sık Doğrulanmış `a_error` Özellikleri)
```
feature
idle_mean        5254
idle_max         5254
pkt_len_mean     4278
pkt_len_std      4274
pkt_len_var      4274
idle_min         3993
pkt_size_avg     2792
down_up_ratio    1796
fwd_psh_flags    1746
bwd_psh_flags    1713
```

## 3. Bilimsel Not (E6)
- CIC-IDS2017 ham PCAP kayıtları üzerinde sentetik paket kaybı veya kesik yakalama (E6) enjekte edilmemiştir; gerçek PCAP zaman damgası geri gitmeleri (`flow_duration < 0`: 31 akış, `flow_iat_min < 0`: 2.922 akış) gözlemsel yakalama artefaktı olarak belgelenmiştir.
