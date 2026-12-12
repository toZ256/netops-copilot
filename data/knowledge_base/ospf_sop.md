## Troubleshooting OSPF Neighbor Stuck in INIT or EXSTART
### Symptom: %OSPF-5-ADJCHG or Area ID Mismatch
Jika dua router Cisco gagal membentuk adjacency OSPF dan Wireshark menunjukkan perbedaan Area ID pada paket Hello:
1. Periksa konfigurasi area pada masing-masing interface menggunakan `show ip ospf interface`.
2. Pastikan kedua router berada di Area yang sama, misalnya `network 10.1.1.0 0.0.0.255 area 0`.
3. Verifikasi kembali status neighbor dengan perintah `show ip ospf neighbor` hingga mencapai status `FULL`.
