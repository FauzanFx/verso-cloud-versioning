# Panduan Operasional, Pengujian Terukur, dan Skenario Demo
## Cloud Data Versioning (MongoDB NoSQL + SeaweedFS S3 + WireGuard VPN)

Dokumen ini berisi panduan lengkap untuk mengoperasikan sistem, menjalankan **Skenario Demo (Bagian 21 PRD)**, serta mengeksekusi **7 Rencana Pengujian (Bagian 14 & 15 PRD)** untuk pengumpulan data laporan dan presentasi.

---

## 1. Informasi Akses & Kredensial

### A. URL Akses Layanan
1. **URL HTTPS Internet Publik Permanen (Ngrok Static Domain):**
   - **`https://deflate-moonlit-breeding.ngrok-free.dev`**
   *(URL ini bersifat **permanen / tidak berubah** walaupun VM di-restart, dan bisa dibuka oleh siapa saja dari internet lewat HP/Laptop tanpa VPN).*
2. **URL Lokal / Tailscale (Pengguna Umum):**
   - `https://100.111.95.33`
3. **URL Panel Admin & Monitoring (WAJIB VPN WireGuard `10.8.0.0/24`):**
   - `https://10.8.0.1/admin`
   *(Jika dibuka lewat URL publik atau IP non-WireGuard, sistem otomatis menolak dengan **403 Forbidden**).*

### B. Akun Administrator Bawaan
- **Username:** `admin`
- **Password:** `AdminCloud2026!`
*(Akun pengguna biasa dapat didaftarkan langsung melalui tab **Daftar Akun Baru** di halaman utama).*

### C. Cara Mengaktifkan VPN WireGuard di Laptop Anda
File konfigurasi klien VPN WireGuard telah dibuat di:
`/home/arvin/cloud-data-versioning/wireguard-admin-client.conf`

- Tampilkan isi konfigurasi atau QR Code di terminal:
  ```bash
  cat /home/arvin/cloud-data-versioning/wireguard-admin-client.conf
  qrencode -t ansiutf8 < /home/arvin/cloud-data-versioning/wireguard-admin-client.conf
  ```
- Impor file `wireguard-admin-client.conf` ke aplikasi **WireGuard** di laptop Anda (atau jalankan `sudo wg-quick up ./wireguard-admin-client.conf` di Linux).
- Karena `AllowedIPs = 10.8.0.0/24`, menyalakan/mematikan VPN WireGuard **tidak akan memutus** koneksi SSH Tailscale maupun internet Anda.

---

## 2. Langkah Demi Langkah Skenario Demo (Bagian 21 PRD)

1. **Upload File Baru (`v1`) & Ekstraksi Metadata Big Data:**
   - Login sebagai pengguna biasa, lalu unggah `tugas.docx` atau file dataset `.csv`.
   - File muncul sebagai **v1**. Klik **Riwayat & Metadata** untuk melihat hash **SHA-256**, lokasi objek `objects/<sha256>`, serta hasil ekstraksi metadata otomatis (`storage_metadata.extracted_attributes`).
2. **Overwrite & Deteksi File Identik:**
   - Unggah lagi file `tugas.docx` yang **belum diedit** $\rightarrow$ sistem mendeteksi hash SHA-256 identik dan memberi notifikasi bahwa versi baru tidak dibuat.
   - Edit isi `tugas.docx` di laptop lalu unggah ulang dengan nama yang sama $\rightarrow$ sistem menyimpan versi baru **v2**, sedangkan **v1** tetap utuh.
3. **Rename Tanpa Menambah Versi:**
   - Klik tombol **Rename** pada `tugas.docx`, ubah menjadi `tugas_final.docx`.
   - Nomor versi tetap **v2** dan objek di SeaweedFS tidak disalin ulang, tetapi di dalam **Riwayat & Metadata** tercatat log aksi `rename`.
4. **Restore Versi Lama Tanpa Menyalin Ulang Fisik File:**
   - Buka **Riwayat & Metadata**, pilih **v1**, lalu klik **Pulihkan (Restore ke v3)**.
   - Terbentuk **v3** yang menunjuk ke `storage_key` milik **v1** (`reference_count` bertambah menjadi `2`) dengan hash SHA-256 yang 100% identik.
5. **Hapus ke Tempat Sampah (Soft Delete) & Pulihkan:**
   - Klik **Hapus** pada `tugas_final.docx` $\rightarrow$ file berpindah ke tab **Tempat Sampah (Trash)**.
   - Buka tab **Tempat Sampah (Trash)**, lalu klik **Pulihkan** $\rightarrow$ file kembali aktif.
6. **Isolasi Keamanan Panel Admin via VPN WireGuard:**
   - Saat WireGuard mati, klik tombol **Panel Admin (VPN)** $\rightarrow$ muncul halaman **403 Forbidden — Akses Administrasi Diblokir**.
   - Aktifkan WireGuard di laptop Anda, lalu buka `https://10.8.0.1/admin` $\rightarrow$ Dashboard Admin & Monitoring terbuka lengkap dengan metrik paralel CPU, RAM, Disk, 10 Koleksi MongoDB, dan SeaweedFS.
7. **Uji Kedaluwarsa Link & Perbandingan Edge Cache:**
   - Di Panel Admin (`https://10.8.0.1/admin`), ubah **TTL Pre-signed URL** menjadi `15` detik lalu simpan.
   - Kembali ke portal pengguna, klik **Unduh** pada file, lalu klik **Unduh via Nginx Edge Cache (`/s3-edge/`)**.
   - Tunggu >15 detik, lalu klik ulang link tersebut $\rightarrow$ ditolak (**403 Forbidden: Pre-signed URL has expired**).

---

## 3. Perintah Eksekusi 7 Rencana Pengujian (Bagian 14 & 15 PRD)

### Pengujian 1 & 2: Uji Kasus Tepi & Keamanan Validasi File (Magic Bytes & Malware/EICAR)
Jalankan perintah berikut untuk membuat file uji kasus tepi:
```bash
mkdir -p /tmp/data-uji
# 1. File Uji Malware Standar EICAR (Akan DITOLAK oleh Validator Keamanan)
echo 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > /tmp/data-uji/malware_test.csv

# 2. File Binary Executable Linux yang disamarkan menjadi .pdf (Akan DITOLAK oleh Magic Bytes Validator)
cp /bin/ls /tmp/data-uji/palsu_executable.pdf

# 3. Dataset CSV Valid untuk uji ekstraksi Big Data
printf "id,nama_produk,kategori,harga,stok\n1,Laptop Cloud,Elektronik,12500000,15\n2,Router WireGuard,Jaringan,850000,40\n3,SSD Server,Storage,2100000,25\n" > /tmp/data-uji/dataset_umkm.csv
```

### Pengujian 3: Uji Keamanan Jaringan (`nmap` & Fail2ban)
```bash
# A. Pindai port dari luar VPN vs di dalam VPN
nmap -Pn -p 22,80,443,4000,8333,8888,9333,27017 100.111.95.33

# B. Cek status Firewall UFW dan Jail Fail2ban SSH
sudo ufw status verbose
sudo fail2ban-client status sshd

# C. Simulasi pemblokiran IP penyerang di Fail2ban (tanpa memblokir IP Anda)
sudo fail2ban-client set sshd banip 203.0.113.99
sudo fail2ban-client status sshd
sudo fail2ban-client set sshd unbanip 203.0.113.99
```

### Pengujian 4: Uji Integritas Hash SHA-256
```bash
# Bandingkan hash SHA-256 file asli dengan yang tercatat di MongoDB
sha256sum /tmp/data-uji/dataset_umkm.csv
docker exec cdv-mongodb mongosh cloud_versioning --quiet --eval "db.versions.find({}, {version_number:1, sha256_hash:1, storage_key:1, restored_from_version:1}).toArray()"
```

### Pengujian 5: Uji Retensi Otomatis & Cold-Archive Tiering
```bash
# Memicu worker retensi secara langsung dan melihat hasilnya
docker exec cdv-app node -e "require('./dist/db').initDatabaseAndStorage().then(() => require('./dist/worker').runRetentionWorker('cli_test')).then(r => { console.log(JSON.stringify(r, null, 2)); process.exit(0); })"
```

### Pengujian 6: Uji Performa Dengan vs Tanpa Nginx Edge Cache (`curl -w`)
Jalankan skrip benchmark otomatis berikut untuk membandingkan waktu unduh `/s3-direct/` (Origin SeaweedFS) dan `/s3-edge/` (Nginx Proxy Cache `HIT`):
```bash
/home/arvin/cloud-data-versioning/scripts/benchmark-edge-cache.sh
```

### Pengujian 7: Uji Pemulihan Bencana / Disaster Recovery & Perhitungan RTO
```bash
sudo /home/arvin/cloud-data-versioning/scripts/uji-pemulihan.sh
```
