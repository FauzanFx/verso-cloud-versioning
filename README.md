# Verso — Cloud Data Versioning & Integrated Network Infrastructure

**Verso** adalah sistem *Cloud Data Versioning* untuk pengelolaan dataset kolaboratif berbasis **Content-Addressable Storage (CAS) SHA-256**, dilengkapi infrastruktur jaringan dan server terintegrasi (**Bind9 Private DNS**, **WireGuard VPN**, **Nginx Reverse Proxy & Edge Cache**, **Postfix + Mailpit SMTP**, **Uptime Kuma**, **UFW**, dan **Fail2ban**).

> Proyek Praktikum **Administrasi & Manajemen Jaringan (AMJ)**, **Cloud Computing**, dan **Big Data**  
> Program Studi Sarjana Terapan Teknologi Rekayasa Internet — Sekolah Vokasi Universitas Gadjah Mada (Kelas B2, 2026)

### Tim Pengembang
| Nama | NIM |
| :--- | :--- |
| **Muhammad Arvin Kane** | `24/535212/SV/24174` |
| **Fauzan Febriansyah** | `24/535867/SV/24319` |
| **Muhammad Imam Abraar** | `24/535422/SV/24225` |

---

## Fitur Utama

- **Sliding-Window Versioning (`v1`–`v5`) & Zero-Copy Restore:** Menyimpan hingga 5 versi aktif terbaru per berkas; pemulihan versi lama cukup memindahkan pointer metadata di MongoDB tanpa menyalin ulang objek fisik.
- **Content-Addressable Storage (CAS) SHA-256:** Menghitung sidik jari SHA-256 setiap berkas untuk mencegah duplikasi versi saat isi berkas identik.
- **Validasi Unggahan Keamanan:** Memeriksa ekstensi, *MIME/magic bytes*, ukuran berkas, dan mendeteksi signature EICAR / berkas berbahaya (`HTTP 400`).
- **Isolasi Akses Publik vs Privat (Zero-Trust Admin):**
  - Jalur publik hanya membuka Portal Pengguna Verso (melalui Nginx/Ngrok) dan menolak `/admin` (`HTTP 403`).
  - Jalur administrator (`admin`, `status`, `mail`, `storage.verso.local`) hanya dapat diakses melalui **WireGuard VPN (`10.8.0.0/24`)** + **Bind9 Private DNS**.
- **Nginx Reverse Proxy & Edge Caching:** Mempercepat unduhan objek berulang hingga **~2,34×** (`31,91 ms` → `13,66 ms` pada uji objek 5 MB).
- **Notifikasi Email Asinkron & Pemantauan Real-Time:** Event manajemen akun & alert sistem dikirim melalui **Postfix MTA → Mailpit Webmail**, dengan **Uptime Kuma** memantau 6 target layanan inti.
- **Backup & Disaster Recovery:** Pencadangan katalog MongoDB dan snapshot objek SeaweedFS S3 dengan waktu pemulihan teruji **1,95 detik** (internal) / **2,38 detik** (*end-to-end*).

---

## Arsitektur Sistem

```mermaid
flowchart LR
  Pub["Pengguna Publik"] -->|HTTPS| Ngrok["Ngrok / HTTP(S) Edge"]
  Admin["Administrator<br/>WireGuard 10.8.0.2"] -.->|"DNS :53"| Bind9["Bind9 Private DNS<br/>*.verso.local"]
  Admin -->|"VPN wg0 (10.8.0.0/24)"| WG["WireGuard VPN"]

  Ngrok --> Nginx["Nginx 1.27<br/>Reverse Proxy, Virtual Host & Edge Cache"]
  WG --> Nginx

  Nginx -->|"app.verso.local & Publik"| App["Verso App<br/>Node.js / TypeScript :4000"]
  Nginx -->|"admin.verso.local (VPN)"| App
  Nginx -->|"status.verso.local (VPN)"| Kuma["Uptime Kuma :3001"]
  Nginx -->|"mail.verso.local (VPN)"| Mailpit["Mailpit Webmail :8025"]
  Nginx -->|"storage.verso.local (VPN)"| S3["SeaweedFS S3 & Filer :8333/:8888"]

  App --> Mongo["MongoDB 7.0<br/>Metadata & Time-Series :27017"]
  App --> S3
  App -->|"SMTP :25"| Postfix["Postfix MTA<br/>172.18.0.1:25"]
  Kuma -->|"Alert SMTP"| Postfix
  Postfix -->|"Relay :1025"| Mailpit
```

### Komponen Layanan (1 VM Ubuntu 24.04 LTS)

| Lapisan | Layanan | Port / Binding | Peran |
| :--- | :--- | :--- | :--- |
| **Host Native** | Bind9 (`named`) | `10.8.0.1:53`, `172.18.0.1:53` | DNS privat zona `verso.local` & reverse PTR |
| **Host Native** | WireGuard (`wg0`) | `51820/udp` (`10.8.0.1/24`) | Tunnel VPN split-tunnel untuk administrator |
| **Host Native** | Postfix MTA | `127.0.0.1:25`, `10.8.0.1:25`, `172.18.0.1:25` | Relay email notifikasi internal ke Mailpit |
| **Host Native** | UFW & Fail2ban | Host Firewall & `sshd` jail | Pembatasan port & proteksi brute-force SSH |
| **Docker** | `cdv-app` | `127.0.0.1:4000` | Backend API, CAS SHA-256, UI Pengguna & Admin |
| **Docker** | `cdv-nginx` | `network_mode: host` (`80`, `443`, `8080`) | Reverse proxy, 5 virtual host, isolasi VPN, Edge Cache |
| **Docker** | `cdv-mongodb` | `127.0.0.1:27017` | Katalog metadata, riwayat versi, & koleksi *time-series* |
| **Docker** | `cdv-seaweedfs` | `127.0.0.1:8333/8888/9333` | Object storage S3 terdistribusi (hot, cold, backup) |
| **Docker** | `cdv-mailpit` | `127.0.0.1:1025/8025` | Penampung SMTP lokal & antarmuka Webmail |
| **Docker** | `cdv-uptime-kuma` | `127.0.0.1:3001` | Pemantauan status real-time 6 layanan utama |

---

## Struktur Direktori

```text
.
├── setup.sh                            # Skrip instalasi otomatis (--docker / --full)
├── docker-compose.yml                  # Orkestrasi 6 kontainer layanan Verso
├── .env.example                        # Template environment (salin menjadi .env)
├── wireguard-admin-client.conf.example # Template profil klien WireGuard admin
├── PANDUAN_PENGUJIAN_DAN_DEMO.md       # Panduan skenario pengujian & live demo
├── app/
│   ├── Dockerfile                      # Build image Node.js + TypeScript
│   ├── package.json
│   ├── public/                         # Frontend Portal Pengguna (index.html) & Admin (admin.html)
│   └── src/
│       ├── server.ts                   # REST API, auth JWT, upload CAS, admin & backup endpoint
│       ├── db.ts                       # Koneksi MongoDB & SeaweedFS S3 client
│       ├── validator.ts                # Validasi ekstensi, MIME/magic-bytes, & deteksi EICAR
│       ├── mailer.ts                   # Pengirim email SMTP asinkron via Postfix
│       └── worker.ts                   # Worker background retensi & pembersihan versi
├── infra/
│   ├── bind9/                          # Zona DNS verso.local & reverse 0.8.10.in-addr.arpa
│   ├── host-backup/                    # Konfigurasi referensi host (wg0.conf.example, jail.local, tunnel)
│   ├── mongodb/init-mongo.js           # Inisialisasi 10 koleksi MongoDB & indeks
│   ├── nginx/nginx.conf                # Konfigurasi Reverse Proxy, 5 Virtual Host, & Edge Cache
│   └── seaweedfs/s3.json.example       # Template kredensial S3 SeaweedFS
└── scripts/
    ├── setup-host.sh                   # Instalasi paket dasar Ubuntu
    ├── setup-network-security.sh       # Setup TLS, WireGuard, UFW, Fail2ban, & tunnel
    ├── setup-amj-services.sh           # Setup Bind9 DNS, Postfix MTA, & TLS SAN
    ├── benchmark-edge-cache.sh         # Pengujian performa Direct (BYPASS) vs Edge Cache (MISS/HIT)
    ├── uji-pemulihan.sh                # Simulasi Disaster Recovery & pengukuran RTO
    └── rollback-pre-amj.sh             # Skrip rollback ke baseline pre-AMJ
```

---

## Instalasi & Menjalankan Sistem

### Prasyarat
- **Mode Docker (cepat):** Linux/macOS/WSL2 dengan Docker Engine & Docker Compose v2, serta `openssl`.
- **Mode Full Infrastruktur AMJ:** Ubuntu Server 24.04 LTS dengan akses `sudo`.

### Opsi 1 — Instalasi Cepat via Docker (Disarankan untuk Lokal / Evaluasi)

```bash
git clone https://github.com/FauzanFx/verso-cloud-versioning.git
cd verso-cloud-versioning
chmod +x setup.sh
./setup.sh
```

Yang dilakukan `./setup.sh`:
1. Membuat `.env` dari `.env.example` dengan *secret* acak yang aman (jika `.env` belum ada).
2. Membuat `infra/seaweedfs/s3.json` dengan kredensial S3 yang sinkron otomatis dengan `.env`.
3. Membuat sertifikat TLS *self-signed* SAN (`*.verso.local`, `localhost`, `10.8.0.1`, `127.0.0.1`) di `infra/nginx/certs/`.
4. Menyiapkan direktori backup dan menjalankan seluruh 6 kontainer dengan `docker compose up -d --build`.

### Opsi 2 — Instalasi Penuh Server Ubuntu 24.04 + Infrastruktur AMJ

```bash
git clone https://github.com/FauzanFx/verso-cloud-versioning.git
cd verso-cloud-versioning
chmod +x setup.sh
sudo ./setup.sh --full
```

Mode `--full` menambahkan konfigurasi layanan *host-native*:
- Instalasi & aktivasi **Docker**, **WireGuard VPN (`wg0`)**, **UFW**, **Fail2ban**, **Bind9 Private DNS**, dan **Postfix MTA**.
- Pembuatan profil klien VPN di `wireguard-admin-client.conf` (ter-ignore dari Git).
- Penambahan *systemd override* Postfix (`/etc/systemd/system/postfix@-.service.d/after-docker-wg.conf`) agar Postfix menunggu Docker & WireGuard siap saat server *reboot*.

> Jalankan `./setup.sh --help` untuk melihat opsi lengkap.

---

## Endpoint & Matriks Isolasi Akses

| Endpoint | Layanan | Akses Luar VPN | Akses via WireGuard (`10.8.0.0/24`) |
| :--- | :--- | :---: | :---: |
| `http://localhost:8080` / Ngrok | Portal Pengguna Verso | `200 OK` | `200 OK` |
| `.../admin` (via jalur publik) | Panel Admin (diblokir di publik) | `403 Forbidden` | `403 Forbidden` |
| `https://app.verso.local` | Portal Pengguna Verso | `200 OK` *(jika ter-resolve)* | `200 OK` |
| `https://admin.verso.local` | Panel Administrator Verso | `403 Forbidden` | `200 OK` |
| `https://status.verso.local` | Dashboard Uptime Kuma | `403 Forbidden` | `200 OK` |
| `https://mail.verso.local` | Webmail Mailpit (notifikasi SMTP) | `403 Forbidden` | `200 OK` |
| `https://storage.verso.local` | SeaweedFS Filer UI | `403 Forbidden` | `200 OK` |

---

## Pengujian & Verifikasi

Skrip pengujian otomatis tersedia di direktori `scripts/`:

```bash
# 1. Benchmark Nginx Direct (BYPASS) vs Edge Cache (MISS -> HIT)
bash scripts/benchmark-edge-cache.sh

# 2. Uji Simulasi Disaster Recovery & Pengukuran RTO
bash scripts/uji-pemulihan.sh

# 3. Verifikasi DNS Privat Bind9 (dari server atau klien VPN)
dig +short @10.8.0.1 app.verso.local A
dig +short @10.8.0.1 verso.local MX
dig +short @10.8.0.1 -x 10.8.0.1
```

### Ringkasan Hasil Pengujian (VM Praktikum 4 vCPU / 3,8 GiB RAM)
- **Edge Cache (Objek 5 MB):** `BYPASS` `31,91 ms` (`156,7 MB/s`) → `MISS` `26,67 ms` (`187,5 MB/s`) → `HIT` `13,66 ms` (`365,9 MB/s`) (**~2,34× lebih cepat**).
- **Disaster Recovery:** 20 objek S3, 11 berkas, 27 versi, dan 20 metadata pulih **100%** dengan **RTO internal 1,95 detik** dan **RTO total 2,38 detik**.
- **Validasi Keamanan:** CSV valid diterima (`201`, SHA-256 cocok), unggahan identik dideduplikasi (`200`), EICAR & berkas ELF palsu ber-ekstensi `.pdf` ditolak (`400`).

Lihat [PANDUAN_PENGUJIAN_DAN_DEMO.md](PANDUAN_PENGUJIAN_DAN_DEMO.md) untuk panduan skenario pengujian lengkap.
