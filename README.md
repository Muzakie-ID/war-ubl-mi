# xiaomi-ubl — Unlock Bootloader Xiaomi dari Linux

Satu script CLI yang menggabungkan dua repo:

| Sumber | Yang diambil |
| :--- | :--- |
| **war-ubl** (HeroRBL) | Pengajuan izin unlock di Mi Community tepat 00:00 waktu Beijing: sinkron NTP, ukur latensi, beberapa request terjadwal lewat koneksi TLS yang sudah dibuka. |
| **MiUnlockApp** | Login akun Xiaomi (password + kode email/SMS, atau QR), pertukaran token layanan, algoritma tanda tangan `unlock.update.*`, pemilihan data center berdasarkan uid, cara membaca token fastboot (MIUI & HyperOS), dan alur unlock: `nonce` → `device/clear` → `ahaUnlock` → `fastboot stage` + `oem unlock`. |

Bedanya dengan war-ubl: **tidak perlu lagi sniffing cookie** pakai aplikasi VPN — cukup login. Cookie manual tetap bisa dipakai lewat `--cookie`.

## Instalasi

```bash
git clone https://github.com/Muzakie-ID/war-ubl-mi.git && cd war-ubl-mi
bash install.sh          # memasang python venv, fastboot, aturan udev, perintah `xiaomi-ubl`
```

Tanpa installer: `pip install requests cryptography qrcode` lalu `python3 xiaomi-ubl.py ...`. Untuk perintah `info`/`unlock` juga butuh `fastboot`.

## Alur pemakaian

### 1. Ajukan izin unlock (Mi Community)

```bash
xiaomi-ubl login --for apply        # atau: --qr
xiaomi-ubl status                   # cek: akun siap mengajukan?
xiaomi-ubl apply --test             # latihan: tembak 25 detik dari sekarang
xiaomi-ubl apply                    # tunggu & tembak otomatis pada 00:00 CST (23:00 WIB)
```

Jalankan `apply` beberapa menit sebelum 23:00 WIB. Script sinkron NTP, mengukur latensi 20 detik sebelumnya, lalu mengirim `--shots` request yang tersebar ±`--window` ms di sekitar waktu tiba 00:00:00.
Opsi: `--shots 3`, `--window 120`, `--advance -30` (geser lebih awal 30 ms), `--now` (kirim sekali sekarang), `--cookie "new_bbs_serviceToken=...;deviceId=..."` (bisa diulang untuk beberapa akun).

**Core pekerja (dari war-ubl, dibuat lebih presisi):**

| Fitur war-ubl | Di xiaomi-ubl |
| :--- | :--- |
| Bunshin (tiap Hero terisolasi) | Tiap shot berjalan di **proses** sendiri (`multiprocessing`), bukan thread — tidak berebut GIL saat spin-wait. |
| Berserk (kunci ke big core) | Worker di-pin ke core dengan frekuensi tertinggi (`/sys/.../cpuinfo_max_freq`); CPU0 dibiarkan untuk sistem. `--no-pin` untuk mematikan. |
| GC off saat spin-lock | `gc.disable()` di tiap worker selama menunggu & mengirim. |
| TCP_NODELAY / TCP_QUICKACK / SO_PRIORITY | Sama, dipasang ulang setelah TLS handshake. |
| Oracle / Chronobreak | Offset NTP + `perf_counter_ns` (monotonic, sama untuk semua proses). |
| Volley | Shot disebar ±`--window` ms sekitar waktu kirim hasil ukur latensi. |
| Wake-lock Termux | Di Linux: jalankan dengan `systemd-inhibit xiaomi-ubl apply` agar laptop tidak sleep. |

Jika dijalankan dengan `sudo`, worker memakai prioritas real-time (`SCHED_FIFO`); tanpa root cukup `nice`. Hasil tiap shot menampilkan drift (ms) dan CPU yang dipakai.

### 2. Ikat akun di HP

Setelah disetujui: di HP target, login akun yang sama → Developer options → **Mi Unlock status** → *Add account and device*. Jangan diulang selama masa tunggu, hitungannya bisa mulai dari nol.

### 3. Unlock

```bash
xiaomi-ubl login --for unlock       # sesi terpisah (sid unlockApi)
# HP: matikan, tahan Volume Down + Power → fastboot, sambungkan USB
xiaomi-ubl info                     # cek codename & token
xiaomi-ubl unlock --dry-run         # tanya Xiaomi saja: berapa jam lagi harus menunggu
xiaomi-ubl unlock                   # minta tanda tangan, stage, oem unlock (SEMUA DATA TERHAPUS)
```

Opsi: `--zone Singapore|China|India|Russia|Europe` (paksa data center), `--save-token token.bin` (simpan tanda tangan untuk di-flash manual), `--serial` (jika lebih dari satu device), `-v` (log debug).

Kode error penting: `20036` masih masa tunggu (ditampilkan sisa jam), `20031` device belum terikat / data center salah (script otomatis mencoba zona lain), `20030` baru unlock device lain dalam 30 hari.

## Keamanan

- Password dan kode verifikasi tidak disimpan. Sesi disimpan di `~/.config/xiaomi-ubl/*.json` dengan izin `600` — jangan dibagikan; `xiaomi-ubl logout` untuk menghapus.
- Request hanya dikirim ke server Xiaomi (dan NTP untuk sinkron waktu).
- Gunakan hanya untuk akun dan perangkat milik sendiri. Unlock bootloader menghapus semua data.

Fitur war-ubl yang sengaja tidak dibawa: penggantian `deviceId` acak per request (penyamaran untuk menghindari firewall anti-spam Xiaomi) dan jitter "anti-deteksi". Script memakai deviceId asli dari sesi login.
