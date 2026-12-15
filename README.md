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

Jalankan `apply` kapan saja sebelum 23:00 WIB; script menunggu sendiri. Alurnya:

0. **Kalibrasi awal** (~40 detik saat script dijalankan): ukur jam server Xiaomi dan bandingkan dengan NTP, contoh: `Server clock is 18 ms AHEAD of NTP: server 00:00:00 happens at NTP time 23:59:59.982`. Perbandingan ini dicetak lagi saat rencana dikunci. Jaring default diarahkan ke 00:00 NTP; kalau server terbukti lebih cepat, coba `--clock server`.
1. **Monitor** (mulai `--monitor 300` detik sebelum war): terus-menerus
   - *ping* ke server UBL lewat koneksi TLS yang sudah "hangat" (kondisi sama persis dengan saat shot), tiap 2 detik lalu tiap 1 detik di menit terakhir; dihitung median, tercepat, dan jitter;
   - *NTP* tiap ~45 detik ke beberapa server, dipakai sampel dengan delay terkecil;
   - *jam server Xiaomi* dari header HTTP `Date`. Resolusinya cuma 1 detik, jadi probe ditembakkan tepat di perkiraan pergantian detik server: tiap jawaban (detik lama / baru) memotong ketidakpastian jadi setengah (bisection) sampai presisi beberapa ms.
2. **Kunci rencana** (6 detik sebelum war): dari data terakhir dihitung waktu kirim = 00:00 server − ping/2.
3. **Jaring**: default dari −120 ms sampai +40 ms sekitar 00:00, satu shot tiap ~20 ms (`--spacing`), jumlah shot otomatis (3–12; di VPS 4 core → 9 shot). Jaring condong ke **sebelum** 00:00 karena data war nyata: tiket didapat oleh request yang tiba ~50 ms sebelum 00:00 NTP, dan request yang tiba ~25 ms sesudahnya sudah "kuota habis". Kalau jaringan goyang, jaring melebar otomatis. Atur manual dengan `--before`, `--after`, `--shots`, `--spacing`.
4. **Tembak**: tiap shot proses sendiri di core sendiri, koneksinya dibuka & dihangatkan 2,5 detik sebelumnya.
5. **Log kalibrasi**: tiap run disimpan di `~/.config/xiaomi-ubl/war-log.jsonl` (rencana tiba, perkiraan tiba, `ts` server, hasil). Lihat dengan `xiaomi-ubl warlog`; dari beberapa malam bisa disimpulkan `--advance` yang paling pas.

Referensi waktu `--clock`: `auto` (NTP, kalau UDP 123 diblokir pakai jam server), `ntp`, `server`, `local`.
Opsi lain: `--test` (latihan, "tengah malam" 60 detik dari sekarang), `--now` (kirim sekali sekarang), `--cookie "new_bbs_serviceToken=...;deviceId=..."` (bisa diulang untuk beberapa akun).

**Core pekerja (dari war-ubl, dibuat lebih presisi):**

| Fitur war-ubl | Di xiaomi-ubl |
| :--- | :--- |
| Bunshin (tiap Hero terisolasi) | Tiap shot berjalan di **proses** sendiri (`multiprocessing`), bukan thread — tidak berebut GIL saat spin-wait. |
| Berserk (kunci ke big core) | Worker di-pin ke core dengan frekuensi tertinggi (`/sys/.../cpuinfo_max_freq`); CPU0 dibiarkan untuk sistem. `--no-pin` untuk mematikan. |
| GC off saat spin-lock | `gc.disable()` di tiap worker selama menunggu & mengirim. |
| TCP_NODELAY / TCP_QUICKACK / SO_PRIORITY | Sama, dipasang ulang setelah TLS handshake. |
| Oracle / Chronobreak | NTP dipantau terus + jam server dari header `Date`. |
| Volley | Jaring shot `--before`/`--after` di sekitar 00:00 server, lebar otomatis dari jitter. |
| Wake-lock Termux | Di Linux: jalankan dengan `systemd-inhibit xiaomi-ubl apply` agar laptop tidak sleep. |

Jika dijalankan dengan `sudo`, worker memakai prioritas real-time (`SCHED_FIFO`); tanpa root cukup `nice`. Hasil tiap shot menampilkan drift (ms) dan CPU yang dipakai.

### 2. Ikat akun di HP

Setelah disetujui: di HP target, login akun yang sama → Developer options → **Mi Unlock status** → *Add account and device*. Jangan diulang selama masa tunggu, hitungannya bisa mulai dari nol.

### 3. Unlock

```bash
xiaomi-ubl login --for unlock       # sesi terpisah (sid unlockApi)
# HP: matikan, tahan Volume Down + Power → fastboot, sambungkan USB
xiaomi-ubl info                     # cek codename & token
xiaomi-ubl unlock --dry-run         # tanya Xiaomi saja: berapa jam lagi (bisa tanpa HP, pakai token tersimpan)
xiaomi-ubl unlock                   # minta tanda tangan, stage, oem unlock (SEMUA DATA TERHAPUS)
```

Opsi: `--zone Singapore|China|India|Russia|Europe` (paksa data center), `--save-token token.bin` (simpan tanda tangan untuk di-flash manual), `--serial` (jika lebih dari satu device), `-v` (log debug).

Kode error penting: `20036` masih masa tunggu (ditampilkan sisa jam), `20031` device belum terikat / data center salah (script otomatis mencoba zona lain), `20030` baru unlock device lain dalam 30 hari.

## Menjalankan di VPS

- `login`, `status`, `apply`, `warlog` jalan normal di VPS. VPS justru cocok untuk war: koneksinya stabil, dan lokasi dekat Singapura (server API ada di sana) memberi ping kecil.
- Jalankan war di dalam `tmux` / `screen` supaya tetap jalan kalau SSH putus: `tmux new -s war` → `xiaomi-ubl apply` → lepas dengan `Ctrl-b d`, kembali dengan `tmux attach -t war`.
- `info` dan `unlock` (flash) **harus** di komputer yang tersambung kabel USB ke HP; VPS tidak punya USB.
- Cek sisa masa tunggu tanpa HP: jalankan sekali `xiaomi-ubl info` di PC (token disimpan), atau berikan token manual:
  `xiaomi-ubl unlock --dry-run --product <codename> --token <token>`.

## Keamanan

- Password dan kode verifikasi tidak disimpan. Sesi disimpan di `~/.config/xiaomi-ubl/*.json` dengan izin `600` — jangan dibagikan; `xiaomi-ubl logout` untuk menghapus.
- Request hanya dikirim ke server Xiaomi (dan NTP untuk sinkron waktu).
- Gunakan hanya untuk akun dan perangkat milik sendiri. Unlock bootloader menghapus semua data.

Fitur war-ubl yang sengaja tidak dibawa: penggantian `deviceId` acak per request (penyamaran untuk menghindari firewall anti-spam Xiaomi) dan jitter "anti-deteksi". Script memakai deviceId asli dari sesi login.
