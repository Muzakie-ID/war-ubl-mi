# xiaomi-ubl — Unlock Bootloader Xiaomi dari Linux & Termux

Satu script CLI yang menggabungkan dua repo:

| Sumber | Yang diambil |
| :--- | :--- |
| **war-ubl** (HeroRBL) | Pengajuan izin unlock di Mi Community tepat 00:00 waktu Beijing: sinkron NTP, ukur latensi, beberapa request terjadwal lewat koneksi TLS yang sudah dibuka. |
| **MiUnlockApp** | Login akun Xiaomi (password + kode email/SMS, atau QR), pertukaran token layanan, algoritma tanda tangan `unlock.update.*`, pemilihan data center berdasarkan uid, cara membaca token fastboot (MIUI & HyperOS), dan alur unlock: `nonce` → `device/clear` → `ahaUnlock` → `fastboot stage` + `oem unlock`. |

War memakai cookie asli dari aplikasi Mi Community (seperti war-ubl); login akun dari script hanya untuk unlock di PC.

## Instalasi

**Linux (PC / VPS):**
```bash
git clone https://github.com/Muzakie-ID/war-ubl-mi.git && cd war-ubl-mi
bash install.sh
```

**Termux (Android)** — untuk war dari HP & jaringan sendiri (disarankan, sama seperti mchrbl-cli). Pakai Termux dari F-Droid / GitHub:
```bash
pkg install -y git && git clone https://github.com/Muzakie-ID/war-ubl-mi.git && cd war-ubl-mi
bash install.sh
```

## Pemakaian: cukup ketik `xiaomi-ubl`

```
MENU
  1. Input / ganti cookie aplikasi Mi Community
  2. Cek status akun
  3. Mulai war (otomatis jam 23:00 WIB / 00:00 CST)
  4. Lihat log war
  5. Unlock bootloader (PC + kabel USB)
  0. Keluar
```

Urutannya: **1 → 2 → 3**, besoknya **4**.

### 1. Cookie dari aplikasi Mi Community (wajib)

War memakai **cookie asli dari aplikasi Mi Community di HP Anda** — sesi yang sama dengan yang dipakai aplikasinya sendiri. Jangan pakai login web dari script untuk war: akun yang login lewat web dari VPS lalu langsung mengajukan **diblokir 10 hari** ("Account error, retry after deadline").

Cara mengambil cookie:
1. Pasang aplikasi sniffer: [HTTP Toolkit](https://play.google.com/store/apps/details?id=tech.httptoolkit.android.v1), [PCAPdroid](https://play.google.com/store/apps/details?id=com.emanuelef.remote_capture) atau [Proxyman](https://play.google.com/store/apps/details?id=com.proxyman.proxymanandroid); jalankan (minta izin VPN).
2. Buka **Mi Community** → tab **Me** → **Unlock Bootloader** (region harus Global).
3. Matikan sniffer, cari request `https://sgp-api.buy.mi.com/bbs/api/global/apply/bl-auth` atau `.../bl-switch/state`.
4. Salin isi header **`Cookie:`** (diawali `new_bbs_serviceToken=`), lalu pilih menu **1** dan tempel.

Cookie disimpan di `~/.config/xiaomi-ubl/cookie.json` (izin `600`). Kalau status bilang *Cookie expired*, ambil ulang lewat menu 1.

### 3. War

Pilih menu 3 kapan saja sebelum 23:00 WIB; script menunggu sendiri. Di VPS jalankan di dalam `tmux` (`tmux new -s war`, lepas dengan `Ctrl-b d`). Di Termux wake-lock dipasang otomatis.

Alurnya:

0. **Kalibrasi awal** (~40 detik): ukur jam server Xiaomi (header HTTP `Date`) dan bandingkan dengan NTP.
1. **Monitor** (5 menit sebelum war): terus-menerus ukur ping ke server UBL (koneksi TLS "hangat", sama dengan saat shot), NTP tiap ~45 detik (sampel delay terkecil), dan jam server (probe tepat di pergantian detik server → bisection sampai beberapa ms). Cookie dicek ulang.
2. **Kunci rencana** (6 detik sebelum war): waktu kirim = 00:00 − ping/2.
3. **Jaring**: default **4 shot** dari −60 ms sampai +30 ms, satu shot tiap ~30 ms; melebar otomatis kalau jaringan goyang. Maksimal 4 shot per akun supaya tidak membebani akun.
4. **Tembak**: tiap shot proses sendiri di core sendiri; koneksinya dibuka & dihangatkan 2,5 detik sebelumnya.
5. **Log**: tiap war tersimpan; menu 4 menampilkan jam tiba tiap shot, `ts` server, dan hasilnya. Dari beberapa malam bisa disimpulkan geseran (`--advance`) terbaik.

Semua tetap bisa lewat perintah langsung, misalnya `xiaomi-ubl apply --before 80 --after 20`, `xiaomi-ubl status`, `xiaomi-ubl warlog` (lihat `xiaomi-ubl apply --help`).

**Core pekerja (dari war-ubl, dibuat lebih presisi):**

| Fitur war-ubl | Di xiaomi-ubl |
| :--- | :--- |
| Bunshin (tiap Hero terisolasi) | Tiap shot berjalan di **proses** sendiri (`multiprocessing`), bukan thread — tidak berebut GIL saat spin-wait. |
| Berserk (kunci ke big core) | Worker di-pin ke core dengan frekuensi tertinggi (`/sys/.../cpuinfo_max_freq`); CPU0 dibiarkan untuk sistem. `--no-pin` untuk mematikan. |
| GC off saat spin-lock | `gc.disable()` di tiap worker selama menunggu & mengirim. |
| TCP_NODELAY / TCP_QUICKACK / SO_PRIORITY | Sama, dipasang ulang setelah TLS handshake. |
| Oracle / Chronobreak | NTP dipantau terus + jam server dari header `Date`. |
| Volley | Jaring shot `--before`/`--after` di sekitar 00:00 server, lebar otomatis dari jitter. |
| Wake-lock Termux | Otomatis di Termux; di laptop Linux jalankan dengan `systemd-inhibit xiaomi-ubl` agar tidak sleep. |

Jika dijalankan dengan `sudo`, worker memakai prioritas real-time (`SCHED_FIFO`); tanpa root cukup `nice`. Hasil tiap shot menampilkan drift (ms) dan CPU yang dipakai.

### Setelah tiket didapat: ikat akun di HP

Setelah disetujui: di HP target, login akun yang sama → Developer options → **Mi Unlock status** → *Add account and device*. Jangan diulang selama masa tunggu, hitungannya bisa mulai dari nol.

### Unlock (menu 5, di PC dengan kabel USB)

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

- `status`, war, dan log jalan di VPS (pakai cookie dari aplikasi). VPS di Singapura memberi ping kecil, **tetapi** request datang dari IP data center, bukan dari HP Anda. Kalau mau paling aman untuk akun, war dari Termux di HP sendiri.
- Jalankan war di dalam `tmux` / `screen` supaya tetap jalan kalau SSH putus: `tmux new -s war` → `xiaomi-ubl apply` → lepas dengan `Ctrl-b d`, kembali dengan `tmux attach -t war`.
- `info` dan `unlock` (flash) **harus** di komputer yang tersambung kabel USB ke HP; VPS tidak punya USB.
- Cek sisa masa tunggu tanpa HP: jalankan sekali `xiaomi-ubl info` di PC (token disimpan), atau berikan token manual:
  `xiaomi-ubl unlock --dry-run --product <codename> --token <token>`.

## Keamanan

- Cookie aplikasi = akses ke akun Mi Community Anda: jangan dibagikan.
- Password dan kode verifikasi tidak disimpan. Sesi disimpan di `~/.config/xiaomi-ubl/*.json` dengan izin `600` — jangan dibagikan; `xiaomi-ubl logout` untuk menghapus.
- Request hanya dikirim ke server Xiaomi (dan NTP untuk sinkron waktu).
- Gunakan hanya untuk akun dan perangkat milik sendiri. Unlock bootloader menghapus semua data.

Fitur war-ubl yang sengaja tidak dibawa: penggantian `deviceId` acak per request (penyamaran untuk menghindari firewall anti-spam Xiaomi) dan jitter "anti-deteksi". Script memakai deviceId asli dari sesi login.
