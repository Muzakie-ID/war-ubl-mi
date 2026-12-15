#!/usr/bin/env bash
# Installer xiaomi-ubl untuk Linux (Debian/Ubuntu, Fedora, Arch, openSUSE) dan Termux (Android).
# Memasang: python3 + venv, fastboot (android-tools), aturan udev, dan perintah `xiaomi-ubl`.
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="$HOME/.local/share/xiaomi-ubl"
BIN_DIR="$HOME/.local/bin"

say() { printf '\033[36m[Info]\033[0m %s\n' "$*"; }

# ── Termux (Android): untuk war dari HP sendiri, seperti mchrbl-cli ──
if [ -n "${PREFIX:-}" ] && echo "$PREFIX" | grep -q com.termux; then
  say "Termux terdeteksi: memasang python, requests, cryptography..."
  command -v termux-setup-storage >/dev/null && termux-setup-storage || true
  pkg update -y && pkg install -y python python-cryptography
  pip install --quiet requests
  install -m 755 "$SRC_DIR/xiaomi-ubl.py" "$PREFIX/share/xiaomi-ubl.py"
  printf '#!/data/data/com.termux/files/usr/bin/sh\nexec python "%s/share/xiaomi-ubl.py" "$@"\n' "$PREFIX" > "$PREFIX/bin/xiaomi-ubl"
  chmod 755 "$PREFIX/bin/xiaomi-ubl"
  printf '\033[32m[OK]\033[0m Selesai. Jalankan: xiaomi-ubl   (menu angka)\n'
  printf '      Catatan: di Termux hanya war/status/log; unlock (fastboot) tetap dari PC.\n'
  exit 0
fi
SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"

say "Memasang paket sistem (python3, venv, fastboot)..."
if command -v apt-get >/dev/null; then
  $SUDO apt-get update
  $SUDO apt-get install -y python3 python3-venv python3-pip fastboot || \
  $SUDO apt-get install -y python3 python3-venv python3-pip android-tools-fastboot
elif command -v dnf >/dev/null; then
  $SUDO dnf install -y python3 python3-pip android-tools
elif command -v pacman >/dev/null; then
  $SUDO pacman -Sy --needed --noconfirm python python-pip android-tools
elif command -v zypper >/dev/null; then
  $SUDO zypper install -y python3 python3-pip android-tools
else
  say "Package manager tidak dikenali: pasang python3 dan fastboot secara manual."
fi

say "Membuat virtualenv di $APP_DIR ..."
mkdir -p "$APP_DIR" "$BIN_DIR"
python3 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install --quiet --upgrade pip
"$APP_DIR/venv/bin/pip" install --quiet requests cryptography qrcode
install -m 755 "$SRC_DIR/xiaomi-ubl.py" "$APP_DIR/xiaomi-ubl.py"

cat > "$BIN_DIR/xiaomi-ubl" <<EOF
#!/bin/sh
exec "$APP_DIR/venv/bin/python" "$APP_DIR/xiaomi-ubl.py" "\$@"
EOF
chmod 755 "$BIN_DIR/xiaomi-ubl"

# Akses USB fastboot tanpa sudo (vendor Xiaomi 2717 dan Google 18d1).
RULES=/etc/udev/rules.d/51-xiaomi-fastboot.rules
if [ ! -f "$RULES" ] && command -v udevadm >/dev/null; then
  say "Menambahkan aturan udev untuk fastboot ($RULES)..."
  printf '%s\n' \
    'SUBSYSTEM=="usb", ATTR{idVendor}=="2717", MODE="0666", TAG+="uaccess"' \
    'SUBSYSTEM=="usb", ATTR{idVendor}=="18d1", MODE="0666", TAG+="uaccess"' \
    | $SUDO tee "$RULES" >/dev/null
  $SUDO udevadm control --reload-rules && $SUDO udevadm trigger || true
fi

case ":$PATH:" in
  *":$BIN_DIR:"*) ;;
  *) say "Tambahkan ke ~/.bashrc:  export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
esac
printf '\033[32m[OK]\033[0m Selesai. Jalankan: xiaomi-ubl   (menu angka)\n'
