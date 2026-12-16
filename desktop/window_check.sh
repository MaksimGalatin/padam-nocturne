#!/usr/bin/env bash
# Проверка окна Studio на macOS и Linux так, как его откроет человек: пакет ставится из готового файла сборки,
# программа запускается без PYTHONPATH и без установленного padam, а снимки экрана складываются в window-check/.
# Скрипт падает, если сервер из пакета не поднялся или окно взяло чужой Python.
set -euo pipefail
OS="$1"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/window-check"
BUNDLE="$ROOT/desktop/tauri/target/release/bundle"
mkdir -p "$OUT"
unset PYTHONPATH PYTHONHOME PADAM_PYTHON || true
if python3 -c "import padam" 2>/dev/null; then echo "padam уже стоит в системе: проверка ничего не докажет"; exit 1; fi

wait_ready() {                                # ждать строку готовности номер $1 в журнале окна
  for _ in $(seq 1 120); do
    if [ -f "$LOG" ] && [ "$(grep -c startup_ready_ms "$LOG" || true)" -ge "$1" ]; then return 0; fi
    sleep 1
  done
  echo "Окно не дождалось сервера"; cat "$LOG" "$(dirname "$LOG")/server.log" 2>/dev/null || true
  shot "00-failure"; exit 1
}

if [ "$OS" = "macos" ]; then
  LOG="$HOME/Library/Application Support/PADAM Studio/desktop.log"
  shot() { screencapture -x "$OUT/$1.png" || true; }
  MNT="$(mktemp -d)"
  hdiutil attach -nobrowse -mountpoint "$MNT" "$BUNDLE"/dmg/*.dmg
  cp -R "$MNT/PADAM Studio.app" /Applications/
  hdiutil detach "$MNT"
  APP="/Applications/PADAM Studio.app"
  BIN="$APP/Contents/MacOS/padam-studio-desktop"
  codesign --verify --deep --strict --verbose=2 "$APP" 2>&1 | tee "$OUT/codesign.txt" || true
  open -a "$APP"
  launch_again() { "$BIN" "$@"; }
else
  export HOME="$(mktemp -d)"
  export XDG_DATA_HOME="$HOME/.local/share" XDG_RUNTIME_DIR="$(mktemp -d)" DISPLAY=:99 LANG=en_US.UTF-8
  LOG="$XDG_DATA_HOME/PADAM Studio/desktop.log"
  shot() { import -window root "$OUT/$1.png" || true; }
  Xvfb :99 -screen 0 1440x900x24 >/dev/null 2>&1 &
  sleep 2
  eval "$(dbus-launch --sh-syntax)"
  openbox >/dev/null 2>&1 &
  sudo apt-get install -y "$BUNDLE"/deb/*.deb
  BIN="$(command -v padam-studio-desktop)"
  "$BIN" --lang en &
  launch_again() { "$BIN" "$@"; }
fi

wait_ready 1
grep "python=" "$LOG"
grep -q "bundled=true" "$LOG" || { echo "Окно взяло не встроенный Python"; exit 1; }
sleep 12; shot "01-first-window"
# Второй запуск передаёт вкладку уже открытому окну, а не плодит новое.
launch_again --tab review; sleep 6; shot "02-review-tab"
launch_again --tab shield; sleep 6; shot "03-shield-tab"
launch_again --tab settings; sleep 6; shot "04-settings-tab"

if [ "$OS" = "linux" ]; then
  kill "$(pgrep -f padam-studio-desktop | head -1)"; sleep 4
  chmod +x "$BUNDLE"/appimage/*.AppImage
  APPIMAGE_EXTRACT_AND_RUN=1 "$BUNDLE"/appimage/*.AppImage --lang ru &
  wait_ready 2
  sleep 12; shot "05-appimage-russian"
  grep "python=" "$LOG" | tail -1
  [ "$(grep -c 'bundled=true' "$LOG")" -ge 2 ] || { echo "AppImage взял не встроенный Python"; exit 1; }
fi
cp "$LOG" "$OUT/desktop.log"
cp "$(dirname "$LOG")/server.log" "$OUT/server.log" || true
# Ключ доступа одноразовый, но в общий артефакт он всё равно не попадает.
sed -i.bak -E 's/[0-9a-f]{40,}/<token>/g' "$OUT/desktop.log" "$OUT/server.log" && rm -f "$OUT"/*.bak
echo "Окно открыто, снимки в window-check/"
