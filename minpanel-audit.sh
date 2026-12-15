#!/usr/bin/env bash
# ============================================================================
#  minpanel-audit.sh — audit DINAMIS untuk installer minPanel
# ----------------------------------------------------------------------------
#  HANYA jalankan di VM / VPS sekali pakai (throwaway), TANPA data penting,
#  TANPA SSH key pribadi, dan TIDAK terhubung ke jaringan produksi.
#
#  Pemakaian:
#     sudo bash minpanel-audit.sh --yes [--observe 600] [--force]
#
#  Skrip ini akan:
#   1. snapshot kondisi sistem sebelum install
#   2. menanam "canary secret" palsu (SSH key, AWS creds, .env)
#   3. menangkap seluruh traffic jaringan (pcap) + query DNS
#   4. menjalankan installer resmi
#   5. snapshot setelah install + diff file/permission/akun/cron/unit
#   6. menempel strace ke proses minpanel (network + execve)
#   7. mencari canary di traffic plaintext (indikasi exfil)
#
#  Output: /root/minpanel-audit-<timestamp>/
# ============================================================================
set -uo pipefail

if [[ "${1:-}" != "--yes" ]]; then
  cat <<'EOF'
PERINGATAN
  Jalankan skrip ini HANYA di VM/VPS sekali pakai.
  Binary yang diuji berjalan sebagai root dan belum terverifikasi.

  Baca header skrip ini, lalu jalankan:
      sudo bash minpanel-audit.sh --yes

  Opsi:
      --observe N   lama observasi jaringan dalam detik (default 600)
      --force       tetap lanjut walau install.sh berubah dari versi review
EOF
  exit 1
fi
[[ $EUID -eq 0 ]] || { echo "Harus dijalankan sebagai root."; exit 1; }

# Hash dari versi yang sudah direview (15 Des 2026).
EXPECTED_INSTALL_SHA="3446a08d38707bb39faa9eb260aa6a20141df4da6cbc54e7ed77ed452c9b2e59"
EXPECTED_AMD64_SHA="07d1a7dea9d5e156cf018b165b485349e8c0bf3246040aed1c5afcb00b2ce4ea"

OBSERVE=600
FORCE=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --yes)     shift ;;
    --observe) OBSERVE="${2:-600}"; shift 2 ;;
    --force)   FORCE=1; shift ;;
    *)         shift ;;
  esac
done

TS=$(date +%Y%m%d-%H%M%S)
OUT="/root/minpanel-audit-$TS"
mkdir -p "$OUT"; chmod 700 "$OUT"
exec > >(tee -a "$OUT/run.log") 2>&1

log() { printf '%s  %s\n' "$(date -Is)" "$*"; }
log "Output directory: $OUT"

export DEBIAN_FRONTEND=noninteractive
log "Memasang tool audit..."
apt-get update -qq
apt-get install -y -qq tcpdump strace curl file iproute2 procps >/dev/null

hash_paths() {
  find /etc /root /home /usr/local/bin /var/spool/cron /opt -xdev -type f -print0 2>/dev/null \
    | xargs -0 -r sha256sum 2>/dev/null | sort -k2
}

snap() {
  local tag="$1"
  {
    echo "### date"; date -Is
    echo "### os"; ( . /etc/os-release 2>/dev/null && echo "$PRETTY_NAME" )
    echo "### ports"; ss -tulpnH 2>/dev/null
    echo "### procs"; ps -eo pid,ppid,user,etimes,args --sort=pid
    echo "### units"; systemctl list-units --type=service --all --no-pager 2>/dev/null
    echo "### passwd"; cat /etc/passwd
    echo "### sudoers"; grep -RvE '^[[:space:]]*(#|$)' /etc/sudoers /etc/sudoers.d 2>/dev/null
    echo "### cron"; crontab -l 2>/dev/null; ls -la /etc/cron.* /var/spool/cron 2>/dev/null
    echo "### authkeys"; find /root /home -path '*/.ssh/authorized_keys' \
        -exec sh -c 'echo "== $1"; cat "$1"' _ {} \; 2>/dev/null
    echo "### preload"; cat /etc/ld.so.preload 2>/dev/null
    echo "### suid"; find / -xdev -perm -4000 -type f 2>/dev/null
    echo "### routes"; ip route 2>/dev/null
    echo "### resolv"; cat /etc/resolv.conf 2>/dev/null
    echo "### minpanel dirs"; ls -laR /etc/minpanel /var/lib/minpanel /var/www/minpanel 2>/dev/null
  } > "$OUT/$tag-system.txt" 2>&1

  hash_paths > "$OUT/$tag-files.sha256"
  ss -tulpnH 2>/dev/null > "$OUT/$tag-ports.txt"
  cp /etc/passwd "$OUT/$tag-passwd.txt"
  systemctl list-unit-files --type=service --no-pager 2>/dev/null > "$OUT/$tag-units.txt"
  find / -xdev -perm -4000 -type f 2>/dev/null | sort > "$OUT/$tag-suid.txt"
  find /root /home -path '*/.ssh/authorized_keys' -exec cat {} \; 2>/dev/null | sort > "$OUT/$tag-authkeys.txt"
  { crontab -l 2>/dev/null; ls -la /etc/cron.* /var/spool/cron 2>/dev/null; } > "$OUT/$tag-cron.txt"
}

# ---- canary: rahasia palsu yang unik, untuk melacak exfiltration -------------
CANARY="MPCANARY-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
mkdir -p /root/.ssh /root/.aws
printf 'PRIVATE KEY %s\n' "$CANARY" > /root/.ssh/id_ed25519; chmod 600 /root/.ssh/id_ed25519
printf '[default]\naws_secret_access_key = %s\n' "$CANARY" > /root/.aws/credentials
printf 'DB_PASSWORD=%s\n' "$CANARY" > /root/.env
log "Canary token: $CANARY"

log "Snapshot awal (baseline)..."
snap before

log "Mulai capture jaringan (pcap)..."
tcpdump -i any -nn -s0 -w "$OUT/capture.pcap" 'not port 22' >/dev/null 2>&1 &
TCPDUMP_PID=$!
trap 'kill "$TCPDUMP_PID" 2>/dev/null' EXIT

# ---- install ----------------------------------------------------------------
log "Mengunduh installer..."
curl -fsSL https://minpanel.thecoders.biz.id/install.sh -o "$OUT/install.sh"
GOT_INSTALL_SHA=$(sha256sum "$OUT/install.sh" | awk '{print $1}')
echo "$GOT_INSTALL_SHA  install.sh" | tee "$OUT/install.sha256"
if [[ "$GOT_INSTALL_SHA" == "$EXPECTED_INSTALL_SHA" ]]; then
  log "install.sh cocok dengan versi yang sudah direview."
else
  log "PERINGATAN: install.sh BERUBAH dari versi review!"
  log "  review : $EXPECTED_INSTALL_SHA"
  log "  sekarang: $GOT_INSTALL_SHA"
  if [[ "$FORCE" -ne 1 ]]; then
    log "Dibatalkan. Periksa script baru dulu, atau jalankan lagi dengan --force."
    exit 2
  fi
  log "Lanjut karena --force."
fi

log "Menjalankan installer (ini yang sedang diuji)..."
bash "$OUT/install.sh"

log "Menunggu service naik..."
sleep 6

log "Snapshot setelah install..."
snap after

# ---- triage: apa yang berubah ----------------------------------------------
log "Menyusun triage (perubahan sistem)..."
{
  echo "### PORT BARU / BERUBAH"
  diff -u "$OUT/before-ports.txt" "$OUT/after-ports.txt" || true
  echo
  echo "### USER / AKUN BARU"
  diff -u "$OUT/before-passwd.txt" "$OUT/after-passwd.txt" || true
  echo
  echo "### SERVICE BARU"
  diff -u "$OUT/before-units.txt" "$OUT/after-units.txt" || true
  echo
  echo "### FILE SUID BARU"
  diff -u "$OUT/before-suid.txt" "$OUT/after-suid.txt" || true
  echo
  echo "### AUTHORIZED_KEYS BARU"
  diff -u "$OUT/before-authkeys.txt" "$OUT/after-authkeys.txt" || true
  echo
  echo "### CRON BARU"
  diff -u "$OUT/before-cron.txt" "$OUT/after-cron.txt" || true
} > "$OUT/triage.txt"
head -250 "$OUT/triage.txt"

# ---- artefak instalasi ------------------------------------------------------
log "Hash & tipe binary:"
BIN_SHA=$(sha256sum /usr/local/bin/minpanel 2>/dev/null | awk '{print $1}')
sha256sum /usr/local/bin/minpanel 2>/dev/null | tee "$OUT/minpanel.sha256"
file /usr/local/bin/minpanel 2>/dev/null | tee -a "$OUT/minpanel.sha256"
case "$(uname -m)" in
  x86_64|amd64)
    if [[ -n "$BIN_SHA" && "$BIN_SHA" != "$EXPECTED_AMD64_SHA" ]]; then
      log "PERINGATAN: hash binary berbeda dari yang dianalisis ($EXPECTED_AMD64_SHA)."
      log "  binary sekarang: $BIN_SHA"
    fi
    ;;
esac
systemctl cat minpanel > "$OUT/minpanel.service" 2>&1
systemctl status minpanel --no-pager > "$OUT/minpanel-status.txt" 2>&1 || true
journalctl -u minpanel --no-pager -n 300 > "$OUT/minpanel-journal.txt" 2>&1 || true

log "Port & proses terkait:"
{ ss -tlnp 2>/dev/null | grep -E ':(8888|80|443)\b' || true; pgrep -a minpanel || true; } \
  | tee "$OUT/ports.txt"

log "Endpoint update, health & setup (header saja):"
curl -s -o /dev/null -w 'version.json -> HTTP %{http_code}\n' \
  https://minpanel.thecoders.biz.id/version.json | tee "$OUT/version-check.txt"
curl -s http://127.0.0.1:8888/api/v1/health > "$OUT/health.json" 2>/dev/null || true
curl -s -D - -o /dev/null http://127.0.0.1:8888/setup 2>/dev/null \
  | head -25 > "$OUT/setup-headers.txt"

# ---- strace -----------------------------------------------------------------
PID=$(pgrep -xo minpanel || true)
if [[ -n "${PID:-}" ]]; then
  log "Menempel strace ke PID $PID selama 60 detik..."
  timeout 60 strace -f -p "$PID" -e trace=network,execve -o "$OUT/strace.txt" || true
else
  log "Proses minpanel tidak ditemukan; strace dilewati."
fi

# ---- observasi DNS / SNI ----------------------------------------------------
log "Observasi DNS selama ${OBSERVE}s..."
timeout "$OBSERVE" tcpdump -i any -nn -l 'udp port 53 or tcp port 53' 2>/dev/null \
  | grep -aE '\? ' | head -300 > "$OUT/dns-queries.txt" || true

log "Snapshot koneksi keluar:"
ss -tnp 2>/dev/null | head -60 > "$OUT/outbound.txt"

sleep 1
kill "$TCPDUMP_PID" 2>/dev/null; wait "$TCPDUMP_PID" 2>/dev/null || true
trap - EXIT

# ---- analisis ---------------------------------------------------------------
log "Mencari canary di traffic plaintext..."
strings "$OUT/capture.pcap" 2>/dev/null | grep -aF "$CANARY" > "$OUT/canary-traffic.txt" || true

log "Diff file sistem (baseline vs setelah install):"
diff -u "$OUT/before-files.sha256" "$OUT/after-files.sha256" > "$OUT/files.diff" || true
head -200 "$OUT/files.diff"

log "Ringkasan koneksi keluar (port 443/80, unik):"
ss -tnp 2>/dev/null | awk 'NR>1{print $5}' | sort -u | head -40 | tee "$OUT/outbound-unique.txt"

log "SELESAI."
log "Periksa manual (urut prioritas):"
log "  - $OUT/canary-traffic.txt    (HARUS KOSONG; kalau ada isinya = exfil)"
log "  - $OUT/triage.txt            (port/akun/service/SUID/authorized_keys/cron baru)"
log "  - $OUT/dns-queries.txt       (domain yang dihubungi)"
log "  - $OUT/capture.pcap          (buka di Wireshark; filter DNS/SNI)"
log "  - $OUT/strace.txt            (connect/execve)"
log "  - $OUT/files.diff            (file baru/berubah)"
log "  - $OUT/minpanel-journal.txt  (log service)"
log "  - $OUT/after-system.txt      (kondisi lengkap setelah install)"
