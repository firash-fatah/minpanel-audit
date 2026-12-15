# minpanel-audit

> Audit **dinamis** untuk installer [minPanel](https://minpanel.thecoders.biz.id/) — merekam jaringan, file, dan proses saat installer dijalankan di VM sekali pakai.

minPanel didistribusikan sebagai binary tertutup lewat `curl -fsSL ... | sudo bash`, tanpa source code atau repo GitHub. Script ini tidak menilai niat pembuatnya; ia hanya **mengumpulkan bukti perilaku** supaya kamu bisa memutuskan sendiri.

---

## ⚠️ Peringatan

- **Hanya jalankan di VM/VPS sekali pakai (throwaway).** Jangan di server produksi, jangan di host dengan data atau SSH key penting.
- Installer pihak ketiga dijalankan **sebagai root**. Script ini menguji binary yang belum terverifikasi.
- Tidak ada garansi apa pun. Gunakan dengan risiko sendiri.
- Proyek ini **tidak berafiliasi** dengan minPanel atau thecoders.biz.id.
- Hasil audit bisa berisi data sensitif (IP, hostname, traffic). **Jangan di-commit ke repo publik.**

---

## Apa yang dilakukan

1. Snapshot kondisi sistem sebelum install: akun, cron, `authorized_keys`, sudoers, SUID, port, hash file.
2. Menanam **canary secret** palsu (`/root/.ssh/id_ed25519`, `/root/.aws/credentials`, `/root/.env`) dengan token unik.
3. Menangkap seluruh traffic jaringan ke `capture.pcap` + query DNS.
4. Menjalankan `install.sh` resmi dari situs vendor.
5. Snapshot setelah install, lalu **diff** perubahan sistem.
6. Menempel `strace` ke proses `minpanel` (syscall `network` + `execve`).
7. Mengecek apakah canary bocor ke traffic.

---

## Kebutuhan

| Item | Keterangan |
|---|---|
| OS | Ubuntu 22.04/24.04, Debian 11/12 |
| Arsitektur | x86_64 (amd64) atau arm64 |
| Akses | root |
| Resource | 1 vCPU, 1 GB RAM |
| Lingkungan | VPS sewa per jam, atau VM lokal |

---

## Pemakaian

```bash
# di lokal
scp minpanel-audit.sh root@IP_VPS:/root/

# di VPS
ssh root@IP_VPS
sha256sum /root/minpanel-audit.sh   # cocokkan dengan hash rilis
bash /root/minpanel-audit.sh --yes --observe 1800
```

Opsi:

| Opsi | Default | Fungsi |
|---|---|---|
| `--yes` | — | wajib; konfirmasi bahwa kamu paham risikonya |
| `--observe N` | `600` | lama observasi jaringan (detik) |
| `--force` | mati | lanjut walau `install.sh` berubah dari versi yang direview |

Script akan **berhenti sendiri (exit 2)** kalau hash `install.sh` berbeda dari versi yang sudah direview, kecuali `--force` diberikan.

### Hash rilis awal (15 Des 2026)

```
minpanel-audit.sh   02b37b814ea9da1ea0b7b57a7f793f427ed3a56420ba9b17ab4e0e38f4be461b
install.sh          3446a08d38707bb39faa9eb260aa6a20141df4da6cbc54e7ed77ed452c9b2e59
minpanel (amd64)    07d1a7dea9d5e156cf018b165b485349e8c0bf3246040aed1c5afcb00b2ce4ea
```

---

## Output

Semua hasil ada di `/root/minpanel-audit-<timestamp>/`.

| File | Isi |
|---|---|
| `canary-traffic.txt` | **Harus kosong.** Isi = kredensial palsu bocor ke jaringan. |
| `triage.txt` | Diff port, akun, service, SUID, `authorized_keys`, cron. |
| `dns-queries.txt` | Query DNS selama observasi. |
| `capture.pcap` | Rekaman penuh traffic (buka dengan Wireshark). |
| `strace.txt` | `connect` dan `execve` dari proses `minpanel`. |
| `files.diff` | File baru/berubah setelah install. |
| `minpanel-journal.txt` | Log service dari journald. |
| `after-system.txt` | Kondisi lengkap sistem setelah install. |
| `minpanel.sha256` | Hash binary yang terpasang. |
| `setup-headers.txt` | Header HTTP endpoint `/setup`. |

### Cara membaca cepat

1. **`canary-traffic.txt`** kosong? Bagus. Ada isinya? Ada indikasi exfiltration.
2. **`triage.txt`** — yang wajar: service `minpanel` dan port `8888`. Yang mencurigakan: user baru, `authorized_keys` berubah, SUID baru, cron tak dikenal.
3. **`dns-queries.txt`** — bandingkan dengan domain yang wajar (repo apt, domain vendor). Domain aneh atau beacon berulang patut dicurigai.
4. **`strace.txt`** — lihat `connect()` dan `execve()` di luar dugaan.
5. **`files.diff`** — perubahan di `/etc/passwd`, `/etc/sudoers`, `/etc/ld.so.preload`, `/etc/cron*`, `/root/.ssh` adalah red flag.

---

## Batasan

- Traffic **HTTPS tidak bisa dibaca isinya**, hanya SNI/host. Pcap membuktikan *ke mana* koneksi pergi, bukan *apa* isinya.
- Canary hanya terdeteksi jika dikirim dalam **plaintext**.
- Audit hanya melihat perilaku **saat itu**. Backdoor berbasis trigger (tanggal, perintah, kondisi tertentu) tidak akan muncul.
- `version.json` vendor saat ini mengembalikan 404, jadi jalur auto-update kemungkinan dorman. Interval pengecekan periodik tidak diketahui.
- Binary Go yang diuji tidak di-strip, tapi tetap tertutup — analisis statis punya batas.

---

## Hasil yang mungkin

| Temuan | Arti |
|---|---|
| Tidak ada anomali | Tidak ada indikasi jahat **pada saat pengujian**. Bukan jaminan aman. |
| Koneksi ke domain tak dikenal | Perlu diselidiki; bisa telemetri, bisa lebih. |
| File sistem berubah di luar ekspektasi | Jangan dipakai. |
| Canary muncul di traffic | Anggap sebagai kompromi; destroy VM segera. |

---

## English summary

`minpanel-audit.sh` is a dynamic-analysis helper for the minPanel installer. It must be run **only inside a disposable VM**. It snapshots the system, plants canary credentials, captures network traffic, runs the vendor installer as root, then diffs the filesystem and inspects the running process with `strace`. See the output table above. **No warranty. Not affiliated with minPanel.** Never run this on production.

---

## Lisensi

MIT — lihat [LICENSE](LICENSE).
