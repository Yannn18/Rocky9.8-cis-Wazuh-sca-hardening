# Rocky9.8-cis-Wazuh-sca-hardening

Kumpulan skrip otomatisasi _hardening_ dan pengukuran waktu verifikasi remediasi (_Mean Time to Verify_ / MTTV) berbasis **CIS Rocky Linux 9 Benchmark v1.0.0** menggunakan modul **Wazuh Security Configuration Assessment (SCA)** pada **Rocky Linux 9.8**.

## Peringatan Keamanan

Seluruh skrip dijalankan dengan hak akses `root` dan memodifikasi konfigurasi sistem kritis, termasuk:

- Kebijakan firewall `nftables` (`default deny` / `policy drop`)
- Konfigurasi akses OpenSSH (`AllowUsers` / `AllowGroups`, batas autentikasi, banner)
- Kebijakan kata sandi, PAM, `faillock`, dan `sudo`/`su`
- Parameter kernel/bootloader GRUB, `auditd`, `rsyslog`, dan `systemd-journald`

**Jangan jalankan langsung pada server produksi.** Selalu uji di lingkungan virtualisasi terisolasi (_snapshot_ VM siap _rollback_) dan pastikan sesi SSH tetap aman serta port komunikasi Wazuh Agent (`1514/tcp`, `1515/tcp`) tetap diizinkan.

Repositori berisi lima skrip Bash modular untuk 45 kontrol target dari 166 kontrol kebijakan `cis_rocky_linux_9`
| Skrip | Domain CIS Benchmark | Kontrol Target |
| :------------ | :---------------------------------------- | :------------: |
| `initial.sh` | 1. Initial Setup | 9 |
| `services.sh` | 2. Services | 1 |
| `network.sh` | 3. Network Configuration | 2 |
| `logging.sh` | 4. Logging and Auditing | 9 |
| `access.sh` | 5. Access, Authentication & Authorization | 24 |

\*(Domain 6 — System Maintenance sudah 100% patuh sejak kondisi baseline sehingga tidak memerlukan skrip remediasi.)\_

---

## Prasyarat

1. Akses `root` atau `sudo` pada node target Rocky Linux 9.8.
2. Wazuh Agent aktif dan terdaftar pada Wazuh Manager dengan kebijakan `cis_rocky_linux_9` berjalan.
3. Kredensial REST API Wazuh Manager (port `55000`) dapat diakses dari node target.
4. Utilitas standar Linux/CLI yang dibutuhkan skrip (mis. `bash`, `curl`, `python3`/`jq` sesuai dependensi skrip).
5. Pastikan skrip memiliki izin eksekusi:
   ```bash
   chmod +x access.sh
   ```

---

## jalankan script dengan langkah berikut:

```bash
export WAZUH_API=https://<IP_MANAGER>:55000 WAZUH_USER=<user> WAZUH_PASS='<pass>'

# cek auth dan policy
sudo -E ./access.sh debug

# cek auth dan policy
sudo -E ./access.sh list

# pemetaan check, ID, hasil, dan judul
sudo -E ./access.sh range 31614 31654

# semua check di rentang ID, untuk verifikasi
sudo -E REPEAT=1 ./access.sh run cron_crontab

# semua 24 check
REPEAT=3 sudo -E ./access.sh run

# kembalikan konfigurasi asli
sudo -E ./access.sh restore
```
