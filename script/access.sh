#!/usr/bin/env bash
# =============================================================================
# access.sh - Ukur MTTD per check CIS Wazuh SCA (Rocky Linux 9.x)
# Domain 5 - Access, Authentication & Authorization (24 check)
#
# Definisi:
#   T0 = waktu setelah konfigurasi diubah DAN service terkait di-restart
#   T1 = waktu Wazuh (API manager) sudah menampilkan hasil check = passed
#        setelah wazuh-agent di-restart
#   MTTD = T1 - T0 (detik); dirata-rata dari REPEAT kali percobaan
#
# Jalankan di AGENT (Rocky Linux) sebagai root (sudo). Butuh akses API manager
# (port 55000) dengan user yang boleh membaca SCA.
#
#   export WAZUH_API=https://10.0.0.10:55000 WAZUH_USER=wazuh-wui WAZUH_PASS='xxx'
#   ./access.sh debug                  # cek auth + daftar policy agent
#   ./access.sh list                   # pemetaan check -> ID + judul + hasil sekarang
#   ./access.sh range 31614 31654      # semua check di rentang ID (untuk verifikasi pemetaan)
#   ./access.sh find 'sshd banner'     # cari ID dari judul (regex)
#   ./access.sh run cron_crontab       # satu check
#   REPEAT=3 ./access.sh run           # semua 24 check
#   ./access.sh restore                # kembalikan konfigurasi asli
#
# PERHATIAN (jalankan di VM lab):
#   - ssh_access membatasi login SSH (AllowGroups wheel / AllowUsers). Skrip menolak
#     jika $SUDO_USER tidak termasuk, tetapi tetap SIMPAN sesi SSH kedua / akses konsol.
#   - authselect_* dan pwhistory mengubah stack PAM; sediakan akses konsol.
# =============================================================================
set -u

# ---------- Konfigurasi (bisa di-override lewat environment) ----------
WAZUH_API="${WAZUH_API:-https://127.0.0.1:55000}"
WAZUH_USER="${WAZUH_USER:-wazuh}"
WAZUH_PASS="${WAZUH_PASS:-}"
POLICY_ID="${POLICY_ID:-cis_rocky_linux_9}" # otomatis dicari jika tidak cocok
POLICY_FILE="${POLICY_FILE:-/var/ossec/ruleset/sca/cis_rocky_linux_9.yml}"
REPEAT="${REPEAT:-3}"     # ulangan per check
POLL="${POLL:-2}"         # interval polling API (detik) = resolusi pengukuran
TIMEOUT="${TIMEOUT:-600}" # batas tunggu per fase (detik)
BAD_MAX="${BAD_MAX:-15}"  # polling berturut-turut 'none'/'error' sebelum berhenti
OUT_DIR="${OUT_DIR:-/root/access}"
BACKUP="$OUT_DIR/backup"
CSV="$OUT_DIR/access_$(date +%Y%m%d_%H%M%S).csv"
LAST_API="$OUT_DIR/last_api.txt"
ACT_LOG="$OUT_DIR/actions.log"
AGENT_ID="${AGENT_ID:-$(awk 'NR==1{print $1}' /var/ossec/etc/client.keys 2>/dev/null)}"

# Parameter SSH
SSH_ALLOW_GROUPS="${SSH_ALLOW_GROUPS:-wheel}"
SSH_ALLOW_USERS="${SSH_ALLOW_USERS:-}" # jika diisi, dipakai AllowUsers (bukan AllowGroups)
AUTH_NAME="${AUTH_NAME:-cis-custom}"   # nama profil authselect kustom

# Path (bisa di-override, mis. untuk uji)
SSHD_DROP="${SSHD_DROP:-/etc/ssh/sshd_config.d/99-hardening.conf}"
SUDOERS="${SUDOERS:-/etc/sudoers}"
SUDOERS_D="${SUDOERS_D:-/etc/sudoers.d}"
PAM_SU="${PAM_SU:-/etc/pam.d/su}"
PWQUALITY="${PWQUALITY:-/etc/security/pwquality.conf}"
FAILLOCK="${FAILLOCK:-/etc/security/faillock.conf}"
LOGIN_DEFS="${LOGIN_DEFS:-/etc/login.defs}"
USERADD_DEF="${USERADD_DEF:-/etc/default/useradd}"
SHADOW="${SHADOW:-/etc/shadow}"
SUDO_PTY="$SUDOERS_D/90-cis-use_pty"
SUDO_LOG="$SUDOERS_D/91-cis-logfile"

CHECKS="cron_crontab cron_hourly cron_daily cron_weekly cron_monthly cron_d \
ssh_access ssh_banner ssh_maxauthtries ssh_maxstartups ssh_logingracetime ssh_clientalive \
sudo_use_pty sudo_logfile su_wheel \
authselect_custom authselect_faillock pwquality faillock_lockout pwhistory \
pass_max_days pass_min_days pass_warn_age useradd_inactive"

# File yang dicadangkan sekali (yang tidak ada dicatat sebagai '.absent' -> dihapus saat restore)
MANAGED_FILES="$SSHD_DROP $SUDOERS $SUDO_PTY $SUDO_LOG $PAM_SU $PWQUALITY $FAILLOCK $LOGIN_DEFS $USERADD_DEF"
CRON_PATHS="/etc/crontab /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/cron.d"

log() { printf '[%s] %s\n' "$(date +%T)" "$*" >&2; }
now() { date +%s.%N; }

# =============================================================================
# Pemetaan check -> judul di policy Wazuh (regex, tidak peka huruf besar/kecil)
# ID dicari lewat API berdasarkan judul. Override manual: ID_<NAMA_HURUF_BESAR>=<id>
# Jika judul tidak ketemu, dipakai ID cadangan (urutan CIS) bila ada.
# =============================================================================
check_regex() {
    case $1 in
    cron_crontab) echo 'permissions on /etc/crontab' ;;
    cron_hourly) echo 'permissions on /etc/cron\.hourly' ;;
    cron_daily) echo 'permissions on /etc/cron\.daily' ;;
    cron_weekly) echo 'permissions on /etc/cron\.weekly' ;;
    cron_monthly) echo 'permissions on /etc/cron\.monthly' ;;
    cron_d) echo 'permissions on /etc/cron\.d\b' ;;
    ssh_access) echo 'SSH access is limited' ;;
    ssh_banner) echo 'SSH warning banner' ;;
    ssh_maxauthtries) echo 'SSH MaxAuthTries' ;;
    ssh_maxstartups) echo 'SSH MaxStartups' ;;
    ssh_logingracetime) echo 'SSH LoginGraceTime' ;;
    ssh_clientalive) echo 'SSH Idle Timeout Interval' ;;
    sudo_use_pty) echo 'sudo commands use pty' ;;
    sudo_logfile) echo 'sudo log file exists' ;;
    su_wheel) echo 'access to the su command is restricted' ;;
    authselect_custom) echo 'custom authselect profile' ;;
    authselect_faillock) echo 'authselect includes with-faillock' ;;
    pwquality) echo 'password creation requirements' ;;
    faillock_lockout) echo 'lockout for failed password attempts' ;;
    pwhistory) echo 'password reuse is limited' ;;
    pass_max_days) echo 'password expiration is 365 days or less' ;;
    pass_min_days) echo 'minimum days between password changes' ;;
    pass_warn_age) echo 'password expiration warning days' ;;
    useradd_inactive) echo 'inactive password lock' ;;
    esac
}

# ID cadangan (dari checks_Pretest.csv policy cis_rocky_linux_9), dipakai jika judul tidak ketemu.
check_fallback() {
    case $1 in
    ssh_access) echo 31621 ;; ssh_banner) echo 31632 ;; ssh_maxauthtries) echo 31633 ;;
    ssh_maxstartups) echo 31634 ;; ssh_logingracetime) echo 31636 ;; ssh_clientalive) echo 31637 ;;
    cron_crontab) echo 31614 ;; cron_hourly) echo 31615 ;; cron_daily) echo 31616 ;;
    cron_weekly) echo 31617 ;; cron_monthly) echo 31618 ;; cron_d) echo 31619 ;;
    sudo_use_pty) echo 31639 ;; sudo_logfile) echo 31640 ;; su_wheel) echo 31644 ;;
    authselect_custom) echo 31645 ;; authselect_faillock) echo 31646 ;; pwquality) echo 31647 ;;
    faillock_lockout) echo 31648 ;; pwhistory) echo 31649 ;;
    pass_max_days) echo 31651 ;; pass_min_days) echo 31652 ;; pass_warn_age) echo 31653 ;;
    useradd_inactive) echo 31654 ;;
    esac
}

check_id() {
    local name=$1 var id
    var="ID_${name^^}"
    id=${!var:-}
    [[ -n $id ]] && {
        echo "$id"
        return
    }
    id=$(api_find_id "$(check_regex "$name")")
    [[ -n $id ]] && {
        echo "$id"
        return
    }
    check_fallback "$name"
}

# title_ok NAMA JUDUL : 0 jika judul cocok dengan regex check (atau ID di-override manual / FORCE_ID=1)
title_ok() {
    local var="ID_${1^^}"
    [[ -n ${!var:-} || ${FORCE_ID:-0} == 1 ]] && return 0
    grep -qiP "$(check_regex "$1")" <<<"$2"
}

# =============================================================================
# Helper konfigurasi
# =============================================================================
# set_kv FILE KEY VALUE [SEP] : ganti baris KEY=... (aktif/komentar) atau tambahkan di akhir
set_kv() {
    local f=$1 k=$2 v=$3 sep=${4:-=}
    if grep -qE "^[[:space:]]*#?[[:space:]]*${k}[[:space:]]*=" "$f" 2>/dev/null; then
        sed -i -E "s|^[[:space:]]*#?[[:space:]]*${k}[[:space:]]*=.*|${k}${sep}${v}|" "$f"
    else
        echo "${k}${sep}${v}" >>"$f"
    fi
}

# set_ws FILE KEY VALUE : format 'KEY<spasi>VALUE' (login.defs). Hanya baris AKTIF yang diganti
# (baris komentar penjelasan di login.defs tidak disentuh).
set_ws() {
    local f=$1 k=$2 v=$3
    if grep -qE "^[[:space:]]*${k}[[:space:]]+" "$f"; then
        sed -i -E "s|^[[:space:]]*${k}[[:space:]]+.*|${k}\t${v}|" "$f"
    else
        printf '%s\t%s\n' "$k" "$v" >>"$f"
    fi
}

# Pengguna ber-password sungguhan (filter yang sama dengan rule Wazuh: bukan '!...' dan bukan 1 karakter)
shadow_users() { awk -F: '$1 ~ /^[A-Za-z0-9_@-]+$/ && $2 !~ /^!/ && length($2) > 1 {print $1}' "$SHADOW"; }
# chage_all OPSI NILAI : chage OPSI NILAI untuk semua pengguna ber-password
chage_all() {
    local u
    for u in $(shadow_users); do chage "$1" "$2" "$u" || return 1; done
}
# chage_warn_fix : PASS_WARN_AGE >= 7 untuk semua akun yang kolom warn-nya kosong / < 7
chage_warn_fix() {
    local u
    for u in $(awk -F: '$1 ~ /^[A-Za-z0-9_@-]+$/ && ($6 == "" || $6 + 0 < 7) {print $1}' "$SHADOW"); do
        chage -W 7 "$u" || return 1
    done
}

backup_once() {
    local f=$1 b
    b="$BACKUP/$(echo "$f" | tr / _)"
    [[ -e $b || -e $b.absent ]] && return 0
    if [[ -f $f ]]; then cp -p "$f" "$b"; else : >"$b.absent"; fi
}

init_backups() {
    local f
    mkdir -p "$OUT_DIR" "$BACKUP"
    for f in $MANAGED_FILES; do backup_once "$f"; done
    [[ -f $BACKUP/stat.list ]] || stat -c '%a %U:%G %n' $CRON_PATHS >"$BACKUP/stat.list" 2>/dev/null
    # umur password per akun (user:min:max:warn:inactive) untuk restore setelah chage
    [[ -f $BACKUP/shadow_aging.txt ]] || awk -F: '{print $1":"$4":"$5":"$6":"$7}' "$SHADOW" >"$BACKUP/shadow_aging.txt" 2>/dev/null
    if command -v authselect >/dev/null 2>&1 && [[ ! -f $BACKUP/authselect_orig.txt ]]; then
        authselect current -r >"$BACKUP/authselect_orig.txt" 2>/dev/null
    fi
}

# act FUNC : jalankan fungsi, catat output ke actions.log, kembalikan status fungsi
act() { {
    echo "### $(date -Is) $1"
    "$1"
} >>"$ACT_LOG" 2>&1; }

# =============================================================================
# DEFINISI CHECK: apply (compliant) / revert (non-compliant) / restart / verify
# =============================================================================

# --- Cron (CIS 5.1.2-5.1.7): root:root, 0600 (/etc/crontab) / 0700 (direktori) ---
for _p in crontab:/etc/crontab:0600:0644 hourly:/etc/cron.hourly:0700:0755 \
    daily:/etc/cron.daily:0700:0755 weekly:/etc/cron.weekly:0700:0755 \
    monthly:/etc/cron.monthly:0700:0755 d:/etc/cron.d:0700:0755; do
    IFS=: read -r _n _path _good _bad <<<"$_p"
    eval "c_cron_${_n}_apply()   { chown root:root '$_path' && chmod $_good '$_path'; }
        c_cron_${_n}_revert()  { chmod $_bad '$_path'; }
        c_cron_${_n}_restart() { systemctl restart crond; }
        c_cron_${_n}_verify()  { stat -c '%a %U:%G %n' '$_path'; }"
done
unset _p _n _path _good _bad

# --- SSH (CIS 5.2.x): drop-in 99-hardening.conf ---
ssh_set() { # KEY VALUE
    mkdir -p "$(dirname "$SSHD_DROP")"
    [[ -f $SSHD_DROP ]] || {
        : >"$SSHD_DROP"
        chmod 0600 "$SSHD_DROP"
    }
    sed -i -E "/^[[:space:]]*$1[[:space:]]+/Id" "$SSHD_DROP"
    echo "$1 $2" >>"$SSHD_DROP"
}
ssh_unset() {
    [[ -f $SSHD_DROP ]] && sed -i -E "/^[[:space:]]*$1[[:space:]]+/Id" "$SSHD_DROP"
    return 0
}
ssh_restart() {
    sshd -t || return 1
    systemctl restart sshd
}
ssh_show() { sshd -T 2>/dev/null | grep -Ei "^($1) "; }

c_ssh_access_apply() {
    if [[ -n $SSH_ALLOW_USERS ]]; then
        if [[ -n ${SUDO_USER:-} && " $SSH_ALLOW_USERS " != *" $SUDO_USER "* ]]; then
            echo "ABORT: $SUDO_USER tidak ada di SSH_ALLOW_USERS -> bisa terkunci"
            return 1
        fi
        ssh_set AllowUsers "$SSH_ALLOW_USERS"
    else
        getent group "$SSH_ALLOW_GROUPS" >/dev/null || {
            echo "grup $SSH_ALLOW_GROUPS tidak ada"
            return 1
        }
        if [[ -n ${SUDO_USER:-} ]] && ! id -nG "$SUDO_USER" | tr ' ' '\n' | grep -qx "$SSH_ALLOW_GROUPS"; then
            echo "ABORT: $SUDO_USER bukan anggota grup $SSH_ALLOW_GROUPS -> bisa terkunci"
            return 1
        fi
        ssh_set AllowGroups "$SSH_ALLOW_GROUPS"
    fi
}
c_ssh_access_revert() {
    ssh_unset AllowUsers
    ssh_unset AllowGroups
}
c_ssh_access_restart() { ssh_restart; }
c_ssh_access_verify() { ssh_show 'allowusers|allowgroups'; }

c_ssh_banner_apply() {
    [[ -s /etc/issue.net ]] || echo "Authorized use only" >/etc/issue.net
    ssh_set Banner /etc/issue.net
}
c_ssh_banner_revert() { ssh_unset Banner; }
c_ssh_banner_restart() { ssh_restart; }
c_ssh_banner_verify() { ssh_show 'banner'; }

c_ssh_maxauthtries_apply() { ssh_set MaxAuthTries 4; }
c_ssh_maxauthtries_revert() { ssh_unset MaxAuthTries; }
c_ssh_maxauthtries_restart() { ssh_restart; }
c_ssh_maxauthtries_verify() { ssh_show 'maxauthtries'; }

c_ssh_maxstartups_apply() { ssh_set MaxStartups 10:30:60; }
c_ssh_maxstartups_revert() { ssh_unset MaxStartups; }
c_ssh_maxstartups_restart() { ssh_restart; }
c_ssh_maxstartups_verify() { ssh_show 'maxstartups'; }

c_ssh_logingracetime_apply() { ssh_set LoginGraceTime 60; }
c_ssh_logingracetime_revert() { ssh_unset LoginGraceTime; }
c_ssh_logingracetime_restart() { ssh_restart; }
c_ssh_logingracetime_verify() { ssh_show 'logingracetime'; }

c_ssh_clientalive_apply() { ssh_set ClientAliveInterval 300; }
c_ssh_clientalive_revert() { ssh_unset ClientAliveInterval; }
c_ssh_clientalive_restart() { ssh_restart; }
c_ssh_clientalive_verify() { ssh_show 'clientaliveinterval|clientalivecountmax'; }

# --- sudo & su (CIS 5.3.x) ---
sudo_drop_write() { # FILE LINE : tulis drop-in hanya jika lolos visudo -cf
    local tmp rc=0
    tmp=$(mktemp) || return 1
    printf '%s\n' "$2" >"$tmp"
    if visudo -cf "$tmp" >/dev/null; then
        install -m 0440 -o root -g root "$tmp" "$1"
    else
        echo "visudo menolak: $2"
        rc=1
    fi
    rm -f "$tmp"
    return $rc
}
sudoers_strip() { # REGEX : hapus baris dari sudoers utama (tervalidasi visudo)
    local tmp rc=0
    tmp=$(mktemp) || return 1
    grep -Ev "$1" "$SUDOERS" >"$tmp"
    if visudo -cf "$tmp" >/dev/null; then
        install -m 0440 -o root -g root "$tmp" "$SUDOERS"
    else
        echo "visudo menolak hasil strip"
        rc=1
    fi
    rm -f "$tmp"
    return $rc
}

c_sudo_use_pty_apply() { sudo_drop_write "$SUDO_PTY" 'Defaults use_pty'; }
c_sudo_use_pty_revert() {
    rm -f "$SUDO_PTY"
    sudoers_strip '^[[:space:]]*Defaults[[:space:]]+use_pty'
}
c_sudo_use_pty_restart() { :; } # sudo tidak punya service
c_sudo_use_pty_verify() { grep -rE '^[[:space:]]*Defaults[[:space:]].*use_pty' "$SUDOERS" "$SUDOERS_D" || echo "(use_pty tidak ada)"; }

c_sudo_logfile_apply() { sudo_drop_write "$SUDO_LOG" 'Defaults logfile="/var/log/sudo.log"'; }
c_sudo_logfile_revert() {
    rm -f "$SUDO_LOG"
    sudoers_strip '^[[:space:]]*Defaults[[:space:]]+logfile'
}
c_sudo_logfile_restart() { :; }
c_sudo_logfile_verify() { grep -rE '^[[:space:]]*Defaults[[:space:]].*logfile' "$SUDOERS" "$SUDOERS_D" || echo "(logfile tidak ada)"; }

c_su_wheel_apply() {
    sed -i -E 's/^[[:space:]]*#[[:space:]]*(auth[[:space:]]+(required|requisite)[[:space:]]+pam_wheel\.so.*)$/\1/' "$PAM_SU"
    grep -Eq '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+pam_wheel\.so.*use_uid' "$PAM_SU" ||
        sed -i -E '/^auth[[:space:]]+sufficient[[:space:]]+pam_rootok\.so/a auth            required        pam_wheel.so use_uid' "$PAM_SU"
}
c_su_wheel_revert() { sed -i -E 's/^([[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+pam_wheel\.so.*)$/#\1/' "$PAM_SU"; }
c_su_wheel_restart() { :; } # PAM dibaca saat login/su berikutnya
c_su_wheel_verify() { grep -n 'pam_wheel' "$PAM_SU"; }

# --- authselect & PAM (CIS 5.4.1-5.5.3) ---
auth_cur() { authselect current -r 2>/dev/null; } # "profil fitur1 fitur2"
auth_profile() { auth_cur | awk '{print $1}'; }
auth_custom_dir() {
    local p
    p=$(auth_profile)
    [[ $p == custom/* ]] || return 1
    echo "/etc/authselect/custom/${p#custom/}"
}

c_authselect_custom_apply() {
    local cur feats
    read -r cur feats <<<"$(auth_cur)"
    [[ $cur == custom/* ]] && return 0
    [[ -d /etc/authselect/custom/$AUTH_NAME ]] ||
        authselect create-profile "$AUTH_NAME" -b "${cur:-sssd}" --symlink-meta || return 1
    # shellcheck disable=SC2086
    authselect select "custom/$AUTH_NAME" $feats --force
}
c_authselect_custom_revert() {
    local orig feats
    read -r orig feats <"$BACKUP/authselect_orig.txt" 2>/dev/null || return 0
    [[ -n $orig && $orig != custom/* ]] || return 0
    # shellcheck disable=SC2086
    authselect select "$orig" $feats --force
}
c_authselect_custom_restart() { :; }
c_authselect_custom_verify() { authselect current 2>&1 | head -5; }

c_authselect_faillock_apply() { authselect enable-feature with-faillock; }
c_authselect_faillock_revert() { authselect disable-feature with-faillock; }
c_authselect_faillock_restart() { :; }
c_authselect_faillock_verify() { authselect current 2>&1 | head -6; }

# Rule Wazuh 31647 (semua harus benar): pam_pwquality.so di system-auth DAN password-auth harus memuat
# 'try_first_pass' dan 'retry=', pwquality.conf minlen >= 14, dan ada minclass / *credit.
pwq_pam() { # DIR add|del : atur argumen pam_pwquality.so pada profil authselect kustom
    local f
    for f in system-auth password-auth; do
        if [[ ! -f $1/$f || -L $1/$f ]]; then
            [[ $2 == del ]] && continue
            echo "$1/$f tidak ada atau symlink"
            return 1
        fi
        sed -i -E '/^password[[:space:]]+requisite[[:space:]]+pam_pwquality\.so/s/[[:space:]]+(try_first_pass|retry=[0-9]+)//g' "$1/$f"
        [[ $2 == add ]] && sed -i -E '/^password[[:space:]]+requisite[[:space:]]+pam_pwquality\.so/s/[[:space:]]*$/ try_first_pass retry=3/' "$1/$f"
    done
    return 0
}
c_pwquality_apply() {
    local d
    set_kv "$PWQUALITY" minlen 14 " = "
    set_kv "$PWQUALITY" minclass 4 " = "
    c_authselect_custom_apply || return 1
    d=$(auth_custom_dir) || return 1
    pwq_pam "$d" add || return 1
    authselect apply-changes
}
c_pwquality_revert() {
    local d
    set_kv "$PWQUALITY" minlen 8 " = "
    set_kv "$PWQUALITY" minclass 0 " = "
    for d in "/etc/authselect/custom/$AUTH_NAME" "$(auth_custom_dir)"; do
        [[ -n $d && -d $d ]] && pwq_pam "$d" del
    done
    auth_custom_dir >/dev/null && authselect apply-changes
    return 0
}
c_pwquality_restart() { :; } # dibaca pam_pwquality saat ganti password
c_pwquality_verify() { grep -En '^[[:space:]]*(minlen|minclass)' "$PWQUALITY"; }

c_faillock_lockout_apply() {
    set_kv "$FAILLOCK" deny 5 " = "
    set_kv "$FAILLOCK" fail_interval 900 " = "
    set_kv "$FAILLOCK" unlock_time 900 " = "
}
c_faillock_lockout_revert() {
    set_kv "$FAILLOCK" deny 10 " = "
    set_kv "$FAILLOCK" fail_interval 900 " = "
    set_kv "$FAILLOCK" unlock_time 600 " = "
}
c_faillock_lockout_restart() { :; }
c_faillock_lockout_verify() { grep -En '^[[:space:]]*(deny|fail_interval|unlock_time)' "$FAILLOCK"; }

# pwhistory: sisipkan 'password requisite pam_pwhistory.so remember=5 use_authtok' sebelum pam_unix.so
# pada system-auth & password-auth di profil kustom (salinan file, bukan symlink)
# Rule Wazuh 31649 (semua harus benar, hanya system-auth dibaca): baris 'password requisite pam_pwhistory.so'
# DAN baris 'password sufficient pam_unix.so' keduanya memuat remember=N dengan N >= 5.
pwunix_remember() { # DIR add|del : remember=5 pada baris pam_unix.so (password sufficient)
    local f
    for f in system-auth password-auth; do
        [[ -f $1/$f && ! -L $1/$f ]] || continue
        sed -i -E '/^password[[:space:]]+sufficient[[:space:]]+pam_unix\.so/s/[[:space:]]+remember=[0-9]+//g' "$1/$f"
        [[ $2 == add ]] && sed -i -E '/^password[[:space:]]+sufficient[[:space:]]+pam_unix\.so/s/[[:space:]]*$/ remember=5/' "$1/$f"
    done
    return 0
}
pwhistory_strip() { # DIR
    local f
    for f in system-auth password-auth; do
        [[ -f $1/$f ]] && sed -i -E '/^password[[:space:]]+(requisite|required)[[:space:]]+pam_pwhistory\.so.*remember=/d' "$1/$f"
    done
    return 0
}
pwhistory_add() { # DIR
    local f
    for f in system-auth password-auth; do
        [[ -f $1/$f && ! -L $1/$f ]] || {
            echo "$1/$f tidak ada atau symlink"
            return 1
        }
        sed -i -E '0,/^password[[:space:]]+(sufficient|required|requisite)[[:space:]]+pam_unix\.so/s//password    requisite     pam_pwhistory.so remember=5 use_authtok\n&/' "$1/$f"
    done
}
c_pwhistory_apply() {
    local d
    c_authselect_custom_apply || return 1
    d=$(auth_custom_dir) || return 1
    pwhistory_strip "$d"
    pwhistory_add "$d" || return 1
    pwunix_remember "$d" add
    authselect apply-changes
}
c_pwhistory_revert() {
    local d
    for d in "/etc/authselect/custom/$AUTH_NAME" "$(auth_custom_dir)"; do
        [[ -n $d && -d $d ]] && {
            pwhistory_strip "$d"
            pwunix_remember "$d" del
        }
    done
    auth_custom_dir >/dev/null && authselect apply-changes
    return 0
}
c_pwhistory_restart() { :; }
c_pwhistory_verify() { grep -n 'pam_pwhistory' /etc/pam.d/system-auth /etc/pam.d/password-auth || echo "(pam_pwhistory tidak ada)"; }

# --- Masa berlaku password (CIS 5.6.1.1-5.6.1.4) ---
# Rule Wazuh membaca login.defs DAN /etc/shadow (per akun ber-password), jadi apply juga menjalankan chage.
c_pass_max_days_apply() { set_ws "$LOGIN_DEFS" PASS_MAX_DAYS 365 && chage_all -M 365; }
c_pass_max_days_revert() { set_ws "$LOGIN_DEFS" PASS_MAX_DAYS 99999; }
c_pass_max_days_restart() { :; }
c_pass_max_days_verify() { grep -E '^[[:space:]]*PASS_MAX_DAYS' "$LOGIN_DEFS"; }

# CATATAN 31652: rule login.defs di policy memuat 'PASS_MIN_DAYS^\s*' (tanda ^ di tengah pola) sehingga
# hampir pasti tidak pernah cocok -> check bisa tetap failed walau konfigurasi benar. Uji dgn TIMEOUT=120.
c_pass_min_days_apply() { set_ws "$LOGIN_DEFS" PASS_MIN_DAYS 1 && chage_all -m 1; }
c_pass_min_days_revert() { set_ws "$LOGIN_DEFS" PASS_MIN_DAYS 0; }
c_pass_min_days_restart() { :; }
c_pass_min_days_verify() { grep -E '^[[:space:]]*PASS_MIN_DAYS' "$LOGIN_DEFS"; }

c_pass_warn_age_apply() { set_ws "$LOGIN_DEFS" PASS_WARN_AGE 7 && chage_warn_fix; }
c_pass_warn_age_revert() { set_ws "$LOGIN_DEFS" PASS_WARN_AGE 0; }
c_pass_warn_age_restart() { :; }
c_pass_warn_age_verify() { grep -E '^[[:space:]]*PASS_WARN_AGE' "$LOGIN_DEFS"; }

c_useradd_inactive_apply() { useradd -D -f 30 && chage_all -I 30; }
c_useradd_inactive_revert() { useradd -D -f -1; }
c_useradd_inactive_restart() { :; }
c_useradd_inactive_verify() { useradd -D | grep INACTIVE; }

# =============================================================================
# Wazuh API
# =============================================================================
TOKEN=""
get_token() {
    TOKEN=$(curl -sk -u "$WAZUH_USER:$WAZUH_PASS" -X POST "$WAZUH_API/security/user/authenticate?raw=true")
}

# list_policy_ids -> satu policy_id per baris
list_policy_ids() {
    curl -sk -m 20 -H "Authorization: Bearer $TOKEN" "$WAZUH_API/sca/$AGENT_ID?limit=500" |
        python3 -c '
import sys, json
try:
    for p in json.load(sys.stdin)["data"]["affected_items"]:
        print(p.get("policy_id"))
except Exception:
    pass
'
}

list_policies() {
    local body
    body=$(curl -sk -m 20 -H "Authorization: Bearer $TOKEN" "$WAZUH_API/sca/$AGENT_ID?limit=500")
    python3 -c '
import sys, json
raw = sys.stdin.read()
try:
    for p in json.loads(raw)["data"]["affected_items"]:
        print("%s | %s | pass=%s fail=%s" % (p.get("policy_id"), p.get("name"), p.get("pass"), p.get("fail")))
except Exception:
    print("GAGAL parse. Respons mentah:", raw[:300])
' <<<"$body"
}

# sca_scan MODE ARG : telusuri semua halaman check (limit 500) di POLICY_ID
#   MODE=id    -> cari check dengan ID == ARG
#   MODE=title -> cari check pertama yang judulnya cocok regex ARG (case-insensitive)
# Output: "FOUND<TAB>id<TAB>result<TAB>title" | none | error
sca_scan() {
    local mode=$1 arg=$2 off=0 body out
    while :; do
        body=$(curl -sk -m 20 -H "Authorization: Bearer $TOKEN" \
            "$WAZUH_API/sca/$AGENT_ID/checks/$POLICY_ID?limit=500&offset=$off")
        printf '%s' "$body" >"$LAST_API"
        out=$(python3 -c '
import sys, json, re
mode, arg, off = sys.argv[1], sys.argv[2], int(sys.argv[3])
try:
    data = json.load(sys.stdin)["data"]
    items = data["affected_items"]
    for i in items:
        t = i.get("title") or ""
        hit = (str(i.get("id")) == arg) if mode == "id" else (re.search(arg, t, re.I) is not None)
        if hit:
            rules = " ;; ".join(str(x.get("rule", "")).replace("\t", " ") for x in (i.get("rules") or []))
            print("FOUND\t%s\t%s\t%s\t%s\t%s" % (i.get("id"), i.get("result", "none"), t, i.get("condition", ""), rules)); break
    else:
        print("MORE" if data["total_affected_items"] > off + len(items) else "NONE")
except Exception:
    print("ERROR")
' "$mode" "$arg" "$off" <<<"$body")
        case $out in
        FOUND*)
            echo "$out"
            return 0
            ;;
        MORE) off=$((off + 500)) ;;
        NONE)
            echo none
            return 0
            ;;
        *)
            echo error
            return 0
            ;;
        esac
    done
}

# sca_result ID -> passed | failed | none | error
sca_result() {
    local r
    r=$(sca_scan id "$1")
    case $r in FOUND*) cut -f3 <<<"$r" ;; *) echo "$r" ;; esac
}
sca_title() {
    local r
    r=$(sca_scan id "$1")
    [[ $r == FOUND* ]] && cut -f4 <<<"$r"
    return 0
}
api_find_id() {
    local r
    [[ -n ${1:-} ]] || return 0
    r=$(sca_scan title "$1")
    [[ $r == FOUND* ]] && cut -f2 <<<"$r"
    return 0
}

# sca_range LO HI : cetak semua check dengan ID di rentang (untuk verifikasi pemetaan)
sca_range() {
    local lo=$1 hi=$2 off=0 body out
    while :; do
        body=$(curl -sk -m 20 -H "Authorization: Bearer $TOKEN" \
            "$WAZUH_API/sca/$AGENT_ID/checks/$POLICY_ID?limit=500&offset=$off")
        printf '%s' "$body" >"$LAST_API"
        out=$(python3 -c '
import sys, json
lo, hi, off = int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
try:
    data = json.load(sys.stdin)["data"]
    items = data["affected_items"]
    for i in items:
        if lo <= int(i.get("id", -1)) <= hi:
            print("ROW\t%s\t%s\t%s" % (i["id"], i.get("result", "none"), i.get("title", "")))
    print("MORE" if data["total_affected_items"] > off + len(items) else "NONE")
except Exception:
    print("ERROR")
' "$lo" "$hi" "$off" <<<"$body")
        grep '^ROW' <<<"$out" | cut -f2- | awk -F'\t' '{printf "%s  %-7s %s\n", $1, $2, $3}'
        case $(tail -n1 <<<"$out") in
        MORE) off=$((off + 500)) ;;
        NONE) return 0 ;;
        *)
            echo "ERROR API (lihat $LAST_API)"
            return 1
            ;;
        esac
    done
}

# probe_policy NAMA : 0 jika check NAMA ditemukan di POLICY_ID saat ini
probe_policy() {
    local name=$1 fb r
    [[ -n $(api_find_id "$(check_regex "$name")") ]] && return 0
    fb=$(check_fallback "$name")
    [[ -n $fb ]] || return 1
    r=$(sca_result "$fb")
    [[ $r != none && $r != error ]]
}

# resolve_policy NAMA : pakai POLICY_ID konfigurasi dulu, lalu semua policy milik agent
resolve_policy() {
    local p
    for p in "$POLICY_ID" $(list_policy_ids); do
        POLICY_ID=$p
        if probe_policy "$1"; then
            log "policy_id=$POLICY_ID"
            return 0
        fi
    done
    return 1
}

# wait_for ID HASIL : poll sampai hasil sesuai; cetak timestamp (T1) ke stdout
# return 0 = cocok, 1 = timeout, 2 = API/policy bermasalah (none/error terus-menerus)
wait_for() {
    local id=$1 want=$2 start r bad=0
    start=$(date +%s)
    while :; do
        r=$(sca_result "$id")
        if [[ $r == "$want" ]]; then
            now
            return 0
        fi
        case $r in
        error)
            get_token
            bad=$((bad + 1))
            ;;
        none) bad=$((bad + 1)) ;;
        *) bad=0 ;;
        esac
        if ((bad >= BAD_MAX)); then
            log "FATAL: API mengembalikan '$r' ${bad}x berturut-turut untuk ID $id (agent=$AGENT_ID policy=$POLICY_ID)"
            log "Respons terakhir: $(head -c 300 "$LAST_API")"
            log "Diagnosa: $0 debug $id"
            return 2
        fi
        if (($(date +%s) - start > TIMEOUT)); then return 1; fi
        sleep "$POLL"
    done
}

restart_agent() { systemctl restart wazuh-agent; }

# =============================================================================
# Eksekusi
# =============================================================================
run_check() {
    local name=$1 id n t0 t1 status mttd rc title
    declare -F "c_${name}_apply" >/dev/null || {
        log "SKIP: check tidak dikenal '$name' (lihat: $0 help)"
        return
    }
    id=$(check_id "$name")
    if [[ -z $id ]]; then
        log "SKIP $name: ID tidak ditemukan. Set ID_${name^^}=<id> (petakan dgn: $0 range 31600 31660)"
        echo "$(date -Is),$name,,,,,,ID_NOT_FOUND" >>"$CSV"
        return
    fi
    title=$(sca_title "$id")
    if ! title_ok "$name" "$title"; then
        log "SKIP $name: ID $id berjudul '${title:-?}' tidak cocok dengan check ini (ID cadangan salah?)."
        log "     Set ID_${name^^}=<id benar> (lihat: $0 range 31600 31660) atau FORCE_ID=1 untuk memaksa."
        echo "$(date -Is),$name,$id,,,,,ID_MISMATCH" >>"$CSV"
        return
    fi

    for ((n = 1; n <= REPEAT; n++)); do
        log "=== $name (ID $id: ${title:-?}) run $n/$REPEAT ==="

        # --- Fase baseline (tidak diukur): paksa non-compliant & tunggu Wazuh 'failed'
        act "c_${name}_revert" || log "WARN: revert gagal (lihat $ACT_LOG)"
        act "c_${name}_restart" || log "WARN: restart gagal (lihat $ACT_LOG)"
        restart_agent
        get_token
        wait_for "$id" failed >/dev/null
        rc=$?
        ((rc == 2)) && exit 2
        if ((rc != 0)); then
            log "baseline tidak 'failed' dalam ${TIMEOUT}s (cek: $0 debug $id ; $ACT_LOG)"
            echo "$(date -Is),$name,$id,$n,,,,BASELINE_TIMEOUT" >>"$CSV"
            continue
        fi

        # --- Fase terukur
        if ! act "c_${name}_apply"; then
            log "apply gagal, dilewati (lihat $ACT_LOG)"
            echo "$(date -Is),$name,$id,$n,,,,APPLY_FAILED" >>"$CSV"
            continue
        fi
        act "c_${name}_restart" || log "WARN: restart gagal (lihat $ACT_LOG)"
        t0=$(now) # T0: config berubah + service restart
        log "T0 = $t0 | lokal setelah ubah:"
        "c_${name}_verify" 2>&1 | sed 's/^/    /' >&2
        restart_agent # agent restart -> SCA scan_on_start
        t1=$(wait_for "$id" passed)
        rc=$? # T1: Wazuh sudah menampilkan 'passed'
        ((rc == 2)) && exit 2
        if [[ -n $t1 ]]; then
            mttd=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.2f", b-a}')
            status=OK
        else
            mttd=""
            status=TIMEOUT
        fi
        log "T1 = ${t1:-n/a} | MTTD = ${mttd:-n/a} s | $status"
        echo "$(date -Is),$name,$id,$n,$t0,${t1:-},$mttd,$status" >>"$CSV"
    done
}

summary() {
    echo
    echo "Ringkasan MTTD (detik) - $CSV"
    awk -F, 'NR>1 && $8=="OK"{
      n[$2]++; s[$2]+=$7
      if(!($2 in mn) || $7<mn[$2]) mn[$2]=$7
      if($7>mx[$2]) mx[$2]=$7
    } END{
      printf "%-22s %4s %8s %8s %8s\n","check","n","mean","min","max"
      for(k in n) printf "%-22s %4d %8.2f %8.2f %8.2f\n",k,n[k],s[k]/n[k],mn[k],mx[k]
    }' "$CSV"
}

need_api() {
    [[ -n $WAZUH_PASS ]] || {
        echo "Set WAZUH_API, WAZUH_USER, WAZUH_PASS dulu"
        exit 1
    }
    [[ -n $AGENT_ID ]] || {
        echo "AGENT_ID tidak terdeteksi (set manual)"
        exit 1
    }
    mkdir -p "$OUT_DIR"
    get_token
    [[ $TOKEN == eyJ* ]] || {
        echo "Autentikasi API gagal: $TOKEN"
        exit 1
    }
}

usage() {
    echo "Pakai: $0 {list|range LO HI|find REGEX|rules ID|show ID|debug [ID]|run [check...]|restore|help}"
    echo "Check: $CHECKS" | fold -s -w 100
}

# Dijalankan hanya bila dieksekusi langsung (bukan di-source untuk uji)
[[ ${BASH_SOURCE[0]} == "$0" ]] || return 0

cmd=${1:-help}
shift || true
case $cmd in
list)
    need_api
    resolve_policy "${CHECKS%% *}" || {
        echo "Check tidak ditemukan di policy mana pun. Coba: $0 debug"
        exit 1
    }
    printf '%-22s %-6s %-8s %s\n' check ID hasil judul
    for c in $CHECKS; do
        id=$(check_id "$c")
        if [[ -n $id ]]; then
            t=$(sca_title "$id")
            flag=""
            title_ok "$c" "$t" || flag="  <-- JUDUL TIDAK COCOK (ID cadangan?)"
            printf '%-22s %-6s %-8s %s%s\n' "$c" "$id" "$(sca_result "$id")" "$t" "$flag"
        else
            printf '%-22s %-6s\n' "$c" "(tidak ketemu)"
        fi
    done
    ;;
range)
    need_api
    resolve_policy "${CHECKS%% *}" >/dev/null 2>&1 || true
    sca_range "${1:?LO}" "${2:?HI}"
    ;;
find)
    need_api
    resolve_policy "${CHECKS%% *}" >/dev/null 2>&1 || true
    r=$(sca_scan title "${1:?REGEX}")
    if [[ $r == FOUND* ]]; then cut -f2-4 <<<"$r" | awk -F'\t' '{printf "%s  %-7s %s\n",$1,$2,$3}'; else echo "$r"; fi
    ;;
rules)
    need_api
    resolve_policy "${CHECKS%% *}" >/dev/null 2>&1 || true
    r=$(sca_scan id "${1:?ID}")
    if [[ $r == FOUND* ]]; then
        IFS=$'\t' read -r _ rid res title cond rl <<<"$r"
        echo "ID $rid [$res] $title"
        echo "condition: $cond"
        echo "rules:"
        sed 's/ ;; /\n  - /g; s/^/  - /' <<<"$rl"
    else echo "$r"; fi
    ;;
show)
    grep -n -A40 -m1 -E "^\s*-\s*id:\s*${1:?isi ID check}\b" "$POLICY_FILE"
    ;;
debug)
    need_api
    echo "API=$WAZUH_API  AGENT_ID=$AGENT_ID  POLICY_ID(konfigurasi)=$POLICY_ID"
    echo "auth: OK"
    echo "--- policy SCA milik agent $AGENT_ID ---"
    list_policies
    if [[ -n ${1:-} ]]; then
        echo "--- cari check ID $1 di tiap policy ---"
        for p in $(list_policy_ids); do
            POLICY_ID=$p
            printf '%-30s -> %s\n' "$p" "$(sca_result "$1")"
        done
        echo "--- potongan respons API terakhir ---"
        head -c 400 "$LAST_API"
        echo
    fi
    ;;
restore)
    [[ $EUID -eq 0 ]] || {
        echo "Jalankan sebagai root"
        exit 1
    }
    for f in $MANAGED_FILES; do
        b="$BACKUP/$(echo "$f" | tr / _)"
        if [[ -f $b ]]; then
            cp -p "$b" "$f" && log "restore $f"
        elif [[ -e $b.absent ]]; then rm -f "$f" && log "hapus $f (awalnya tidak ada)"; fi
    done
    [[ -f $BACKUP/stat.list ]] && while read -r mode own path; do
        chmod "$mode" "$path"
        chown "$own" "$path"
        log "perm $path -> $mode $own"
    done <"$BACKUP/stat.list"
    [[ -f $BACKUP/shadow_aging.txt ]] && while IFS=: read -r u mn mx wn ia; do
        [[ -n $mn ]] && chage -m "$mn" "$u" 2>/dev/null
        [[ -n $mx ]] && chage -M "$mx" "$u" 2>/dev/null
        [[ -n $wn ]] && chage -W "$wn" "$u" 2>/dev/null
        chage -I "${ia:--1}" "$u" 2>/dev/null
    done <"$BACKUP/shadow_aging.txt"
    if command -v authselect >/dev/null 2>&1 && [[ -s $BACKUP/authselect_orig.txt ]]; then
        read -r orig feats <"$BACKUP/authselect_orig.txt"
        # shellcheck disable=SC2086
        [[ $orig == custom/* ]] || { authselect select "$orig" $feats --force && rm -rf "/etc/authselect/custom/$AUTH_NAME"; }
    fi
    visudo -c >/dev/null || log "PERINGATAN: sudoers tidak valid setelah restore!"
    sshd -t && systemctl restart sshd
    systemctl restart crond wazuh-agent
    ;;
run)
    [[ $EUID -eq 0 ]] || {
        echo "Jalankan sebagai root"
        exit 1
    }
    need_api
    init_backups
    echo "timestamp,check,check_id,run,t0_epoch,t1_epoch,mttd_seconds,status" >"$CSV"
    targets=${*:-$CHECKS}
    first=${targets%% *}
    declare -F "c_${first}_apply" >/dev/null || {
        echo "check tidak dikenal: $first"
        usage
        exit 1
    }
    resolve_policy "$first" || {
        echo "FATAL: check '$first' tidak ditemukan di policy mana pun milik agent $AGENT_ID. Jalankan: $0 debug"
        exit 1
    }
    log "agent=$AGENT_ID policy=$POLICY_ID repeat=$REPEAT poll=${POLL}s out=$OUT_DIR"
    [[ $targets == *ssh_* || $targets == *authselect* || $targets == *pwhistory* || $# -eq 0 ]] &&
        log "INGAT: ssh_*/authselect/pwhistory menyentuh akses login - siapkan sesi kedua/konsol."
    for c in $targets; do run_check "$c"; done
    summary
    ;;
*)
    usage
    [[ $cmd == help ]] || exit 1
    ;;
esac
