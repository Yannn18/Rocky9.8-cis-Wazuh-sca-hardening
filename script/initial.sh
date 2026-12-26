#!/usr/bin/env bash
# =============================================================================
# initial.sh - Ukur MTTD per check CIS Wazuh SCA (Rocky Linux 9.x)
# Domain 1 - Initial Setup (9 check)
#
#   shm_noexec         31526  1.1.8.3  noexec pada /dev/shm
#   aide_installed     31530  1.3.1    paket aide terpasang (+ aide --init)
#   aide_scheduled     31531  1.3.2    aidecheck.service/.timer aktif
#   aide_audit_tools   31532  1.3.3    biner audit dilindungi AIDE (sha512)
#   coredump_storage   31533  1.5.1    Storage=none (+ '* hard core 0')
#   coredump_backtrace 31534  1.5.2    ProcessSizeMax=0
#   no_unconfined      31540  1.6.1.6  tidak ada proses unconfined_service_t
#   banner_local       31544  1.7.2    /etc/issue tanpa \m \r \s \v / nama OS
#   banner_remote      31545  1.7.3    /etc/issue.net tanpa \m \r \s \v / nama OS
#
# Definisi:
#   T0 = waktu setelah konfigurasi diubah (dan service/mount terkait di-restart)
#   T1 = waktu Wazuh (API manager) sudah menampilkan hasil check = passed
#        setelah wazuh-agent di-restart
#   MTTD = T1 - T0 (detik); dirata-rata dari REPEAT kali percobaan
#
# Jalankan di AGENT (Rocky Linux) sebagai root (sudo -E).
#
#   export WAZUH_API=https://10.0.0.10:55000 WAZUH_USER=wazuh-wui WAZUH_PASS='xxx'
#   sudo -E ./initial.sh debug              # cek auth + daftar policy agent
#   sudo -E ./initial.sh list               # pemetaan check -> ID + judul + hasil sekarang
#   sudo -E ./initial.sh rules 31532        # condition + rule asli dari API Wazuh
#   sudo -E ./initial.sh unconfined         # proses unconfined_service_t + unit-nya
#   sudo -E REPEAT=1 ./initial.sh run shm_noexec
#   sudo -E ./initial.sh run                # semua 9 check
#   sudo -E ./initial.sh restore            # kembalikan keadaan awal
#
# PERHATIAN (jalankan di VM lab):
#   - aide_installed memasang/menghapus paket aide lewat dnf (butuh repo). aide --init
#     memindai seluruh filesystem (menit-an) dan hanya dijalankan sekali bila basis data
#     belum ada; matikan dengan AIDE_INIT=0 (rule Wazuh tidak memeriksa basis data).
#   - no_unconfined MENGHENTIKAN service yang berjalan sebagai unconfined_service_t
#     (kecuali UNCONF_PROTECT, bawaan: wazuh-agent sshd). Lihat catatan di fungsinya.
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
OUT_DIR="${OUT_DIR:-/root/initial}"
BACKUP="$OUT_DIR/backup"
CSV="$OUT_DIR/initial_$(date +%Y%m%d_%H%M%S).csv"
LAST_API="$OUT_DIR/last_api.txt"
ACT_LOG="$OUT_DIR/actions.log"
AGENT_ID="${AGENT_ID:-$(awk 'NR==1{print $1}' /var/ossec/etc/client.keys 2>/dev/null)}"

# Path (bisa di-override, mis. untuk uji)
FSTAB="${FSTAB:-/etc/fstab}"
COREDUMP="${COREDUMP:-/etc/systemd/coredump.conf}"
LIMITS="${LIMITS:-/etc/security/limits.conf}"
ISSUE="${ISSUE:-/etc/issue}"
ISSUE_NET="${ISSUE_NET:-/etc/issue.net}"
AIDE_CONF="${AIDE_CONF:-/etc/aide.conf}"    # lokasi bawaan RHEL/Rocky
AIDE_ALT="${AIDE_ALT:-/etc/aide/aide.conf}" # lokasi yang dibaca rule Wazuh (31532)
AIDE_UNIT_DIR="${AIDE_UNIT_DIR:-/etc/systemd/system}"
AIDE_INIT="${AIDE_INIT:-1}"
AIDE_TIME="${AIDE_TIME:-05:00:00}" # jam aide --check harian
BANNER_TEXT="${BANNER_TEXT:-Authorized access only. All activity may be monitored and reported.}"
UNCONF_PROTECT="${UNCONF_PROTECT:-wazuh-agent sshd}" # unit yang tidak pernah dihentikan
UNCONF_STATE="$BACKUP/unconfined_stopped.txt"

CHECKS="shm_noexec aide_installed aide_scheduled aide_audit_tools coredump_storage coredump_backtrace no_unconfined banner_local banner_remote"
MANAGED_FILES="$FSTAB $COREDUMP $LIMITS $ISSUE $ISSUE_NET $AIDE_CONF $AIDE_ALT $AIDE_UNIT_DIR/aidecheck.service $AIDE_UNIT_DIR/aidecheck.timer"

log() { printf '[%s] %s\n' "$(date +%T)" "$*" >&2; }
now() { date +%s.%N; }

# =============================================================================
# Pemetaan check -> judul di policy Wazuh (regex, tidak peka huruf besar/kecil)
# ID dicari lewat API berdasarkan judul. Override manual: ID_<NAMA_HURUF_BESAR>=<id>
# =============================================================================
check_regex() {
    case $1 in
    shm_noexec) echo 'noexec option set on /dev/shm' ;;
    aide_installed) echo 'AIDE is installed' ;;
    aide_scheduled) echo 'filesystem integrity is regularly checked' ;;
    aide_audit_tools) echo 'integrity of audit tools' ;;
    coredump_storage) echo 'core dump storage is disabled' ;;
    coredump_backtrace) echo 'core dump backtraces are disabled' ;;
    no_unconfined) echo 'no unconfined services exist' ;;
    banner_local) echo 'local login warning banner' ;;
    banner_remote) echo 'remote login warning banner' ;;
    esac
}
check_fallback() { # dari checks_Pretest.csv
    case $1 in
    shm_noexec) echo 31526 ;; aide_installed) echo 31530 ;; aide_scheduled) echo 31531 ;;
    aide_audit_tools) echo 31532 ;; coredump_storage) echo 31533 ;; coredump_backtrace) echo 31534 ;;
    no_unconfined) echo 31540 ;; banner_local) echo 31544 ;; banner_remote) echo 31545 ;;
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
# Helper umum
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
    [[ -f $BACKUP/aide_installed ]] || { rpm -q aide >/dev/null 2>&1 && echo yes || echo no; } >"$BACKUP/aide_installed"
    [[ -f $BACKUP/shm_opts.txt ]] || findmnt --kernel -no OPTIONS /dev/shm >"$BACKUP/shm_opts.txt" 2>/dev/null
    return 0
}
# act FUNC : jalankan fungsi, catat output ke actions.log, kembalikan status fungsi
act() { {
    echo "### $(date -Is) $1"
    "$1"
} >>"$ACT_LOG" 2>&1; }

# =============================================================================
# DEFINISI CHECK: apply (compliant) / revert (non-compliant) / restart / verify
# =============================================================================

# --- CIS 1.1.8.3 (ID 31526): noexec pada /dev/shm ---
# Rule Wazuh (semua harus benar): 'findmnt --kernel /dev/shm' memuat '^/dev/shm' dan 'noexec' (keadaan KERNEL).
shm_fstab() { # add|del : atur token noexec pada baris /dev/shm di fstab
    local mode=$1 tmp
    if awk '$1 !~ /^#/ && $2 == "/dev/shm" {f=1} END{exit !f}' "$FSTAB"; then
        tmp=$(mktemp) || return 1
        awk -v mode="$mode" 'BEGIN{OFS="\t"}
      $1 !~ /^#/ && $2 == "/dev/shm" {
        n = split($4, a, ","); out = ""
        for (i = 1; i <= n; i++) if (a[i] != "noexec" && a[i] != "") out = out (out == "" ? "" : ",") a[i]
        if (mode == "add") out = out (out == "" ? "" : ",") "noexec"
        if (out == "") out = "defaults"
        $4 = out
      }
      {print}' "$FSTAB" >"$tmp" && cat "$tmp" >"$FSTAB"
        rm -f "$tmp"
    elif [[ $mode == add ]]; then
        printf 'tmpfs\t/dev/shm\ttmpfs\tdefaults,nodev,nosuid,noexec\t0 0\n' >>"$FSTAB"
    fi
}
c_shm_noexec_apply() { shm_fstab add; }
c_shm_noexec_revert() {
    shm_fstab del
    systemctl daemon-reload
    mount -o remount,exec /dev/shm
}
c_shm_noexec_restart() {
    systemctl daemon-reload
    mount -o remount /dev/shm
} # baca ulang opsi dari fstab
c_shm_noexec_verify() {
    findmnt --kernel /dev/shm
    grep -E '[[:space:]]/dev/shm[[:space:]]' "$FSTAB"
}

# --- CIS 1.3.1 (ID 31530): AIDE terpasang ---
# Rule Wazuh: 'rpm -q aide' memuat 'aide-'. aide --init (CIS 1.3.1) tidak diperiksa Wazuh.
c_aide_installed_apply() {
    rpm -q aide >/dev/null 2>&1 || dnf -y install aide || return 1
    if [[ $AIDE_INIT == 1 && ! -f /var/lib/aide/aide.db.gz ]]; then
        aide --init && mv -f /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz
    fi
}
c_aide_installed_revert() {
    rpm -q aide >/dev/null 2>&1 && dnf -y remove aide
    return 0
}
c_aide_installed_restart() { :; }
c_aide_installed_verify() {
    rpm -q aide
    ls -l /var/lib/aide/aide.db.gz 2>&1
}

# --- CIS 1.3.2 (ID 31531): pemeriksaan integritas berkala ---
# Rule Wazuh (semua harus benar): is-enabled aidecheck.service = enabled, is-enabled aidecheck.timer = enabled,
# status aidecheck.timer memuat 'active'.
c_aide_scheduled_apply() {
    cat >"$AIDE_UNIT_DIR/aidecheck.service" <<EOF
[Unit]
Description=Aide Check

[Service]
Type=simple
ExecStart=/usr/sbin/aide --check

[Install]
WantedBy=multi-user.target
EOF
    cat >"$AIDE_UNIT_DIR/aidecheck.timer" <<EOF
[Unit]
Description=Aide check every day at $AIDE_TIME

[Timer]
OnCalendar=*-*-* $AIDE_TIME
Unit=aidecheck.service

[Install]
WantedBy=timers.target
EOF
    chown root:root "$AIDE_UNIT_DIR"/aidecheck.* && chmod 0644 "$AIDE_UNIT_DIR"/aidecheck.* || return 1
    systemctl daemon-reload || return 1
    systemctl enable aidecheck.service && systemctl --now enable aidecheck.timer # service TIDAK dijalankan (aide --check lama)
}
c_aide_scheduled_revert() {
    systemctl disable --now aidecheck.timer 2>/dev/null
    systemctl disable aidecheck.service 2>/dev/null
    rm -f "$AIDE_UNIT_DIR/aidecheck.service" "$AIDE_UNIT_DIR/aidecheck.timer"
    systemctl daemon-reload
    return 0
}
c_aide_scheduled_restart() { systemctl daemon-reload; }
c_aide_scheduled_verify() {
    systemctl is-enabled aidecheck.service aidecheck.timer 2>&1
    systemctl status aidecheck.timer 2>&1 | grep -E 'Active:'
}

# --- CIS 1.3.3 (ID 31532): integritas biner audit ---
# Rule Wazuh (semua harus benar): file /etc/aide/aide.conf ADA (path gaya Debian, bukan /etc/aide.conf bawaan RHEL)
# dan memuat '/sbin/<tool> p+i+n+u+g+s+b+acl+xattrs+sha512' untuk auditctl auditd augenrules aureport ausearch autrace.
AIDE_TAG="# mttd-audit-tools"
AIDE_TOOLS="auditctl auditd augenrules aureport ausearch autrace"
aide_conf_strip() { # FILE
    [[ -f $1 ]] || return 0
    sed -i -E "/^${AIDE_TAG}\$/d; /^\/sbin\/(auditctl|auditd|augenrules|aureport|ausearch|autrace)[[:space:]]+p\+i\+n\+u\+g\+s\+b\+acl\+xattrs\+sha512[[:space:]]*\$/d" "$1"
}
aide_conf_add() { # FILE
    local t
    aide_conf_strip "$1"
    {
        echo "$AIDE_TAG"
        for t in $AIDE_TOOLS; do echo "/sbin/$t p+i+n+u+g+s+b+acl+xattrs+sha512"; done
    } >>"$1"
}
c_aide_audit_tools_apply() {
    mkdir -p "$(dirname "$AIDE_ALT")" || return 1
    if [[ -f $AIDE_CONF ]]; then
        aide_conf_add "$AIDE_CONF" || return 1
        if [[ -e $AIDE_ALT && ! -L $AIDE_ALT ]]; then aide_conf_add "$AIDE_ALT"; else ln -sf "$AIDE_CONF" "$AIDE_ALT"; fi
    else
        aide_conf_add "$AIDE_ALT" # aide belum terpasang: buat berkas minimal agar rule terbaca
    fi
}
c_aide_audit_tools_revert() {
    aide_conf_strip "$AIDE_CONF"
    if [[ -L $AIDE_ALT ]]; then rm -f "$AIDE_ALT"; else aide_conf_strip "$AIDE_ALT"; fi
    return 0
}
c_aide_audit_tools_restart() { :; }
c_aide_audit_tools_verify() {
    ls -l "$AIDE_ALT" 2>&1
    grep -h -E '^/sbin/(audit|aure|ause|autr|augen)' "$AIDE_ALT" 2>/dev/null
}

# --- CIS 1.5.1 / 1.5.2 (ID 31533 / 31534): core dump ---
# Rule Wazuh membaca /etc/systemd/coredump.conf saja. '* hard core 0' (limits.conf) mengikuti remediasi Anda
# tetapi tidak diperiksa Wazuh.
limits_core() { # add|del
    sed -i '/^# mttd-core$/,+1d' "$LIMITS"
    [[ $1 == add ]] && printf '%s\n%s\n' '# mttd-core' '* hard core 0' >>"$LIMITS"
    return 0
}
c_coredump_storage_apply() { set_kv "$COREDUMP" Storage none && limits_core add; }
c_coredump_storage_revert() {
    set_kv "$COREDUMP" Storage external
    limits_core del
}
c_coredump_storage_restart() { systemctl daemon-reload; }
c_coredump_storage_verify() {
    grep -nE '^[[:space:]]*Storage' "$COREDUMP"
    grep -n 'core' "$LIMITS" | tail -2
}

c_coredump_backtrace_apply() { set_kv "$COREDUMP" ProcessSizeMax 0; }
c_coredump_backtrace_revert() { set_kv "$COREDUMP" ProcessSizeMax 2G; }
c_coredump_backtrace_restart() { systemctl daemon-reload; }
c_coredump_backtrace_verify() { grep -nE '^[[:space:]]*ProcessSizeMax' "$COREDUMP"; }

# --- CIS 1.6.1.6 (ID 31540): tidak ada proses unconfined_service_t ---
# Rule Wazuh (condition: none): 'ps -eZ' TIDAK boleh memuat unconfined_service_t.
# Pelanggar tipikal: layanan yang binernya berlabel bin_t/var_t/usr_t (biner kustom, /opt, /var/ossec).
# Skrip hanya dapat MENGHENTIKAN unit pelanggar (kecuali UNCONF_PROTECT). Jika pelanggarnya wazuh-agent
# sendiri, check ini tidak bisa lulus tanpa modul kebijakan SELinux khusus -> apply ditandai APPLY_FAILED.
unit_of_pid() { grep -oE '[^/]+\.service' "/proc/$1/cgroup" 2>/dev/null | tail -1; }
unconf_pids() { ps -eZ | awk '/unconfined_service_t/ {print $2}'; }
unconf_units() { # daftar unit systemd unik dari proses pelanggar
    local pid
    for pid in $(unconf_pids); do unit_of_pid "$pid"; done | sort -u
}
c_no_unconfined_apply() {
    local u
    for u in $(unconf_units); do
        case " $UNCONF_PROTECT " in
        *" ${u%.service} "* | *" $u "*)
            echo "dilindungi, tidak dihentikan: $u"
            continue
            ;;
        esac
        echo "stop $u"
        systemctl stop "$u" && echo "$u" >>"$UNCONF_STATE"
    done
    if [[ -n $(unconf_pids) ]]; then
        echo "MASIH ada proses unconfined_service_t:"
        ps -eZ | grep unconfined_service_t
        return 1
    fi
}
c_no_unconfined_revert() {
    local u
    [[ -f $UNCONF_STATE ]] || return 0
    while read -r u; do
        echo "start $u"
        systemctl start "$u"
    done <"$UNCONF_STATE"
    rm -f "$UNCONF_STATE"
    return 0
}
c_no_unconfined_restart() { :; }
c_no_unconfined_verify() { ps -eZ | grep unconfined_service_t || echo "(tidak ada proses unconfined_service_t)"; }

# --- CIS 1.7.2 / 1.7.3 (ID 31544 / 31545): banner login ---
# Rule Wazuh (condition: none): berkas TIDAK boleh memuat \v \r \m \s (literal) atau kata 'rocky'.
banner_text_ok() { ! grep -qiE '\\[vrms]|rocky' <<<"$BANNER_TEXT"; }
banner_apply() {
    banner_text_ok || {
        echo "BANNER_TEXT memuat \\v \\r \\m \\s atau 'rocky'"
        return 1
    }
    printf '%s\n' "$BANNER_TEXT" >"$1"
}
banner_revert() { printf '%s\n' '\S' 'Kernel \r on an \m' >"$1"; } # isi bawaan Rocky
c_banner_local_apply() { banner_apply "$ISSUE"; }
c_banner_local_revert() { banner_revert "$ISSUE"; }
c_banner_local_restart() { :; }
c_banner_local_verify() { cat "$ISSUE"; }
c_banner_remote_apply() { banner_apply "$ISSUE_NET"; }
c_banner_remote_revert() { banner_revert "$ISSUE_NET"; }
c_banner_remote_restart() { :; }
c_banner_remote_verify() { cat "$ISSUE_NET"; }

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
unconfined)
    ps -eZ | grep unconfined_service_t || {
        echo "(tidak ada proses unconfined_service_t)"
        exit 0
    }
    echo "--- unit systemd pelanggar ---"
    unconf_units
    ;;
restore)
    [[ $EUID -eq 0 ]] || {
        echo "Jalankan sebagai root"
        exit 1
    }
    mkdir -p "$OUT_DIR"
    c_no_unconfined_revert  # nyalakan lagi unit yang dihentikan skrip
    c_aide_scheduled_revert # matikan timer; berkas unit awal dikembalikan di bawah
    aide_was=$(cat "$BACKUP/aide_installed" 2>/dev/null || echo yes)
    for f in $MANAGED_FILES; do
        [[ $f == "$AIDE_CONF" && $aide_was == no ]] && continue # dihapus bersama paket
        b="$BACKUP/$(echo "$f" | tr / _)"
        if [[ -f $b ]]; then
            cp -p "$b" "$f" && log "restore $f"
        elif [[ -e $b.absent ]]; then rm -f "$f" && log "hapus $f (awalnya tidak ada)"; fi
    done
    [[ $aide_was == no ]] && rpm -q aide >/dev/null 2>&1 && dnf -y remove aide
    rmdir "$(dirname "$AIDE_ALT")" 2>/dev/null
    systemctl daemon-reload
    if grep -q noexec "$BACKUP/shm_opts.txt" 2>/dev/null; then mount -o remount,noexec /dev/shm; else mount -o remount,exec /dev/shm; fi
    systemctl restart wazuh-agent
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
    [[ $targets == *aide_installed* || $# -eq 0 ]] &&
        log "INGAT: aide_installed memakai dnf (butuh repo); aide --init memindai filesystem (AIDE_INIT=0 untuk melewati)."
    [[ $targets == *no_unconfined* || $# -eq 0 ]] &&
        log "INGAT: no_unconfined menghentikan service pelanggar (dilindungi: $UNCONF_PROTECT). Cek dulu: $0 unconfined"
    for c in $targets; do run_check "$c"; done
    summary
    ;;
*)
    usage
    [[ $cmd == help ]] || exit 1
    ;;
esac
