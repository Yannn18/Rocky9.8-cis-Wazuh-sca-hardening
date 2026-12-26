#!/usr/bin/env bash
# =============================================================================
# logging.sh - Ukur MTTD per check CIS Wazuh SCA (Rocky Linux 9.x)
# Domain 4 - Logging and Auditing
#
# Definisi:
#   T0 = waktu setelah konfigurasi diubah DAN service terkait di-restart
#   T1 = waktu Wazuh (API manager) sudah menampilkan hasil check berubah
#        setelah wazuh-agent di-restart
#   MTTD = T1 - T0 (detik); dirata-rata dari REPEAT kali percobaan
#
# Jalankan di AGENT (Rocky Linux) sebagai root. Butuh akses ke API manager
# (port 55000) dengan user yang boleh membaca SCA.
#
# Contoh:
#   export WAZUH_API=https://10.0.0.10:55000 WAZUH_USER=wazuh-wui WAZUH_PASS='xxx'
#   ./logging.sh list
#   ./logging.sh run                       # semua check
#   ./logging.sh run auditd_keep_logs      # satu check
#   ./logging.sh show 31590                # lihat kondisi check di policy
#   ./logging.sh restore                   # kembalikan file konfigurasi asli
# =============================================================================
set -u

# ---------- Konfigurasi (bisa di-override lewat environment) ----------
WAZUH_API="${WAZUH_API:-https://127.0.0.1:55000}"
WAZUH_USER="${WAZUH_USER:-wazuh}"
WAZUH_PASS="${WAZUH_PASS:-}"
POLICY_ID="${POLICY_ID:-cis_rocky_linux_9}"
POLICY_FILE="${POLICY_FILE:-/var/ossec/ruleset/sca/cis_rocky_linux_9.yml}"
REPEAT="${REPEAT:-3}"     # jumlah ulangan per check
POLL="${POLL:-2}"         # interval polling API (detik) = resolusi pengukuran
TIMEOUT="${TIMEOUT:-600}" # batas tunggu per fase (detik)
OUT_DIR="${OUT_DIR:-/root/logging}"
BACKUP="$OUT_DIR/backup"
CSV="$OUT_DIR/logging$(date +%Y%m%d_%H%M%S).csv"
LAST_API="$OUT_DIR/last_api.txt" # respons API terakhir (untuk debug)
BAD_MAX="${BAD_MAX:-15}"         # polling berturut-turut 'none'/'error' sebelum skrip berhenti
AGENT_ID="${AGENT_ID:-$(awk 'NR==1{print $1}' /var/ossec/etc/client.keys 2>/dev/null)}"

CHECKS="grub_audit grub_backlog auditd_keep_logs auditd_full_action audit_sudoers journald_forward journald_compress journald_persistent rsyslog_filemode"

log() { printf '[%s] %s\n' "$(date +%T)" "$*" >&2; }
now() { date +%s.%N; }

# ---------- Helper konfigurasi ----------
# set_kv FILE KEY VALUE [SEP] : ganti baris KEY (aktif/komentar) atau tambahkan di akhir
set_kv() {
    local f=$1 k=$2 v=$3 sep=${4:-=}
    if grep -qE "^[[:space:]]*#?[[:space:]]*${k}[[:space:]]*=" "$f"; then
        sed -i -E "s|^[[:space:]]*#?[[:space:]]*${k}[[:space:]]*=.*|${k}${sep}${v}|" "$f"
    else
        echo "${k}${sep}${v}" >>"$f"
    fi
}

# rsyslog_set MODE : set $FileCreateMode (kosong = hapus baris => default 0644)
rsyslog_set() {
    local f=/etc/rsyslog.conf
    sed -i -E '/^[[:space:]]*\$FileCreateMode/d' "$f"
    [[ -z ${1:-} ]] && return 0
    if grep -q '^#### RULES ####' "$f"; then
        sed -i "/^#### RULES ####/i \$FileCreateMode $1" "$f" # harus sebelum rules
    else
        echo "\$FileCreateMode $1" >>"$f"
    fi
}

backup_once() {
    local f=$1 b
    b="$BACKUP/$(echo "$f" | tr / _)"
    [[ -f $f && ! -f $b ]] && cp -p "$f" "$b"
}

# find_id REGEX : cari ID check dari judul di file policy SCA
find_id() {
    [[ -f $POLICY_FILE ]] || return 0
    awk -v re="$1" '
    /^[[:space:]]*-[[:space:]]*id:/ { id=$NF }
    /^[[:space:]]*title:/ && tolower($0) ~ tolower(re) { print id; exit }' "$POLICY_FILE"
}

check_id() {
    case $1 in
    grub_audit) echo "${ID_GRUB_AUDIT:-31585}" ;;
    grub_backlog) echo "${ID_GRUB_BACKLOG:-31586}" ;;
    auditd_keep_logs) echo "${ID_AUDITD_KEEP:-31589}" ;;
    auditd_full_action) echo "${ID_AUDITD_FULL:-31590}" ;;
    audit_sudoers) echo "${ID_SUDOERS:-31591}" ;;
    # 4.2.x: ID dicari lewat judul di policy (override dengan ID_JOURNALD_FWD dst. bila perlu)
    journald_forward) echo "${ID_JOURNALD_FWD:-$(find_id 'journald.*(send|forward).*rsyslog')}" ;;
    journald_compress) echo "${ID_JOURNALD_COMP:-$(find_id 'journald.*compress')}" ;;
    journald_persistent) echo "${ID_JOURNALD_PERS:-$(find_id 'journald.*persistent')}" ;;
    rsyslog_filemode) echo "${ID_RSYSLOG_MODE:-$(find_id 'rsyslog.*file permissions')}" ;;
    esac
}

# =============================================================================
# DEFINISI CHECK: apply (jadi compliant) / revert (jadi non-compliant) /
#                 restart (service yang di-restart sebelum T0) / verify (cek lokal)
# =============================================================================

# --- CIS 4.1.1.2 (ID 31585): audit=1 ---
c_grub_audit_apply() { grubby --update-kernel=ALL --args="audit=1"; }
c_grub_audit_revert() { grubby --update-kernel=ALL --remove-args="audit=1"; }
c_grub_audit_restart() { :; } # perubahan di konfigurasi boot, tidak ada service
c_grub_audit_verify() { grubby --info=ALL | grep -Po '\baudit=1\b' | sort | uniq -c; }

# --- CIS 4.1.1.3 (ID 31586): audit_backlog_limit=8192 ---
c_grub_backlog_apply() { grubby --update-kernel=ALL --args="audit_backlog_limit=8192"; }
c_grub_backlog_revert() { grubby --update-kernel=ALL --remove-args="audit_backlog_limit=8192"; }
c_grub_backlog_restart() { :; }
c_grub_backlog_verify() { grubby --info=ALL | grep -Po 'audit_backlog_limit=\d+' | sort | uniq -c; }

# --- CIS 4.1.2.2 (ID 31589): max_log_file_action = keep_logs ---
c_auditd_keep_logs_apply() { set_kv /etc/audit/auditd.conf max_log_file_action keep_logs " = "; }
c_auditd_keep_logs_revert() { set_kv /etc/audit/auditd.conf max_log_file_action rotate " = "; }
c_auditd_keep_logs_restart() { service auditd restart; } # RHEL: auditd tidak bisa via systemctl restart
c_auditd_keep_logs_verify() { grep -E '^\s*max_log_file_action' /etc/audit/auditd.conf; }

# --- CIS 4.1.2.3 (ID 31590): tindakan saat ruang disk penuh ---
c_auditd_full_action_apply() {
    set_kv /etc/audit/auditd.conf space_left_action email " = "
    set_kv /etc/audit/auditd.conf action_mail_acct root " = "
    set_kv /etc/audit/auditd.conf admin_space_left_action halt " = " # 'single' juga diterima CIS
}
c_auditd_full_action_revert() {
    set_kv /etc/audit/auditd.conf space_left_action syslog " = "
    set_kv /etc/audit/auditd.conf admin_space_left_action suspend " = "
}
c_auditd_full_action_restart() { service auditd restart; }
c_auditd_full_action_verify() { grep -E '^\s*(space_left_action|action_mail_acct|admin_space_left_action)' /etc/audit/auditd.conf; }

# --- CIS 4.1.3.1 (ID 31591): audit perubahan sudoers ---
SUDOERS_RULES=/etc/audit/rules.d/50-scope.rules
c_audit_sudoers_apply() {
    printf '%s\n' '-w /etc/sudoers -p wa -k scope' '-w /etc/sudoers.d -p wa -k scope' >"$SUDOERS_RULES"
}
c_audit_sudoers_revert() { rm -f "$SUDOERS_RULES"; }
c_audit_sudoers_restart() { augenrules --load; } # jika audit immutable (-e 2) butuh reboot
c_audit_sudoers_verify() { auditctl -l | grep -E 'sudoers' || echo "(tidak ada rule sudoers aktif)"; }

# --- CIS 4.2.x: journald -> rsyslog ---
JOURNALD=/etc/systemd/journald.conf
c_journald_forward_apply() { set_kv $JOURNALD ForwardToSyslog yes; }
c_journald_forward_revert() { set_kv $JOURNALD ForwardToSyslog no; }
c_journald_forward_restart() { systemctl restart systemd-journald; }
c_journald_forward_verify() { systemd-analyze cat-config systemd/journald.conf 2>/dev/null | grep -E '^ForwardToSyslog'; }

c_journald_compress_apply() { set_kv $JOURNALD Compress yes; }
c_journald_compress_revert() { set_kv $JOURNALD Compress no; }
c_journald_compress_restart() { systemctl restart systemd-journald; }
c_journald_compress_verify() { systemd-analyze cat-config systemd/journald.conf 2>/dev/null | grep -E '^Compress'; }

c_journald_persistent_apply() { set_kv $JOURNALD Storage persistent; }
c_journald_persistent_revert() { set_kv $JOURNALD Storage volatile; }
c_journald_persistent_restart() { systemctl restart systemd-journald; }
c_journald_persistent_verify() { systemd-analyze cat-config systemd/journald.conf 2>/dev/null | grep -E '^Storage'; }

# --- CIS 4.2.x: rsyslog default file permissions ---
c_rsyslog_filemode_apply() { rsyslog_set 0640; }
c_rsyslog_filemode_revert() { rsyslog_set ""; }
c_rsyslog_filemode_restart() { systemctl restart rsyslog; }
c_rsyslog_filemode_verify() { grep -n 'FileCreateMode' /etc/rsyslog.conf || echo "(tidak ada \$FileCreateMode)"; }

# =============================================================================
# Wazuh API
# =============================================================================
TOKEN=""
get_token() {
    TOKEN=$(curl -sk -u "$WAZUH_USER:$WAZUH_PASS" -X POST "$WAZUH_API/security/user/authenticate?raw=true")
}

# list_policy_ids -> satu policy_id per baris (semua policy SCA milik agent)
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

# list_policies -> policy_id | nama | pass/fail (untuk subcommand debug)
list_policies() {
    local body
    body=$(curl -sk -m 20 -H "Authorization: Bearer $TOKEN" "$WAZUH_API/sca/$AGENT_ID?limit=500")
    python3 -c '
import sys, json
try:
    for p in json.load(sys.stdin)["data"]["affected_items"]:
        print("%s | %s | pass=%s fail=%s" % (p.get("policy_id"), p.get("name"), p.get("pass"), p.get("fail")))
except Exception:
    print("GAGAL parse. Respons mentah:", sys.stdin.read()[:300])
' <<<"$body"
}

# sca_result ID -> passed | failed | "not applicable" | none (ID tidak ada di policy) | error (API/auth)
# Membaca semua halaman (limit 500) sampai ID ditemukan.
sca_result() {
    local id=$1 off=0 body out
    while :; do
        body=$(curl -sk -m 20 -H "Authorization: Bearer $TOKEN" \
            "$WAZUH_API/sca/$AGENT_ID/checks/$POLICY_ID?limit=500&offset=$off")
        printf '%s' "$body" >"$LAST_API"
        out=$(python3 -c '
import sys, json
try:
    data = json.load(sys.stdin)["data"]
    items = data["affected_items"]
    for i in items:
        if str(i.get("id")) == sys.argv[1]:
            print("FOUND", i.get("result", "none")); break
    else:
        print("MORE" if data["total_affected_items"] > int(sys.argv[2]) + len(items) else "NONE")
except Exception:
    print("ERROR")
' "$id" "$off" <<<"$body")
        case $out in
        FOUND*)
            echo "${out#FOUND }"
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

# resolve_policy ID : cari policy_id yang benar (policy konfigurasi dulu, lalu semua policy agent)
resolve_policy() {
    local id=$1 p r
    for p in "$POLICY_ID" $(list_policy_ids); do
        POLICY_ID=$p
        r=$(sca_result "$id")
        if [[ $r != none && $r != error ]]; then
            log "policy_id=$POLICY_ID (ID $id ditemukan, result saat ini: $r)"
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
    local name=$1 id n t0 t1 status mttd
    id=$(check_id "$name")
    if [[ -z $id ]]; then
        log "SKIP $name: ID tidak ditemukan di policy. Set ID_* manual (lihat './logging.sh list')."
        return
    fi

    for ((n = 1; n <= REPEAT; n++)); do
        log "=== $name (ID $id) run $n/$REPEAT ==="

        # --- Fase baseline (tidak diukur): paksa kondisi non-compliant & tunggu Wazuh 'failed'
        "c_${name}_revert" >/dev/null 2>&1
        "c_${name}_restart" >/dev/null 2>&1
        restart_agent
        get_token
        wait_for "$id" failed >/dev/null
        rc=$?
        ((rc == 2)) && exit 2 # API/policy bermasalah: berhenti, jangan buang waktu
        if ((rc != 0)); then
            log "baseline tidak 'failed' dalam ${TIMEOUT}s (cek: $0 debug $id)"
            echo "$(date -Is),$name,$id,$n,,,,BASELINE_TIMEOUT" >>"$CSV"
            continue
        fi

        # --- Fase terukur
        "c_${name}_apply"
        "c_${name}_restart" >/dev/null 2>&1
        t0=$(now) # T0: config berubah + service restart
        log "T0 = $t0 | lokal setelah ubah:"
        "c_${name}_verify" | sed 's/^/    /' >&2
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

cmd=${1:-run}
shift || true
case $cmd in
list)
    for c in $CHECKS; do printf '%-22s ID=%s\n' "$c" "$(check_id "$c")"; done
    ;;
show)
    grep -n -A40 -m1 -E "^\s*-\s*id:\s*${1:?isi ID check}\b" "$POLICY_FILE"
    ;;
restore)
    for f in /etc/audit/auditd.conf /etc/systemd/journald.conf /etc/rsyslog.conf; do
        b="$BACKUP/$(echo "$f" | tr / _)"
        [[ -f $b ]] && cp -p "$b" "$f" && log "restore $f"
    done
    rm -f "$SUDOERS_RULES"
    service auditd restart
    augenrules --load
    systemctl restart systemd-journald rsyslog wazuh-agent
    log "Parameter grub TIDAK dipulihkan otomatis; lihat $BACKUP/grub_args.txt"
    ;;
run)
    [[ $EUID -eq 0 ]] || {
        echo "Jalankan sebagai root"
        exit 1
    }
    [[ -n $WAZUH_PASS ]] || {
        echo "Set WAZUH_API, WAZUH_USER, WAZUH_PASS dulu"
        exit 1
    }
    [[ -n $AGENT_ID ]] || {
        echo "AGENT_ID tidak terdeteksi (set manual)"
        exit 1
    }
    mkdir -p "$OUT_DIR" "$BACKUP"
    for f in /etc/audit/auditd.conf /etc/systemd/journald.conf /etc/rsyslog.conf; do backup_once "$f"; done
    [[ -f $BACKUP/grub_args.txt ]] || grubby --info=ALL >"$BACKUP/grub_args.txt" 2>&1
    echo "timestamp,check,check_id,run,t0_epoch,t1_epoch,mttd_seconds,status" >"$CSV"
    get_token
    [[ $TOKEN == eyJ* ]] || {
        echo "Autentikasi API gagal: $TOKEN"
        exit 1
    }
    targets=${*:-$CHECKS}
    fid=""
    for c in $targets; do
        fid=$(check_id "$c")
        [[ -n $fid ]] && break
    done
    if [[ -n $fid ]]; then
        resolve_policy "$fid" || {
            echo "FATAL: ID $fid tidak ditemukan di policy mana pun milik agent $AGENT_ID. Jalankan: $0 debug $fid"
            exit 1
        }
    fi
    log "agent=$AGENT_ID policy=$POLICY_ID repeat=$REPEAT poll=${POLL}s"
    for c in $targets; do run_check "$c"; done
    summary
    ;;
debug)
    mkdir -p "$OUT_DIR"
    get_token
    echo "API=$WAZUH_API  AGENT_ID=$AGENT_ID  POLICY_ID(konfigurasi)=$POLICY_ID"
    if [[ $TOKEN == eyJ* ]]; then echo "auth: OK"; else
        echo "auth: GAGAL -> $TOKEN"
        exit 1
    fi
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
*)
    echo "Pakai: $0 {list|show ID|debug [ID]|run [check...]|restore}"
    exit 1
    ;;
esac
