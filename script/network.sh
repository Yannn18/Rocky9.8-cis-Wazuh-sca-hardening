#!/usr/bin/env bash
# =============================================================================
# network.sh - Ukur MTTD per check CIS Wazuh SCA (Rocky Linux 9.x)
# Domain 3 - Network Configuration (2 check)
#
#   tipc_disabled    (ID 31578 / CIS 3.1.3)   modul kernel TIPC diblokir
#   nft_default_deny (ID 31583 / CIS 3.4.2.7) default policy DROP di nftables
#
# Definisi:
#   T0 = waktu setelah konfigurasi diubah (dan service terkait di-restart bila ada)
#   T1 = waktu Wazuh (API manager) sudah menampilkan hasil check = passed
#        setelah wazuh-agent di-restart
#   MTTD = T1 - T0 (detik); dirata-rata dari REPEAT kali percobaan
#
# Jalankan di AGENT (Rocky Linux) sebagai root (sudo -E).
#
#   export WAZUH_API=https://10.0.0.10:55000 WAZUH_USER=wazuh-wui WAZUH_PASS='xxx'
#   sudo -E ./network.sh debug             # cek auth + daftar policy agent
#   sudo -E ./network.sh list              # pemetaan check -> ID + judul + hasil sekarang
#   sudo -E ./network.sh rules 31583       # condition + rule asli dari API Wazuh
#   sudo -E REPEAT=1 ./network.sh run tipc_disabled
#   sudo -E ./network.sh run               # kedua check
#   sudo -E ./network.sh restore           # kembalikan keadaan awal
#
# PERHATIAN (jalankan di VM lab, siapkan akses konsol):
#   - nft_default_deny menjadikan policy input/forward = DROP. Sebelum itu skrip
#     menambahkan rule aman (loopback, established/related, ICMP, port SSH) bertanda
#     "mttd-safe" agar sesi SSH dan koneksi agent->manager tidak putus. Port tambahan:
#     FW_EXTRA_TCP="443,8080". Policy FORWARD=drop memutus routing/NAT (docker, KVM).
#   - Perubahan nft hanya di runtime (tidak ditulis ke /etc/sysconfig/nftables.conf);
#     reboot/restart nftables mengembalikannya. Wazuh membaca 'nft list ruleset' runtime.
#   - Jika firewalld aktif, base chain firewalld selalu 'policy accept' dan tidak bisa
#     diubah; skrip memakai tabel nft terpisah (mode 'table'). Atur dengan FW_MODE=chain|table.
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
OUT_DIR="${OUT_DIR:-/root/network}"
BACKUP="$OUT_DIR/backup"
CSV="$OUT_DIR/network_$(date +%Y%m%d_%H%M%S).csv"
LAST_API="$OUT_DIR/last_api.txt"
ACT_LOG="$OUT_DIR/actions.log"
AGENT_ID="${AGENT_ID:-$(awk 'NR==1{print $1}' /var/ossec/etc/client.keys 2>/dev/null)}"

TIPC_CONF="${TIPC_CONF:-/etc/modprobe.d/tipc.conf}"
FW_MODE="${FW_MODE:-auto}" # auto | chain (ubah base chain nft) | table (tabel nft sendiri)
FW_TABLE="${FW_TABLE:-mttd_default_deny}"
FW_TAG="${FW_TAG:-mttd-safe}"
FW_EXTRA_TCP="${FW_EXTRA_TCP:-}"   # port TCP tambahan yang tetap diizinkan, mis. "443,8080"
FW_STATE="$BACKUP/nft_changed.txt" # daftar chain yang diubah (family table chain)

CHECKS="tipc_disabled nft_default_deny"
MANAGED_FILES="$TIPC_CONF"

log() { printf '[%s] %s\n' "$(date +%T)" "$*" >&2; }
now() { date +%s.%N; }

# =============================================================================
# Pemetaan check -> judul di policy Wazuh (regex, tidak peka huruf besar/kecil)
# ID dicari lewat API berdasarkan judul. Override manual: ID_<NAMA_HURUF_BESAR>=<id>
# =============================================================================
check_regex() {
    case $1 in
    tipc_disabled) echo 'TIPC is disabled' ;;
    nft_default_deny) echo 'nftables default deny firewall policy' ;;
    esac
}
check_fallback() { # dari checks_Pretest.csv
    case $1 in
    tipc_disabled) echo 31578 ;;
    nft_default_deny) echo 31583 ;;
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
    command -v nft >/dev/null 2>&1 && [[ ! -f $BACKUP/nft_ruleset_orig.txt ]] &&
        nft list ruleset >"$BACKUP/nft_ruleset_orig.txt" 2>/dev/null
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

# --- CIS 3.1.3 (ID 31578): TIPC dinonaktifkan ---
# Rule Wazuh (semua harus benar): (1) 'modprobe -n -v tipc' memuat 'install /bin/false|true',
# (2) ada /etc/modprobe.d/*.conf dengan '^blacklist tipc', (3) 'lsmod' tidak memuat tipc.
c_tipc_disabled_apply() {
    printf '%s\n' 'install tipc /bin/false' 'blacklist tipc' >"$TIPC_CONF" || return 1
    chmod 0644 "$TIPC_CONF"
    if lsmod | grep -q '^tipc'; then modprobe -r tipc; fi
}
c_tipc_disabled_revert() {
    rm -f "$TIPC_CONF"
    # jika file lain di modprobe.d juga memblokir tipc, baseline tidak akan pernah 'failed'
    grep -lE '^[[:space:]]*(install[[:space:]]+tipc|blacklist[[:space:]]+tipc)' /etc/modprobe.d/* 2>/dev/null |
        sed 's/^/PERINGATAN: tipc masih diblokir oleh /'
    return 0
}
c_tipc_disabled_restart() { :; } # modprobe.d dibaca saat modul dimuat, tidak ada service
c_tipc_disabled_verify() {
    modprobe -n -v tipc 2>&1 | head -2
    grep -H -E 'tipc' /etc/modprobe.d/*.conf 2>/dev/null
    lsmod | grep '^tipc' || echo "(tipc tidak dimuat)"
}

# --- CIS 3.4.2.7 (ID 31583): default deny nftables ---
# Rule Wazuh (semua harus benar): 'nft list ruleset' memuat 'policy drop' DAN 'rpm -q nftables' terpasang.
fw_ports() { # port TCP yang selalu diizinkan: port sshd + FW_EXTRA_TCP
    local p
    p=$(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | sort -un | paste -sd, -)
    p=${p:-22}
    [[ -n $FW_EXTRA_TCP ]] && p="$p,$FW_EXTRA_TCP"
    echo "$p"
}
fw_mode() {
    case $FW_MODE in chain | table)
        echo "$FW_MODE"
        return
        ;;
    esac
    if systemctl is-active --quiet firewalld; then echo table; else echo chain; fi
}
# fw_base_chains -> "family table chain hook policy" untuk base chain filter input/forward (ip, ip6, inet)
fw_base_chains() {
    nft -j list ruleset 2>/dev/null | python3 -c '
import sys, json
try:
    for o in json.load(sys.stdin)["nftables"]:
        c = o.get("chain")
        if c and c.get("type") == "filter" and c.get("hook") in ("input", "forward") \
           and c.get("family") in ("ip", "ip6", "inet"):
            print(c["family"], c["table"], c["name"], c["hook"], c.get("policy", "accept"))
except Exception:
    pass
'
}
# fw_safe_rules FAM TABLE CHAIN HOOK : rule aman sebelum policy drop (hanya hook input)
fw_safe_rules() {
    local fam=$1 tbl=$2 ch=$3 hook=$4 ports c
    [[ $hook == input ]] || return 0
    nft -a list chain "$fam" "$tbl" "$ch" 2>/dev/null | grep -q "$FW_TAG" && return 0
    ports=$(fw_ports)
    c="comment \"$FW_TAG\""
    # shellcheck disable=SC2086
    nft insert rule "$fam" "$tbl" "$ch" iifname lo accept $c &&
        nft insert rule "$fam" "$tbl" "$ch" ct state established,related accept $c &&
        nft insert rule "$fam" "$tbl" "$ch" "meta l4proto { icmp, ipv6-icmp } accept" $c &&
        nft insert rule "$fam" "$tbl" "$ch" "tcp dport { $ports } accept" $c
}
fw_chain_apply() {
    local fam tbl ch hook pol n=0
    while read -r fam tbl ch hook pol; do
        [[ $tbl == firewalld ]] && continue # dikelola firewalld (ditimpa saat reload)
        if [[ $pol == drop ]]; then
            n=$((n + 1))
            continue
        fi # sudah drop: tidak ada yang perlu diubah
        fw_safe_rules "$fam" "$tbl" "$ch" "$hook" || {
            echo "gagal menambah rule aman di $fam $tbl $ch"
            return 1
        }
        nft chain "$fam" "$tbl" "$ch" '{ policy drop ; }' || return 1
        grep -qx "$fam $tbl $ch" "$FW_STATE" 2>/dev/null || echo "$fam $tbl $ch" >>"$FW_STATE"
        echo "policy drop: $fam $tbl $ch ($hook)"
        n=$((n + 1))
    done < <(fw_base_chains)
    ((n > 0)) || return 3 # tidak ada base chain yang bisa diubah
}
fw_table_apply() {
    local ports
    ports=$(fw_ports)
    nft delete table inet "$FW_TABLE" 2>/dev/null
    nft -f - <<EOF || return 1
table inet $FW_TABLE {
  chain input {
    type filter hook input priority filter; policy drop;
    iifname "lo" accept
    ct state established,related accept
    meta l4proto { icmp, ipv6-icmp } accept
    tcp dport { $ports } accept
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
  }
}
EOF
    echo "tabel inet $FW_TABLE dibuat (port TCP diizinkan: $ports)"
}
fw_chain_revert() {
    local fam tbl ch h
    [[ -f $FW_STATE ]] || return 0
    while read -r fam tbl ch; do
        nft chain "$fam" "$tbl" "$ch" '{ policy accept ; }'
        for h in $(nft -a list chain "$fam" "$tbl" "$ch" 2>/dev/null | awk -v t="$FW_TAG" '$0 ~ t {print $NF}'); do
            nft delete rule "$fam" "$tbl" "$ch" handle "$h"
        done
    done <"$FW_STATE"
    rm -f "$FW_STATE"
}
c_nft_default_deny_apply() {
    local rc
    command -v nft >/dev/null 2>&1 || {
        echo "nft tidak terpasang"
        return 1
    }
    rpm -q nftables >/dev/null 2>&1 || {
        echo "paket nftables tidak terpasang (rule Wazuh butuh rpm -q nftables)"
        return 1
    }
    if [[ $(fw_mode) == chain ]]; then
        fw_chain_apply
        rc=$?
        if ((rc == 3)); then
            echo "tidak ada base chain nft yang bisa diubah -> pakai tabel sendiri"
            fw_table_apply
            return
        fi
        return $rc
    fi
    fw_table_apply
}
c_nft_default_deny_revert() {
    command -v nft >/dev/null 2>&1 || return 0
    fw_chain_revert
    nft delete table inet "$FW_TABLE" 2>/dev/null
    nft list ruleset 2>/dev/null | grep -q 'policy drop' &&
        echo "PERINGATAN: masih ada 'policy drop' yang bukan buatan skrip -> baseline tidak akan 'failed'"
    return 0
}
c_nft_default_deny_restart() { :; } # jangan restart nftables.service: itu memuat ulang/menghapus ruleset runtime
c_nft_default_deny_verify() {
    echo "mode=$(fw_mode)"
    nft list ruleset 2>/dev/null | grep -nE 'chain |hook |policy ' | head -20
    rpm -q nftables
}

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
    mkdir -p "$OUT_DIR"
    c_nft_default_deny_revert && log "nft: policy/rule/tabel buatan skrip dihapus"
    for f in $MANAGED_FILES; do
        b="$BACKUP/$(echo "$f" | tr / _)"
        if [[ -f $b ]]; then
            cp -p "$b" "$f" && log "restore $f"
        elif [[ -e $b.absent ]]; then rm -f "$f" && log "hapus $f (awalnya tidak ada)"; fi
    done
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
    if [[ $targets == *nft_default_deny* || $# -eq 0 ]]; then
        log "INGAT: nft_default_deny mengubah firewall (mode=$(fw_mode), port diizinkan: $(fw_ports)) - siapkan akses konsol."
    fi
    for c in $targets; do run_check "$c"; done
    summary
    ;;
*)
    usage
    [[ $cmd == help ]] || exit 1
    ;;
esac
