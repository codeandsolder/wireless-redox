#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# All arguments crossing SSH shells are restricted to literal tokens.
die() { printf '%s\n' "$*" >&2; exit 1; }
# The retained DMA investigation, original harness qualification and
# cold-only AP trial share a diagnostic boot and recovery protocol.
wave7_coldboot_issue() {
    case "$1" in 354|404|470) return 0 ;; *) return 1 ;; esac
}
token() { [[ $1 =~ ^[a-zA-Z0-9][a-zA-Z0-9_.:%-]*$ ]]; }
uint() { [[ $1 =~ ^[1-9][0-9]*$ ]] && (("${#1}" <= 5)); }
ipv4() {
    local a b c d extra part
    IFS=. read -r a b c d extra <<< "$1"
    [[ -z $extra && $1 == "$a.$b.$c.$d" ]] || return 1
    for part in "$a" "$b" "$c" "$d"; do
        [[ $part =~ ^(0|[1-9][0-9]{0,2})$ ]] && (( part <= 255 )) || return 1
    done
}
safe_args() {
    local arg
    for arg in "$@"; do token "$arg" || die "Invalid remote argument: $arg"; done
}
wave() {
    safe_args "$@"
    ssh -o BatchMode=yes -o ConnectTimeout=5 wave7-openwrt "sh -s -- $*"
}
wyse() {
    safe_args "$@"
    ssh -o BatchMode=yes -o ConnectTimeout=5 acer "ssh -o BatchMode=yes -o ConnectTimeout=5 wyse-eth 'bash -s -- $*'"
}
route_matches() {
    jq -e --arg dev "$1" --arg src "$2" '
      length == 1 and .[0].dev == $dev and
      (.[0].from // .[0].prefsrc // .[0].src) == $src
    ' "$3" >/dev/null
}
source_address() {
    jq -e --arg dev "$1" --arg src "$2" '
      length == 1 and .[0].ifname == $dev and
      any(.[0].addr_info[]; .family == "inet" and .local == $src)
    ' "$3" >/dev/null
}
connection_matches() {
    jq -e --arg local "$1" --arg remote "$2" --argjson port "$3" '
      .start.connected | length > 0 and
      all(.[]; .local_host == $local and .remote_host == $remote and .remote_port == $port)
    ' "$4" >/dev/null
}
# The iw info/link text is an observation, not a configuration assumption.
single_link() {
    local info=$1 freq=$2 width=$3
    ! rg -qi 'MLD with links:|^[[:space:]]*(- )?link ID[[:space:]]' "$info" &&
        rg -q "channel [0-9]+ \\($freq MHz\\), width: $width MHz([,[:space:]]|$)" "$info"
}
# Exact peer and monotonically increasing traffic counters; reject missing,
# ambiguous or reset counters instead of interpreting them as zero.
station_counters() {
    local file=$1 peer=$2
    awk -v peer="$peer" '
      /^Station / { current = (tolower($2) == tolower(peer)); if (current) n++ }
      current && $1 == "rx" && $2 == "bytes:" { if ($3 !~ /^[0-9]+$/) exit 1; rx=$3; nr++ }
      current && $1 == "tx" && $2 == "bytes:" { if ($3 !~ /^[0-9]+$/) exit 1; tx=$3; nt++ }
      END { if (n != 1 || nr != 1 || nt != 1) exit 1; print rx,tx }
    ' "$file"
}
counter_proof() {
    local before=$1 after=$2 peer=$3 field=$4 bytes=$5
    local old new
    old=$(station_counters "$before" "$peer") || return 1
    new=$(station_counters "$after" "$peer") || return 1
    # awk doubles exactly represent counters up to 2^53. Fail beyond that
    # instead of silently rounding a large lifetime counter.
    awk -v old="$old" -v new="$new" -v field="$field" -v bytes="$bytes" '
      BEGIN {
        split(old,a," "); split(new,b," ");
        for(i=1;i<=2;i++) if (a[i]+0>9007199254740991 || b[i]+0>9007199254740991 || b[i]+0<a[i]+0) exit 1;
        delta=b[field]+0-a[field]+0;
        # Peer accounting can include headers/retries and can lag a sample.
        # Require at least 90% of delivered application bytes in the
        # corresponding direction on each endpoint. Keep raw counters.
        if (bytes<=0 || delta<0.9*bytes) exit 1;
        printf "%.0f\n",delta
      }
    '
}
iperf_result() {
    # Use receiver bytes and both ends' rate; no error or partial test accepted.
    jq -e --argjson seconds "$2" '
      if .error then error(.error) else . end |
      .end as $e |
      select($e.sum_received.seconds >= $seconds - 1 and
             $e.sum_received.bytes > 0 and
             $e.sum_received.bits_per_second > 0 and
             $e.sum_sent.bits_per_second > 0) |
      {received_bytes:$e.sum_received.bytes,
       received_bps:$e.sum_received.bits_per_second,
       sent_bps:$e.sum_sent.bits_per_second,
       retransmits:$e.sum_sent.retransmits,
       cpu:$e.cpu_utilization_percent}
    ' "$1"
}
start_server() {
    local address=$1 iface=$2 port=$3 limit=$4 file=$5
    [[ -z $(ss -H -ltn "sport = :$port") ]] || die "Server port already occupied: $port"
    timeout --signal=TERM --kill-after=3s "$limit" iperf3 -s -1 -4 -J -B "$address" --bind-dev "$iface" -p "$port" >"$file" 2>"$file.stderr" &
    server_pid=$!
    local line attempt
    for ((attempt=0;attempt<50;attempt++)); do
        kill -0 "$server_pid" 2>/dev/null || die "Server exited: $file.stderr"
        line=$(ss -H -ltn "sport = :$port")
        # iperf can render device-qualified local address as IP%device:port.
        if [[ $line == *"$address:$port"* || $line == *"$address%$iface:$port"* ]]; then return 0; fi
        sleep 0.1
    done
    die "Server failed to listen on $address/$iface:$port"
}
stop_server() {
    if [[ -n ${server_pid:-} ]]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
        server_pid=
    fi
}
