#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Summarize only a complete measured run, retaining individual repetitions.
set -euo pipefail
source "$(dirname -- "$0")/lib.sh"
[[ $# == 1 ]] || die "Usage: report.sh MEASURED_RUN"
run=$(realpath -- "$1")
[[ $(cat "$run/status") == measured ]] || die "Run is not complete"
cpu_delta() {
    # Linux guest/guest_nice are already included in user/nice.
    awk '
      /^cpu / {
        total=0; for(i=2;i<=9;i++)total+=$i
        idle=$5+$6
        if(NR==FNR){old_total=total;old_idle=idle;seen=1}
        else {
          elapsed=total-old_total; idle_delta=idle-old_idle
          if(!seen || elapsed<=0 || idle_delta<0 || idle_delta>elapsed)exit 1
          printf "%.4f\n",100*(elapsed-idle_delta)/elapsed
          emitted=1
        }
      }
      END {if(!emitted)exit 1}
    ' "$1" "$2"
}
peer_delta() {
    local field=$1 before=$2 after=$3
    # Fields such as tx retries may be absent from a driver. Preserve null.
    awk -v field="$field" '
      {line=$0; sub(/^[[:space:]]*/,"",line); split(line,parts,":"); if(parts[1]==field){
        value=parts[2]; gsub(/[[:space:]]/,"",value)
        if(value!~/^[0-9]+$/ || value+0>9007199254740991)next
        if(NR==FNR){old=value+0;seen=1}
        else if(seen && value+0>=old){printf "%.0f\n",value-old;emitted=1}
      }}
      END {if(!emitted)print "null"}
    ' "$before" "$after"
}
ping_stats() {
    awk '
      / packets transmitted, / {sent=$1;received=$4}
      /^rtt min\/avg\/max\/mdev = / {split($4,r,"/");n=1}
      END {
        if(!n || sent<=0 || received<=0 || received>sent)exit 1
        printf "{\"sent\":%d,\"received\":%d,\"min_ms\":%.3f,\"avg_ms\":%.3f,\"max_ms\":%.3f,\"mdev_ms\":%.3f}",sent,received,r[1],r[2],r[3],r[4]
      }
    ' "$1"
}
repeats=$(awk -F= '$1=="repeats" {print $2}' "$run/parameters")
uint "$repeats" || die "Invalid repetition count"
for ((rep=1;rep<=repeats;rep++)); do
    for direction in upload download; do
        dir="$run/$rep-$direction"
        jq -e --arg direction "$direction" --argjson repetition "$rep" \
          --slurpfile path "$dir/path-proof.json" \
          --argjson before "$(ping_stats "$dir/ping-before.txt")" \
          --argjson after "$(ping_stats "$dir/ping-after.txt")" \
          --argjson sta_cpu "$(cpu_delta "$dir/before/sta-system" "$dir/after/sta-system")" \
          --argjson ap_cpu "$(cpu_delta "$dir/before/ap-system" "$dir/after/ap-system")" \
          --argjson server_cpu "$(cpu_delta "$dir/before/server-system" "$dir/after/server-system")" \
          --argjson sta_retries "$(peer_delta 'tx retries' "$dir/before/sta-peer" "$dir/after/sta-peer")" \
          --argjson ap_retries "$(peer_delta 'tx retries' "$dir/before/ap-peer" "$dir/after/ap-peer")" \
          --argjson sta_failed "$(peer_delta 'tx failed' "$dir/before/sta-peer" "$dir/after/sta-peer")" \
          --argjson ap_failed "$(peer_delta 'tx failed' "$dir/before/ap-peer" "$dir/after/ap-peer")" \
          '.+{direction:$direction,repetition:$repetition,path_proof:$path[0],
              idle_ping_before:$before,idle_ping_after:$after,
              sampled_system_busy_percent:{sta:$sta_cpu,ap:$ap_cpu,server:$server_cpu},
              station_tx_retries:{sta:$sta_retries,ap:$ap_retries},
              station_tx_failed:{sta:$sta_failed,ap:$ap_failed}}' "$dir/result.json"
    done
done | jq -s '
  def median: sort | if length%2==1 then .[length/2|floor]
    else (.[length/2-1]+.[length/2])/2 end;
  {samples:.,by_direction:(group_by(.direction)|map({
      direction:.[0].direction,
      repetitions:length,
      receiver_mbps: (map(.received_bps/1000000)|
        {min:min,median:median,max:max}),
      tcp_retransmits:map(.retransmits)|add,
      idle_rtt_avg_ms: (map(.idle_ping_before.avg_ms,.idle_ping_after.avg_ms)|
        {min:min,median:median,max:max}),
      median_system_busy_percent:{
        sta:(map(.sampled_system_busy_percent.sta)|median),
        ap:(map(.sampled_system_busy_percent.ap)|median),
        server:(map(.sampled_system_busy_percent.server)|median)
      }
  }))}
'
