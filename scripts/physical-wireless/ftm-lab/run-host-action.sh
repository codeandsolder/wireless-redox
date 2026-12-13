#!/bin/bash
set -euo pipefail
dir=${1:?}
[[ $dir =~ ^/home/jan/analysis/mt7925-ftm-active-[A-Za-z0-9]+$ ]]
previous=$(sudo -n dmesg | rg 'ftm_active: host_window_ns=' | tail -1 || true)
case "${2:-host}" in
    host) arm=0 ;;
    arm-host) arm=1 ;;
    native-host) arm=native ;;
    native-host-preload) arm=native-preload ;;
    native-host-burst) arm=native-burst ;;
    *) exit 2 ;;
esac
if [[ "$arm" == native-burst ]]; then
    sudo -n insmod "$dir/ftm_active_fast.ko" preinitialize=1 early=1 &
elif [[ "$arm" == native-preload ]]; then
    sudo -n insmod "$dir/ftm_active_fast.ko" preinitialize=1 &
elif [[ "$arm" == native ]]; then
    sudo -n insmod "$dir/ftm_active_fast.ko" &
else
    sudo -n insmod "$dir/ftm_active_fast.ko" host_action=1 arm_idle="$arm" &
fi
loader=$!
ready=0
for _ in {1..100}; do
    current=$(sudo -n dmesg | rg 'ftm_active: host_window_ns=' | tail -1 || true)
    if [[ -n "$current" && "$current" != "$previous" ]]; then
        printf '%s\n' "$current"
        ready=1
        break
    fi
    if ! kill -0 "$loader" 2>/dev/null; then break; fi
    sleep .02
done
helper_rc=125
if [[ $ready == 1 ]]; then
    if sudo -n "$dir/host-ftm-request"; then helper_rc=0; else helper_rc=$?; fi
fi
printf 'host_helper_rc=%d\n' "$helper_rc"
wait "$loader"
