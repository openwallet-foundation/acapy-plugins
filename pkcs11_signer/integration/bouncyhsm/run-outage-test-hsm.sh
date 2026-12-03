#!/bin/sh
set -eu

control=/hsm-control
hsm_pid=

stop_hsm() {
    if [ -n "$hsm_pid" ]; then
        kill -TERM "$hsm_pid" 2>/dev/null || true
        wait "$hsm_pid" || true
        hsm_pid=
    fi
}

trap 'stop_hsm; exit 0' TERM INT
rm -f "$control/stop" "$control/stopped"

# Keep the container alive so Compose does not abort when the HSM process stops.
while :; do
    dotnet BouncyHsm.dll &
    hsm_pid=$!
    while [ ! -f "$control/stop" ]; do
        if ! kill -0 "$hsm_pid" 2>/dev/null; then
            wait "$hsm_pid"
            exit 1
        fi
        sleep .1
    done
    stop_hsm
    touch "$control/stopped"
    while [ -f "$control/stop" ]; do
        sleep .1
    done
    rm -f "$control/stopped"
done
