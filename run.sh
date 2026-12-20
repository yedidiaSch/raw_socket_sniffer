#!/usr/bin/env bash
# One command: build if needed, start the web dashboard and the sniffer, open the browser.
# Ctrl+C stops both cleanly.
#
#   ./run.sh                          # interface of the default route, web dashboard
#   ./run.sh wlp2s0                   # a specific interface
#   ./run.sh wlp2s0 --workers 2       # anything after the interface goes to the sniffer
#   ./run.sh --tui                    # terminal dashboard instead of the browser
#   ./run.sh --port 8090 --no-browser
#   ./run.sh --monitor                # WiFi analyzer: card in monitor mode, channel hopping
#   ./run.sh --monitor --channel 6    # stay on one channel
#   ./run.sh --monitor --hop main     # hop 1,6,11 only (longer on each); also: 2.4 (default), 5, all, or 1,6,36
#   ./run.sh --monitor --dwell 0.5    # seconds on each channel while hopping (default 0.25)
#
# --monitor takes the WiFi card off the network while it runs (airmon-ng check kill);
# Ctrl+C puts it back in managed mode and restarts NetworkManager.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"

IFACE="" PORT="" TUI=0 BROWSER=1 MONITOR=0 CHANNEL="" HOP="2.4" DWELL="0.25" SNIFFER_ARGS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --tui)        TUI=1 ;;
        --no-browser) BROWSER=0 ;;
        --port)       PORT="${2:?--port needs a number}"; shift ;;
        --monitor)    MONITOR=1 ;;
        --channel)    CHANNEL="${2:?--channel needs a number}"; MONITOR=1; shift ;;
        --hop)        HOP="${2:?--hop needs 2.4, 5, all, main or a list like 1,6,11}"; MONITOR=1; shift ;;
        --dwell)      DWELL="${2:?--dwell needs seconds, e.g. 0.5}"; MONITOR=1; shift ;;
        -h|--help)    sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        -*)           SNIFFER_ARGS+=("$1") ;;
        *)            if [ -z "$IFACE" ]; then IFACE="$1"; else SNIFFER_ARGS+=("$1"); fi ;;
    esac
    shift
done

say()  { printf '\033[1;36m[run]\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m[run]\033[0m %s\n' "$*" >&2; exit 1; }

is_wifi()    { iw dev "$1" info >/dev/null 2>&1; }
is_monitor() { iw dev "$1" info 2>/dev/null | grep -q 'type monitor'; }

# --- interface: the one carrying the default route unless given (--monitor: a WiFi card) ---
if [ -z "$IFACE" ]; then
    IFACE=$(ip route show default 2>/dev/null | awk '/default/ {for (i=1;i<NF;i++) if ($i=="dev") {print $(i+1); exit}}')
    if [ "$MONITOR" = 1 ] && { [ -z "$IFACE" ] || ! is_wifi "$IFACE"; }; then
        IFACE=$(iw dev 2>/dev/null | awk '$1=="Interface" {print $2; exit}')
        [ -n "$IFACE" ] || fail "no WiFi card found (see: iw dev)"
    fi
    [ -n "$IFACE" ] || fail "no default route; pass an interface, e.g. ./run.sh wlp2s0 (see: ip -br link)"
fi
ip link show "$IFACE" >/dev/null 2>&1 || fail "interface '$IFACE' does not exist (see: ip -br link)"
if [ "$MONITOR" = 1 ]; then
    command -v iw >/dev/null || fail "--monitor needs iw (sudo apt install iw)"
    is_wifi "$IFACE" || fail "'$IFACE' is not a WiFi card (see: iw dev)"
    if ! is_monitor "$IFACE"; then
        command -v airmon-ng >/dev/null || fail "--monitor needs airmon-ng (sudo apt install aircrack-ng)"
    fi
    case "$CHANNEL" in ""|[0-9]|[0-9][0-9]|[0-9][0-9][0-9]) ;; *) fail "--channel needs a channel number, e.g. 6" ;; esac
    CH24="1 2 3 4 5 6 7 8 9 10 11 12 13"
    CH5="36 40 44 48 149 153 157 161 165"          # non-DFS 5 GHz channels
    case "$HOP" in
        2.4|24) HOP_CHANNELS="$CH24" ;;
        main)   HOP_CHANNELS="1 6 11" ;;
        5)      HOP_CHANNELS="$CH5" ;;
        all)    HOP_CHANNELS="$CH24 $CH5" ;;
        *)      [[ "$HOP" =~ ^[0-9]+(,[0-9]+)*$ ]] || fail "--hop needs 2.4, 5, all, main or a list like 1,6,36"
                HOP_CHANNELS="${HOP//,/ }" ;;
    esac
    [[ "$DWELL" =~ ^[0-9]*\.?[0-9]+$ ]] || fail "--dwell needs seconds, e.g. 0.5"
fi

# --- build (incremental; Release the first time) ---
if [ ! -f build/CMakeCache.txt ]; then
    say "configuring (Release)..."
    cmake -S . -B build -DCMAKE_BUILD_TYPE=Release >/dev/null
fi
say "building..."
cmake --build build -j"$(nproc)" >/dev/null || fail "build failed: run 'cmake --build build' to see the errors"

# --- dashboard environment (once) ---
VENV=python/web/.venv
if [ "$TUI" = 0 ] && [ ! -x "$VENV/bin/python" ]; then
    say "creating the dashboard environment (one time)..."
    python3 -m venv "$VENV"
    "$VENV/bin/pip" install -q -r python/web/requirements.txt || fail "pip install failed (offline?)"
fi

# --- a free port, starting at 8080 ---
port_free() { ! (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
if [ -z "$PORT" ]; then
    for p in $(seq 8080 8099); do if port_free "$p"; then PORT=$p; break; fi; done
    [ -n "$PORT" ] || fail "ports 8080-8099 are all taken; pass --port N"
elif ! port_free "$PORT"; then
    fail "port $PORT is already in use"
fi

say "sudo is needed for the capture socket:"
sudo -v || fail "sudo failed"

SNIFFER_PID="" DASH_PID="" HOPPER=0 MON_STARTED=0 CAP_IFACE="$IFACE"
HOP_TAG="sniffer-run-hopper-$$"
cleanup() {
    trap - INT TERM EXIT
    echo
    say "stopping..."
    [ "$HOPPER" = 1 ] && { sudo pkill -f "$HOP_TAG" 2>/dev/null || true; }
    # SIGINT lets the sniffer leave promiscuous mode and flush its last summary
    if [ -n "$SNIFFER_PID" ]; then sudo kill -INT "$SNIFFER_PID" 2>/dev/null || true; wait "$SNIFFER_PID" 2>/dev/null || true; fi
    if [ -n "$DASH_PID" ]; then kill "$DASH_PID" 2>/dev/null || true; wait "$DASH_PID" 2>/dev/null || true; fi
    if [ "$MON_STARTED" = 1 ]; then
        say "WiFi back to managed mode, restarting the network..."
        sudo airmon-ng stop "$CAP_IFACE" >/dev/null 2>&1 || true
        sudo systemctl start NetworkManager 2>/dev/null || true
        sudo systemctl start wpa_supplicant 2>/dev/null || true
    fi
    for f in sniffer.log wifi_security_report.txt captured_handshake.cap; do
        [ -f "$f" ] && sudo chown "$(id -u):$(id -g)" "$f" 2>/dev/null || true
    done
    say "done. Sniffer log: sniffer.log"
}
trap cleanup INT TERM EXIT

# --- monitor mode: card off the network, into monitor mode, channel hopping ---
if [ "$MONITOR" = 1 ]; then
    if is_monitor "$IFACE"; then
        say "$IFACE is already in monitor mode"
    else
        say "monitor mode on $IFACE: the internet on this card drops until Ctrl+C"
        sudo airmon-ng check kill >/dev/null 2>&1 || true
        MON_STARTED=1
        sudo airmon-ng start "$IFACE" >/dev/null 2>&1 || fail "airmon-ng start $IFACE failed"
        # the monitor interface airmon-ng made (wlan0mon, or the same name on newer drivers)
        CAP_IFACE=$(iw dev 2>/dev/null | awk '$1=="Interface" {i=$2} $1=="type" && $2=="monitor" {print i; exit}')
        [ -n "$CAP_IFACE" ] || fail "no monitor interface appeared after airmon-ng start (see: iw dev)"
    fi
    if [ -n "$CHANNEL" ]; then
        say "fixed on channel $CHANNEL"
        sudo iw dev "$CAP_IFACE" set channel "$CHANNEL" || fail "cannot set channel $CHANNEL on $CAP_IFACE"
    else
        # keep only the channels this card accepts (no 5 GHz on some cards, regulatory limits)
        OK_CHANNELS=""
        for c in $HOP_CHANNELS; do
            sudo iw dev "$CAP_IFACE" set channel "$c" 2>/dev/null && OK_CHANNELS="$OK_CHANNELS $c"
        done
        OK_CHANNELS="${OK_CHANNELS# }"
        [ -n "$OK_CHANNELS" ] || fail "$CAP_IFACE accepted none of the channels: $HOP_CHANNELS"
        SKIPPED=$(for c in $HOP_CHANNELS; do case " $OK_CHANNELS " in *" $c "*) ;; *) printf '%s ' "$c" ;; esac; done)
        say "hopping channels: $OK_CHANNELS (${DWELL}s each)${SKIPPED:+; card refused: $SKIPPED}"
        # one root loop, so sudo's timestamp cannot expire under it; the tag finds it at cleanup
        sudo bash -c 'mon=$1 dwell=$2; shift 2; while :; do for c in "$@"; do iw dev "$mon" set channel "$c" 2>/dev/null; sleep "$dwell"; done; done' \
            "$HOP_TAG" "$CAP_IFACE" "$DWELL" $OK_CHANNELS >/dev/null 2>&1 &
        HOPPER=1
    fi
fi

# --- sniffer (background; its output goes to sniffer.log) ---
say "sniffer on $CAP_IFACE ${SNIFFER_ARGS[*]:-} -> sniffer.log"
sudo ./build/Sniffer "$CAP_IFACE" ${SNIFFER_ARGS[@]+"${SNIFFER_ARGS[@]}"} >sniffer.log 2>&1 &
SNIFFER_PID=$!
sleep 1
if ! kill -0 "$SNIFFER_PID" 2>/dev/null; then
    SNIFFER_PID=""
    tail -n 15 sniffer.log >&2
    fail "the sniffer exited at startup (log above)"
fi

# --- dashboard (foreground) ---
if [ "$TUI" = 1 ]; then
    say "terminal dashboard (Ctrl+C to stop)"
    python3 python/app.py
else
    URL="http://127.0.0.1:$PORT"
    "$VENV/bin/python" python/web/server.py --port "$PORT" >/dev/null 2>&1 &
    DASH_PID=$!
    for _ in $(seq 50); do port_free "$PORT" || break; sleep 0.1; done
    kill -0 "$DASH_PID" 2>/dev/null || { DASH_PID=""; fail "the dashboard did not start (try: $VENV/bin/python python/web/server.py --port $PORT)"; }
    say "live dashboard:  $URL"
    say "benchmarks:      $URL/bench"
    say "Ctrl+C to stop both"
    [ "$BROWSER" = 1 ] && (xdg-open "$URL" >/dev/null 2>&1 &) || true
    wait "$DASH_PID"
fi
