#!/usr/bin/env bash
# One command: build if needed, start the web dashboard and the sniffer, open the browser.
# Ctrl+C stops both cleanly.
#
#   ./run.sh                          # interface of the default route, web dashboard
#   ./run.sh wlp2s0                   # a specific interface
#   ./run.sh wlp2s0 --workers 2       # anything after the interface goes to the sniffer
#   ./run.sh --tui                    # terminal dashboard instead of the browser
#   ./run.sh --port 8090 --no-browser
#
# Monitor mode (WiFi analyzer via airmon-ng) stays in ./build_and_run.sh.
set -euo pipefail
cd "$(dirname "$(readlink -f "$0")")"

IFACE="" PORT="" TUI=0 BROWSER=1 SNIFFER_ARGS=()
while [ $# -gt 0 ]; do
    case "$1" in
        --tui)        TUI=1 ;;
        --no-browser) BROWSER=0 ;;
        --port)       PORT="${2:?--port needs a number}"; shift ;;
        -h|--help)    sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        -*)           SNIFFER_ARGS+=("$1") ;;
        *)            if [ -z "$IFACE" ]; then IFACE="$1"; else SNIFFER_ARGS+=("$1"); fi ;;
    esac
    shift
done

say()  { printf '\033[1;36m[run]\033[0m %s\n' "$*"; }
fail() { printf '\033[1;31m[run]\033[0m %s\n' "$*" >&2; exit 1; }

# --- interface: the one carrying the default route unless given ---
if [ -z "$IFACE" ]; then
    IFACE=$(ip route show default 2>/dev/null | awk '/default/ {for (i=1;i<NF;i++) if ($i=="dev") {print $(i+1); exit}}')
    [ -n "$IFACE" ] || fail "no default route; pass an interface, e.g. ./run.sh wlp2s0 (see: ip -br link)"
fi
ip link show "$IFACE" >/dev/null 2>&1 || fail "interface '$IFACE' does not exist (see: ip -br link)"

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

SNIFFER_PID="" DASH_PID=""
cleanup() {
    trap - INT TERM EXIT
    echo
    say "stopping..."
    # SIGINT lets the sniffer leave promiscuous mode and flush its last summary
    if [ -n "$SNIFFER_PID" ]; then sudo kill -INT "$SNIFFER_PID" 2>/dev/null || true; wait "$SNIFFER_PID" 2>/dev/null || true; fi
    if [ -n "$DASH_PID" ]; then kill "$DASH_PID" 2>/dev/null || true; wait "$DASH_PID" 2>/dev/null || true; fi
    [ -f sniffer.log ] && sudo chown "$(id -u):$(id -g)" sniffer.log 2>/dev/null || true
    say "done. Sniffer log: sniffer.log"
}
trap cleanup INT TERM EXIT

# --- sniffer (background; its output goes to sniffer.log) ---
say "sniffer on $IFACE ${SNIFFER_ARGS[*]:-} -> sniffer.log"
sudo ./build/Sniffer "$IFACE" ${SNIFFER_ARGS[@]+"${SNIFFER_ARGS[@]}"} >sniffer.log 2>&1 &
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
