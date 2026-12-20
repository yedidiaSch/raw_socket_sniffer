#!/usr/bin/env bash
# bench/pktgen.sh  --  kernel pktgen load generator (run INSIDE the tx namespace)
#
# REQUIRES ROOT + the pktgen module. NOT RUN in the session that wrote it (no sudo there): review before use.
#
#   sudo ip netns exec snf-tx bench/pktgen.sh -i vtx0 -s 64 -r 0 -d 5 -f 1024 -t 2 -m auto
#
#   -i IFACE   tx interface (default vtx0)
#   -s SIZE    frame size in bytes, 64..1500 (pktgen has no IMIX: live mode uses 64/512/1500 only)
#   -r PPS     total packets/s across all threads; 0 = as fast as possible
#   -d SEC     duration
#   -f FLOWS   distinct flows, produced by cycling UDP src ports over FLOWS (<=65535 effective per dst port);
#              flows>65535 also randomise the source IP in 10.77.0.0/16
#   -t N       pktgen threads (one per core, pinned to CPU 0..N-1 offset by -c)
#   -c CPU0    first CPU to use (default 0)
#   -m DSTMAC  destination MAC, or "auto" = read vrx0's MAC from namespace snf-rx
# Prints at the end:  PKTGEN_SENT=<pkts> PKTGEN_SECONDS=<s>
set -euo pipefail
IFACE=vtx0; SIZE=64; RATE=0; DUR=5; FLOWS=1024; THREADS=1; CPU0=0; DMAC=auto
while getopts "i:s:r:d:f:t:c:m:" o; do
  case $o in i) IFACE=$OPTARG;; s) SIZE=$OPTARG;; r) RATE=$OPTARG;; d) DUR=$OPTARG;; f) FLOWS=$OPTARG;;
             t) THREADS=$OPTARG;; c) CPU0=$OPTARG;; m) DMAC=$OPTARG;; *) exit 2;; esac
done
[ "$(id -u)" -eq 0 ] || { echo "pktgen.sh: must run as root" >&2; exit 1; }
modprobe pktgen 2>/dev/null || true
P=/proc/net/pktgen
[ -d "$P" ] || { echo "pktgen.sh: $P missing (CONFIG_NET_PKTGEN not available?)" >&2; exit 1; }
if [ "$DMAC" = auto ]; then DMAC=$(ip netns exec snf-rx cat /sys/class/net/vrx0/address 2>/dev/null || true); fi
[ -n "$DMAC" ] && [ "$DMAC" != auto ] || { echo "pktgen.sh: cannot determine destination MAC, pass -m" >&2; exit 1; }

pg() { echo "$2" > "$1" || { echo "pktgen.sh: write '$2' to $1 failed" >&2; exit 1; }; }

pg $P/pgctrl "reset"
# pktgen sizes include the Ethernet header, exclude the FCS
PER_THREAD_PPS=0
if [ "$RATE" -gt 0 ]; then PER_THREAD_PPS=$(( RATE / THREADS )); fi
SRC_PORTS=$FLOWS; [ "$SRC_PORTS" -gt 60000 ] && SRC_PORTS=60000
for ((t=0; t<THREADS; t++)); do
  cpu=$((CPU0 + t)); dev="$IFACE@$t"
  pg $P/kpktgend_$cpu "rem_device_all"
  pg $P/kpktgend_$cpu "add_device $dev"
  d=$P/$IFACE@$t
  pg $d "count 0"                      # run until stopped
  pg $d "clone_skb 0"                  # veth: skbs are consumed by the peer, cloning not safe
  pg $d "pkt_size $SIZE"
  pg $d "delay 0"
  pg $d "dst_mac $DMAC"
  pg $d "dst 10.77.0.2"
  pg $d "src_min 10.77.0.1"
  pg $d "src_max 10.77.0.1"
  pg $d "udp_dst_min 9000"
  pg $d "udp_dst_max 9000"
  pg $d "udp_src_min 1024"
  pg $d "udp_src_max $((1024 + SRC_PORTS - 1))"
  pg $d "flag UDPSRC_RND"              # random src port in range -> ~FLOWS distinct flows
  if [ "$FLOWS" -gt 60000 ]; then
    pg $d "src_min 10.77.0.1"; pg $d "src_max 10.77.255.254"; pg $d "flag IPSRC_RND"
  fi
  if [ "$PER_THREAD_PPS" -gt 0 ]; then pg $d "ratep $PER_THREAD_PPS"; fi
done

( echo "start" > $P/pgctrl ) &       # blocks until stopped
START_PID=$!
sleep "$DUR"
echo "stop" > $P/pgctrl || true
wait "$START_PID" 2>/dev/null || true

SENT=0
for ((t=0; t<THREADS; t++)); do
  n=$(sed -n 's/.*pkts-sofar: *\([0-9]\+\).*/\1/p' "$P/$IFACE@$t" | head -n1)
  SENT=$((SENT + ${n:-0}))
done
pg $P/pgctrl "reset"
echo "PKTGEN_SENT=$SENT PKTGEN_SECONDS=$DUR"
