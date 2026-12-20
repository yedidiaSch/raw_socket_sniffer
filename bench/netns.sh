#!/usr/bin/env bash
# bench/netns.sh up|down|status  --  veth test bed: [snf-tx: vtx0] <==veth==> [snf-rx: vrx0]
#
# REQUIRES ROOT. NOT RUN in the session that wrote it (no sudo there): review before use.
#
#   sudo bench/netns.sh up        create namespaces + veth pair, MTU, offloads off, bring up
#   sudo bench/netns.sh down      delete everything (idempotent)
#
# Env: MTU (default 1500; use 9000 only if you also change the pktgen size), QUEUES (veth rx/tx queues, default 4:
#      more queues let the kernel spread work, needed for PACKET_FANOUT to see parallel softirq).
#
# Notes
#  * veth has no hardware IRQs, so IRQ pinning (smp_affinity) does not apply: veth RX runs as NAPI/softirq
#    on the CPU of the transmitting pktgen thread. Pin pktgen threads (pktgen.sh does) and the Sniffer workers
#    (taskset) to different cores for repeatable numbers.
#  * Offloads that merge/split packets (GRO/GSO/TSO/LRO) distort packets-per-second, so they are disabled on
#    both ends. rx/tx checksum offload is disabled too so frames carry real checksums.
#  * The sniffer binds to vrx0 inside snf-rx:  ip netns exec snf-rx ./Sniffer vrx0 --backend ...
set -euo pipefail

NS_TX=snf-tx; NS_RX=snf-rx; IF_TX=vtx0; IF_RX=vrx0
MTU=${MTU:-1500}; QUEUES=${QUEUES:-4}

need_root() { [ "$(id -u)" -eq 0 ] || { echo "netns.sh: must run as root (sudo)" >&2; exit 1; }; }

down() {
  ip netns del "$NS_TX" 2>/dev/null || true
  ip netns del "$NS_RX" 2>/dev/null || true   # deleting the namespaces also removes the veth pair
}

up() {
  down
  ip netns add "$NS_TX"
  ip netns add "$NS_RX"
  ip link add "$IF_TX" numtxqueues "$QUEUES" numrxqueues "$QUEUES" type veth \
      peer name "$IF_RX" numtxqueues "$QUEUES" numrxqueues "$QUEUES"
  ip link set "$IF_TX" netns "$NS_TX"
  ip link set "$IF_RX" netns "$NS_RX"
  ip -n "$NS_TX" addr add 10.77.0.1/24 dev "$IF_TX"
  ip -n "$NS_RX" addr add 10.77.0.2/24 dev "$IF_RX"
  ip -n "$NS_TX" link set "$IF_TX" mtu "$MTU" up
  ip -n "$NS_RX" link set "$IF_RX" mtu "$MTU" up
  ip -n "$NS_TX" link set lo up
  ip -n "$NS_RX" link set lo up
  for p in "$NS_TX:$IF_TX" "$NS_RX:$IF_RX"; do
    ns=${p%%:*}; dev=${p##*:}
    # best effort: not every feature exists on every kernel
    ip netns exec "$ns" ethtool -K "$dev" gro off gso off tso off lro off rx off tx off 2>/dev/null || true
  done
  # no IPv6 / ARP noise on the measurement link
  ip netns exec "$NS_RX" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 2>/dev/null || true
  ip netns exec "$NS_TX" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 2>/dev/null || true
  ip -n "$NS_TX" link set "$IF_TX" arp off 2>/dev/null || true
  echo "up: $NS_TX/$IF_TX (10.77.0.1)  <->  $NS_RX/$IF_RX (10.77.0.2), mtu $MTU, queues $QUEUES"
}

status() {
  ip -n "$NS_TX" -br link show "$IF_TX" 2>/dev/null || echo "$NS_TX: not present"
  ip -n "$NS_RX" -br link show "$IF_RX" 2>/dev/null || echo "$NS_RX: not present"
}

case "${1:-}" in
  up)     need_root; up ;;
  down)   need_root; down; echo "down" ;;
  status) status ;;
  *) echo "usage: $0 up|down|status   (needs root, MTU=/QUEUES= env)" >&2; exit 2 ;;
esac
