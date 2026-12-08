#!/usr/bin/env bash
set -euo pipefail

NET_IF="$(ip -o -4 addr show | awk '$4 !~ /^127\./ {print $2; exit}')"
if [[ -z "${NET_IF}" ]]; then
  echo "[node-entry] ERROR: no non-loopback IPv4 interface found" >&2
  exit 1
fi

# For isolated LAN nodes behind a NAT gateway container, install default route via gateway.
if [[ -n "${DEFAULT_GW:-}" ]]; then
  ip route replace default via "${DEFAULT_GW}" dev "${NET_IF}"
  echo "[node-entry] default route set via ${DEFAULT_GW} dev ${NET_IF}"
fi

# Optional initial tc netem impairment (delay / jitter / loss / rate).
if [[ -n "${TC_NETEM:-}" ]]; then
  tc qdisc replace dev "${NET_IF}" root netem ${TC_NETEM}
  echo "[node-entry] tc netem applied on ${NET_IF}: ${TC_NETEM}"
fi

BIN="${AETHER_BIN:-aethermesh}"
NAME="${AETHER_NAME:?AETHER_NAME is required}"
KEY="${AETHER_KEY:?AETHER_KEY is required}"
TRANSPORT="${AETHER_TRANSPORT:-auto}"
DIRECT_LISTEN="${AETHER_DIRECT_LISTEN:-0.0.0.0:9528}"
SIGNAL_URL="${AETHER_SIGNAL:-lan://multicast}"
SOCK="${AETHER_SOCKET:-/tmp/aether.sock}"

ARGS=(
  mesh join
  --name "${NAME}"
  --key "${KEY}"
  --no-bt
  --signal "${SIGNAL_URL}"
  --transport "${TRANSPORT}"
  --direct-listen "${DIRECT_LISTEN}"
)

if [[ "${BIN}" == "aethermesh" ]]; then
  ARGS+=(--socket "${SOCK}")
fi
if [[ "${AETHER_RELAY_ONLY:-0}" == "1" ]]; then
  ARGS+=(--relay-only)
fi
if [[ -n "${AETHER_DIRECT_ADDR:-}" ]]; then
  ARGS+=(--direct-addr "${AETHER_DIRECT_ADDR}")
fi
if [[ -n "${AETHER_BOOTSTRAP:-}" ]]; then
  ARGS+=(--bootstrap "${AETHER_BOOTSTRAP}")
fi

echo "[node-entry] launching ${BIN} ${ARGS[*]}"
exec "${BIN}" "${ARGS[@]}"
