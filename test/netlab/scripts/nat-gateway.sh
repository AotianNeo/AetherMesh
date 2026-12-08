#!/usr/bin/env bash
set -euo pipefail

# Detect WAN (203.0.113.0/24) and LAN interfaces dynamically so Docker network
# attachment ordering never breaks iptables rules.
WAN_IF="$(ip -o -4 addr show | awk '$4 ~ /^203\.0\.113\./ {print $2; exit}')"
LAN_IF="$(ip -o -4 addr show | awk '$4 !~ /^203\.0\.113\./ && $4 !~ /^127\./ {print $2; exit}')"

if [[ -z "${WAN_IF}" || -z "${LAN_IF}" ]]; then
  echo "[nat-gateway] ERROR: failed to detect WAN_IF (${WAN_IF}) or LAN_IF (${LAN_IF})" >&2
  ip -o -4 addr show >&2
  exit 1
fi

NAT_MODE="${NAT_MODE:-port_restricted}" # symmetric | port_restricted

# Ensure IPv4 forwarding is active (also set via docker-compose sysctls).
sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true

# Flush previous rules cleanly.
iptables -F
iptables -t nat -F
iptables -X || true

# Stateful firewall: allow LAN -> WAN outbound and established return flows only;
# drop unsolicited inbound WAN -> LAN packets so NAT traversal / relay is genuinely required.
iptables -P INPUT ACCEPT
iptables -P OUTPUT ACCEPT
iptables -P FORWARD DROP
iptables -A FORWARD -i "${LAN_IF}" -o "${WAN_IF}" -j ACCEPT
iptables -A FORWARD -i "${WAN_IF}" -o "${LAN_IF}" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

if [[ "${NAT_MODE}" == "symmetric" ]]; then
  # Symmetric NAT (NAT4): randomize source port per destination 5-tuple.
  iptables -t nat -A POSTROUTING -o "${WAN_IF}" -j MASQUERADE --random-fully
else
  # Port-Restricted Cone NAT (NAT3): preserve port where possible, drop unsolicited inbound.
  iptables -t nat -A POSTROUTING -o "${WAN_IF}" -j MASQUERADE
fi

if [[ -n "${TC_NETEM:-}" ]]; then
  tc qdisc replace dev "${WAN_IF}" root netem ${TC_NETEM}
fi

echo "[nat-gateway] ready mode=${NAT_MODE} wan=${WAN_IF} lan=${LAN_IF} netem='${TC_NETEM:-none}'"
iptables -t nat -L POSTROUTING -n -v

# Keep gateway container alive cleanly and respond quickly to SIGTERM.
trap 'exit 0' TERM INT
while true; do
  sleep 3600 &
  wait $! || true
done
