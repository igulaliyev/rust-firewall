#!/usr/bin/env bash
set -euo pipefail

ACTION="${1:-up}"

NS_LIST=(lab-wan lab-fw lab-lan lab-mgmt)

cleanup() {
    for ns in "${NS_LIST[@]}"; do
        ip netns del "$ns" 2>/dev/null || true
    done
    ip link del veth-wan-ext 2>/dev/null || true
    ip link del veth-lan-int 2>/dev/null || true
    ip link del veth-mgmt-adm 2>/dev/null || true
    ip link del wan0 2>/dev/null || true
    ip link del lan0 2>/dev/null || true
    ip link del mgmt0 2>/dev/null || true
}

disable_offload() {
    local ns="$1"
    local iface="$2"
    if command -v ethtool >/dev/null 2>&1; then
        ip netns exec "$ns" ethtool -K "$iface" tx off rx off >/dev/null 2>&1 || true
    fi
}

if [[ "$ACTION" == "down" ]]; then
    cleanup
    echo "P0 lab netns torn down cleanly."
    exit 0
fi

if [[ "$ACTION" != "up" ]]; then
    echo "Usage: $0 [up|down]" >&2
    exit 2
fi

cleanup

for ns in "${NS_LIST[@]}"; do
    ip netns add "$ns"
    ip netns exec "$ns" ip link set lo up
done

# veth WAN <-> FW
ip link add veth-wan-ext type veth peer name wan0
ip link set veth-wan-ext netns lab-wan
ip link set wan0 netns lab-fw

# veth LAN <-> FW
ip link add veth-lan-int type veth peer name lan0
ip link set veth-lan-int netns lab-lan
ip link set lan0 netns lab-fw

# veth MGMT <-> FW
ip link add veth-mgmt-adm type veth peer name mgmt0
ip link set veth-mgmt-adm netns lab-mgmt
ip link set mgmt0 netns lab-fw

# По умолчанию внутри lab-fw включён Boot Lockdown (ip_forward = 0)
ip netns exec lab-fw sysctl -qw net.ipv4.ip_forward=0
ip netns exec lab-fw sysctl -qw net.ipv6.conf.all.forwarding=0

# Поднимаем внешние концы (адреса в lab-fw выставит сам RtNetlinkClient!)
ip netns exec lab-wan ip link set veth-wan-ext up
ip netns exec lab-wan ip addr add 198.51.100.100/24 dev veth-wan-ext
ip netns exec lab-wan ip addr add 2001:db8:100::100/64 dev veth-wan-ext nodad
ip netns exec lab-wan ip route add default via 198.51.100.2
ip netns exec lab-wan ip -6 route add default via 2001:db8:100::2

ip netns exec lab-lan ip link set veth-lan-int up
ip netns exec lab-lan ip addr add 10.0.0.10/24 dev veth-lan-int
ip netns exec lab-lan ip addr add 2001:db8:200::10/64 dev veth-lan-int nodad
ip netns exec lab-lan ip route add default via 10.0.0.1
ip netns exec lab-lan ip -6 route add default via 2001:db8:200::1

ip netns exec lab-mgmt ip link set veth-mgmt-adm up
ip netns exec lab-mgmt ip addr add 10.99.0.10/24 dev veth-mgmt-adm
ip netns exec lab-mgmt ip route add default via 10.99.0.1

ip netns exec lab-fw ip link set wan0 up
ip netns exec lab-fw ip link set lan0 up
ip netns exec lab-fw ip link set mgmt0 up

disable_offload lab-wan veth-wan-ext
disable_offload lab-fw wan0
disable_offload lab-lan veth-lan-int
disable_offload lab-fw lan0
disable_offload lab-mgmt veth-mgmt-adm
disable_offload lab-fw mgmt0

echo "P0 lab netns topology is UP (Boot Lockdown: lab-fw ip_forward=0)."
