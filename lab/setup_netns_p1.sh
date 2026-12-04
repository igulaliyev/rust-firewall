#!/usr/bin/env bash
set -euo pipefail

ACTION="${1:-up}"

NS_LIST=(lab-p1-wan1 lab-p1-wan2 lab-p1-fw lab-p1-lan lab-p1-mgmt lab-p1-tel)

cleanup() {
    for ns in "${NS_LIST[@]}"; do
        ip netns del "$ns" 2>/dev/null || true
    done
    for l in p1-wan1-ext p1-wan2-ext p1-lan-int p1-mgmt-adm p1-tel-ext p1-mir-dst; do
        ip link del "$l" 2>/dev/null || true
    done
}

if [[ "$ACTION" == "down" ]]; then
    cleanup
    echo "P1 lab netns torn down cleanly."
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

# WAN1, WAN2, LAN, MGMT, TELEMETRY, MIRROR veth pairs
ip link add p1-wan1-ext type veth peer name wan0
ip link set p1-wan1-ext netns lab-p1-wan1
ip link set wan0 netns lab-p1-fw

ip link add p1-wan2-ext type veth peer name wan1
ip link set p1-wan2-ext netns lab-p1-wan2
ip link set wan1 netns lab-p1-fw

ip link add p1-lan-int type veth peer name lan0
ip link set p1-lan-int netns lab-p1-lan
ip link set lan0 netns lab-p1-fw

ip link add p1-mgmt-adm type veth peer name mgmt0
ip link set p1-mgmt-adm netns lab-p1-mgmt
ip link set mgmt0 netns lab-p1-fw

ip link add p1-tel-ext type veth peer name tel0
ip link set p1-tel-ext netns lab-p1-tel
ip link set tel0 netns lab-p1-fw

ip link add p1-mir-dst type veth peer name mir0
ip link set p1-mir-dst netns lab-p1-tel
ip link set mir0 netns lab-p1-fw

# Dummy slaves for LACP bond + QinQ test inside lab-p1-fw
ip netns exec lab-p1-fw ip link add eths0 type dummy
ip netns exec lab-p1-fw ip link add eths1 type dummy
ip netns exec lab-p1-fw ip link set eths0 down
ip netns exec lab-p1-fw ip link set eths1 down

# Boot Lockdown default inside lab-p1-fw
ip netns exec lab-p1-fw sysctl -qw net.ipv4.ip_forward=0
ip netns exec lab-p1-fw sysctl -qw net.ipv6.conf.all.forwarding=0

# External peer addressing
ip netns exec lab-p1-wan1 ip link set p1-wan1-ext up
ip netns exec lab-p1-wan1 ip addr add 198.51.100.1/24 dev p1-wan1-ext
ip netns exec lab-p1-wan1 ip route add default via 198.51.100.2

ip netns exec lab-p1-wan2 ip link set p1-wan2-ext up
ip netns exec lab-p1-wan2 ip addr add 203.0.113.1/24 dev p1-wan2-ext
ip netns exec lab-p1-wan2 ip route add default via 203.0.113.2

ip netns exec lab-p1-lan ip link set p1-lan-int up
ip netns exec lab-p1-lan ip addr add 10.10.0.10/24 dev p1-lan-int
ip netns exec lab-p1-lan ip route add default via 10.10.0.1

ip netns exec lab-p1-mgmt ip link set p1-mgmt-adm up
ip netns exec lab-p1-mgmt ip addr add 10.99.0.10/24 dev p1-mgmt-adm

ip netns exec lab-p1-tel ip link set p1-tel-ext up
ip netns exec lab-p1-tel ip addr add 10.251.0.10/24 dev p1-tel-ext
ip netns exec lab-p1-tel ip link set p1-mir-dst up

for dev in wan0 wan1 lan0 mgmt0 tel0 mir0; do
    ip netns exec lab-p1-fw ip link set "$dev" up
done

echo "P1 Enterprise lab netns topology is UP."
