#!/usr/bin/env bash
set -euo pipefail

ACTION="${1:-up}"

NS_LIST=(lab-p2-fw lab-p2-br1 lab-p2-br2 lab-p2-ta lab-p2-tb lab-p2-wan)

cleanup() {
    for ns in "${NS_LIST[@]}"; do
        ip netns del "$ns" 2>/dev/null || true
    done
    for l in p2-br1-ext p2-br2-ext p2-ta-ext p2-tb-ext p2-wan-ext; do
        ip link del "$l" 2>/dev/null || true
    done
}

if [[ "$ACTION" == "down" ]]; then
    cleanup
    echo "P2 lab netns torn down cleanly."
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

# Bridge slave ports (brp0, brp1)
ip link add p2-br1-ext type veth peer name brp0
ip link set p2-br1-ext netns lab-p2-br1
ip link set brp0 netns lab-p2-fw

ip link add p2-br2-ext type veth peer name brp1
ip link set p2-br2-ext netns lab-p2-br2
ip link set brp1 netns lab-p2-fw

# Multi-Tenant VRF-Lite overlapping 10.0.0.0/24 ports (ta0, tb0)
ip link add p2-ta-ext type veth peer name ta0
ip link set p2-ta-ext netns lab-p2-ta
ip link set ta0 netns lab-p2-fw

ip link add p2-tb-ext type veth peer name tb0
ip link set p2-tb-ext netns lab-p2-tb
ip link set tb0 netns lab-p2-fw

# WAN port for XDP / TC EDT / TC RTT pref 250 testing
ip link add p2-wan-ext type veth peer name wan0
ip link set p2-wan-ext netns lab-p2-wan
ip link set wan0 netns lab-p2-fw

# Ensure br_netfilter is disabled inside lab-p2-fw if loaded
for key in net.bridge.bridge-nf-call-iptables net.bridge.bridge-nf-call-ip6tables net.bridge.bridge-nf-call-arptables; do
    ip netns exec lab-p2-fw sysctl -qw "${key}=0" 2>/dev/null || true
done

# Peer addressing (notice identical overlapping 10.0.0.10/24 in Tenant A and Tenant B!)
ip netns exec lab-p2-br1 ip link set p2-br1-ext up
ip netns exec lab-p2-br2 ip link set p2-br2-ext up

ip netns exec lab-p2-ta ip link set p2-ta-ext up
ip netns exec lab-p2-ta ip addr add 10.0.0.10/24 dev p2-ta-ext
ip netns exec lab-p2-ta ip route add default via 10.0.0.1

ip netns exec lab-p2-tb ip link set p2-tb-ext up
ip netns exec lab-p2-tb ip addr add 10.0.0.10/24 dev p2-tb-ext
ip netns exec lab-p2-tb ip route add default via 10.0.0.1

ip netns exec lab-p2-wan ip link set p2-wan-ext up
ip netns exec lab-p2-wan ip addr add 198.51.100.1/24 dev p2-wan-ext
ip netns exec lab-p2-wan ip route add default via 198.51.100.2

for dev in brp0 brp1 ta0 tb0 wan0; do
    ip netns exec lab-p2-fw ip link set "$dev" up
done

echo "P2 Extensions lab netns topology is UP."
