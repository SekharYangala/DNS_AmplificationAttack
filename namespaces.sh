#!/bin/bash

set -e

echo "=================================="
echo " DNS Amplification Network Setup"
echo "=================================="

# Check whether all namespaces exist
if ip netns list | grep -q "^attacker " &&
   ip netns list | grep -q "^reflector " &&
   ip netns list | grep -q "^victim "; then

    echo "[INFO] All namespaces already exist."
    echo "[INFO] No changes made."
    exit 0
fi

echo "[INFO] Creating network namespaces..."

# Remove partially existing namespaces
sudo ip netns del attacker 2>/dev/null || true
sudo ip netns del reflector 2>/dev/null || true
sudo ip netns del victim 2>/dev/null || true

# Remove leftover root interfaces from an incomplete setup
sudo ip link del a0 2>/dev/null || true
sudo ip link del r1 2>/dev/null || true

# Create namespaces
sudo ip netns add attacker
sudo ip netns add reflector
sudo ip netns add victim

echo "[OK] Namespaces created."

# Create virtual Ethernet pairs
sudo ip link add a0 type veth peer name r0
sudo ip link add r1 type veth peer name v0

# Move interfaces into namespaces
sudo ip link set a0 netns attacker
sudo ip link set r0 netns reflector

sudo ip link set r1 netns reflector
sudo ip link set v0 netns victim

echo "[OK] Virtual Ethernet pairs created."

# Assign IP addresses
sudo ip -n attacker addr add 10.0.1.2/24 dev a0

sudo ip -n reflector addr add 10.0.1.1/24 dev r0
sudo ip -n reflector addr add 10.0.2.1/24 dev r1

sudo ip -n victim addr add 10.0.2.2/24 dev v0

echo "[OK] IP addresses assigned."

# Enable loopback interfaces
sudo ip -n attacker link set lo up
sudo ip -n reflector link set lo up
sudo ip -n victim link set lo up

# Enable virtual Ethernet interfaces
sudo ip -n attacker link set a0 up

sudo ip -n reflector link set r0 up
sudo ip -n reflector link set r1 up

sudo ip -n victim link set v0 up

echo "[OK] Interfaces enabled."

# Configure routes
sudo ip netns exec attacker ip route add default via 10.0.1.1

sudo ip netns exec victim ip route add default via 10.0.2.1

# Enable IPv4 forwarding in reflector
sudo ip netns exec reflector sysctl -w net.ipv4.ip_forward=1

echo "[OK] Routing and forwarding configured."

echo
echo "=================================="
echo " Network Setup Completed!"
echo "=================================="

echo
echo "Available namespaces:"
sudo ip netns list

echo
echo "Interface configuration:"
sudo ip netns exec attacker ip -br addr
sudo ip netns exec reflector ip -br addr
sudo ip netns exec victim ip -br addr

echo
echo "Test connectivity:"
sudo ip netns exec attacker ping -c 2 10.0.1.1
sudo ip netns exec victim ping -c 2 10.0.2.1

echo
echo "=================================="
echo " Setup Successful!"
echo "=================================="
