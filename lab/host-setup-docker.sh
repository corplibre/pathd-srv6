#!/bin/bash
# トラフィック端点 h1/h2 (docker compose 版)
set -x
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq iproute2 procps iputils-ping tcpdump > /tmp/apt.log 2>&1
sysctl -w net.ipv6.conf.all.seg6_enabled=1
sysctl -w net.ipv6.conf.eth0.seg6_enabled=1
ip -6 route add 5f00::/16 dev eth0 || true
echo "SETUP_DONE host"
sleep infinity
