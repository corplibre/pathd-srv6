#!/bin/bash
# トラフィック端点 h1/h2 (M3 6ノード lab)
# h1 は h2 宛トラフィックを必ずヘッドエンド r1 経由にする
# （fd00:100::12/128 via fd00:100::1）。これで h1→h2 の疎通が
# 「r1 にステアリング経路があるか」に一致する。
# 使い方: host-setup6.sh <h1|h2>
set -x
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq iproute2 procps iputils-ping tcpdump > /tmp/apt.log 2>&1
sysctl -w net.ipv6.conf.all.seg6_enabled=1
sysctl -w net.ipv6.conf.eth0.seg6_enabled=1
ip -6 route add 5f00::/16 dev eth0 || true
if [ "$1" = "h1" ]; then
  ip -6 route add fd00:100::12/128 via fd00:100::1 dev eth0 || true
fi
echo "SETUP_DONE $1"
sleep infinity
