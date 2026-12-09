#!/bin/bash
# トラフィック端点 (M4 lab)
# 使い方: host-setup7.sh <h2|ha|hb>
#   h2: ポリシーの endpoint (fd00:100::12)。テナント網への戻り経路を持つ
#   ha: テナントA のホスト (fd00:200::11)。宛先 fd00:100::/64 は r1 経由
#   hb: テナントB のホスト (fd00:300::11)。宛先 fd00:100::/64 は r1 経由
set -x
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq iproute2 procps iputils-ping tcpdump > /tmp/apt.log 2>&1
tail -2 /tmp/apt.log

sysctl -w net.ipv6.conf.all.seg6_enabled=1
sysctl -w net.ipv6.conf.eth0.seg6_enabled=1

case "$1" in
  h2)
    ip -6 route add fd00:200::/64 via fd00:100::1 dev eth0 || true
    ip -6 route add fd00:300::/64 via fd00:100::1 dev eth0 || true
    ;;
  ha)
    ip -6 route add fd00:100::/64 via fd00:200::1 dev eth0 || true
    ;;
  hb)
    ip -6 route add fd00:100::/64 via fd00:300::1 dev eth0 || true
    ;;
esac

echo "SETUP_DONE $1"
sleep infinity
