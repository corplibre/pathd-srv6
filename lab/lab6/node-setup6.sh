#!/bin/bash
# SR ノード (M3 6ノード lab) セットアップ: パッケージ導入、seg6 有効化、
# locator の local 経路、全ノード End SID 宛の静的ネイバ登録まで行い待機する。
# 試行の node-setup-docker.sh との違い: OpenPCC の clone/build はしない
# （対象は自前デーモンだけ）、静的ネイバを持つ（試行 T3 の教訓）。
# 使い方: node-setup6.sh <node名> <locator prefix> <node番号 1-6>
set -x
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq iproute2 procps iputils-ping tcpdump > /tmp/apt.log 2>&1
tail -2 /tmp/apt.log

sysctl -w net.ipv6.conf.all.forwarding=1
sysctl -w net.ipv6.conf.all.seg6_enabled=1
sysctl -w net.ipv6.conf.default.seg6_enabled=1
sysctl -w net.ipv6.conf.eth0.seg6_enabled=1
sysctl -w net.ipv6.conf.lo.seg6_enabled=1

ip -6 route add 5f00::/16 dev eth0 || true
ip -6 route add local "$2" dev lo || true

# End SID は lo 上の local 経路で受けるため eth0 では ND に答えない。
# 全ノード分（自分以外）の End SID 宛に静的ネイバを配る。
for n in 1 2 3 4 5 6; do
  if [ "$n" != "$3" ]; then
    ip -6 neigh add "5f00:1:${n}:1::" lladdr "02:00:00:00:00:0${n}" dev eth0 || true
  fi
done

echo "SETUP_DONE $1"
sleep infinity
