#!/bin/bash
# SR ノード (docker compose 版) セットアップ: 必要パッケージ導入、seg6 有効化、
# OpenPCC (simple-pcc) の clone+build まで行い、最後は待機する。
# srv6-pcc の起動は exec で手動制御する（キャプチャとタイミングを合わせるため）。
# 使い方: node-setup-docker.sh <node名> <locator prefix>
set -x
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq iproute2 procps iputils-ping tcpdump git gcc make > /tmp/apt.log 2>&1
tail -2 /tmp/apt.log

sysctl -w net.ipv6.conf.all.forwarding=1
sysctl -w net.ipv6.conf.all.seg6_enabled=1
sysctl -w net.ipv6.conf.default.seg6_enabled=1
sysctl -w net.ipv6.conf.eth0.seg6_enabled=1
sysctl -w net.ipv6.conf.lo.seg6_enabled=1

ip -6 route add 5f00::/16 dev eth0 || true
ip -6 route add local "$2" dev lo || true

if [ ! -x /opt/openpcc/build/srv6-pcc ]; then
  git clone -b simple-pcc https://github.com/fukuda-lab/OpenPCC /opt/openpcc > /tmp/clone.log 2>&1
  (cd /opt/openpcc && make > /tmp/make.log 2>&1)
  echo "openpcc commit: $(cd /opt/openpcc && git rev-parse HEAD 2>/dev/null)"
  tail -5 /tmp/make.log
fi
ls -la /opt/openpcc/build/ || true
echo "SETUP_DONE $1"
sleep infinity
