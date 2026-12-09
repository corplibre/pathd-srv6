#!/bin/bash
# トラフィック端点 h1 (M6 lab8)
# debian:bookworm には iproute2 / iputils が無いため、lab7 と同じく
# 起動時に apt で入れる（lab の bridge は外向き NAT が効く）。
# アドレス fd00:201::11 は compose の ipv6_address が付与する。
# ここでは既定経路（r1 経由）だけを足す。
set -x
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq iproute2 procps iputils-ping tcpdump > /tmp/apt.log 2>&1
tail -2 /tmp/apt.log

ip -6 route replace default via fd00:201::1 dev eth0 || true

echo "SETUP_DONE h1"
sleep infinity
