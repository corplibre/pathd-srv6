#!/bin/bash
# SR ノード (M4 lab) セットアップ。
# 使い方: node-setup7.sh <sr|headend> <locator prefix> <node番号> <underlay addr>
#
# sr: lab6 と同じ SR ノード（locator の local 経路、End SID 宛の静的ネイバ）。
# headend (r1): それに加えてテナント側インタフェースを VRF に収容する:
#   - fd00:200::1 のデバイス -> vrfA (table 1101)
#   - fd00:300::1 のデバイス -> vrfB (table 1102)
#   各 VRF テーブルには「非ステアリング時の通常経路」として
#   アンダーレイ宛 fd00:100::/64 を入れる。グローバル側には
#   戻り経路として fd00:200::/64 dev vrfA / fd00:300::/64 dev vrfB を入れる。
# インタフェース名は docker の割当順に依存しないようアドレスから引く。
set -x
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq iproute2 procps iputils-ping tcpdump > /tmp/apt.log 2>&1
tail -2 /tmp/apt.log

ROLE="$1"; LOCATOR="$2"; NUM="$3"; UADDR="$4"

dev_for() { # dev_for <addr> -> インタフェース名
  ip -6 -o addr show | awk -v a="$1" '$4 ~ "^" a "/" {print $2; exit}'
}
UDEV="$(dev_for "$UADDR")"
echo "underlay dev: $UDEV"

sysctl -w net.ipv6.conf.all.forwarding=1
sysctl -w net.ipv6.conf.all.seg6_enabled=1
sysctl -w net.ipv6.conf.default.seg6_enabled=1
for d in $(ls /sys/class/net); do
  sysctl -w "net.ipv6.conf.${d}.seg6_enabled=1" 2>/dev/null || true
done

ip -6 route add 5f00::/16 dev "$UDEV" || true
ip -6 route add local "$LOCATOR" dev lo || true

# End SID は lo 上の local 経路で受けるため ND に答えない（試行 T3 の教訓）。
for n in 1 2 3 4 5 6; do
  if [ "$n" != "$NUM" ]; then
    ip -6 neigh add "5f00:1:${n}:1::" lladdr "02:00:00:00:00:0${n}" dev "$UDEV" || true
  fi
done

if [ "$ROLE" = "headend" ]; then
  ADEV="$(dev_for fd00:200::1)"
  BDEV="$(dev_for fd00:300::1)"
  echo "tenant devs: A=$ADEV B=$BDEV"

  ip link add vrfA type vrf table 1101
  ip link set vrfA up
  ip link set dev "$ADEV" master vrfA

  ip link add vrfB type vrf table 1102
  ip link set vrfB up
  ip link set dev "$BDEV" master vrfB

  # スレーブ化すると既存のグローバル IPv6 アドレスが消える（このカーネルで
  # 実測。手順は「先にスレーブ化、後からアドレス付与」が正順）。
  # docker が付けたテナントアドレスを付け直すと、接続経路は VRF テーブルに入る。
  ip -6 addr add fd00:200::1/64 dev "$ADEV" nodad
  ip -6 addr add fd00:300::1/64 dev "$BDEV" nodad

  # VRF テーブルの通常経路（ポリシーが効かない宛先・テナントB の経路）
  ip -6 route add fd00:100::/64 dev "$UDEV" table 1101
  ip -6 route add fd00:100::/64 dev "$UDEV" table 1102

  # 戻り経路（グローバル -> VRF デバイス経由でテナントへ）
  ip -6 route add fd00:200::/64 dev vrfA
  ip -6 route add fd00:300::/64 dev vrfB
fi

echo "SETUP_DONE $ROLE $NUM"
sleep infinity
