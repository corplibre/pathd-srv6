#!/bin/bash
# SR ノード起動前セットアップ → 実効 frr.conf 生成 → FRR 起動
# 使い方: node-entry.sh <node番号 1..3>
# bgpls 段の node-entry.sh を土台に、M6 用の差分を加えたもの:
# - リンク用インタフェースに IS-IS hello-interval 1 / hello-multiplier 3
#   （障害検出時間を実測可能な桁まで短くする）
# - ホスト収容インタフェース (fd00:201::/64) は isis passive にする
# リンク用インタフェースの特定はアドレスで行う（eth の番号は Docker の
# 割当順に依存するため）。
set -x
N="$1"

ip addr add "fd00:255::${N}/128" dev lo || true
ip link add sr0 type dummy 2>/dev/null || true
ip link set sr0 up || true

sysctl -w net.ipv6.conf.all.forwarding=1 || true
for f in /proc/sys/net/ipv6/conf/*/seg6_enabled; do echo 1 > "$f" 2>/dev/null || true; done
sysctl -w net.ipv6.conf.all.seg6_enabled=1 || true

cp /nodes/frr.conf /etc/frr/frr.conf
for IFACE in $(ls /sys/class/net | grep -v '^lo$'); do
  ADDR=$(ip -6 -o addr show dev "$IFACE" scope global | awk '{print $4}' | head -1)
  case "$ADDR" in
    fd00:12::*|fd00:23::*|fd00:13::*)
      {
        echo "!"
        echo "interface $IFACE"
        echo " ip router isis BGPLS"
        echo " ipv6 router isis BGPLS"
        echo " isis network point-to-point"
        echo " isis hello-interval 1"
        echo " isis hello-multiplier 3"
        echo " link-params"
        echo " exit-link-params"
      } >> /etc/frr/frr.conf
      ;;
    fd00:201::*)
      {
        echo "!"
        echo "interface $IFACE"
        echo " ipv6 router isis BGPLS"
        echo " isis passive"
      } >> /etc/frr/frr.conf
      ;;
  esac
done
echo "!" >> /etc/frr/frr.conf

# FRR イメージの起動スクリプトへ委譲（10.7.1 実測: /usr/lib/frr/docker-start）
for s in /usr/lib/frr/docker-start /usr/lib/frr/start.sh /usr/lib/frr/docker-start.sh; do
  if [ -x "$s" ]; then exec "$s"; fi
done
# フォールバック: frrinit で直接起動して待機
/usr/lib/frr/frrinit.sh start || /usr/libexec/frr/frrinit.sh start || true
sleep infinity
