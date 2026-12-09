#!/bin/sh
# m5-scenario.sh — M5 一巡＋障害ケースの通しシナリオ（lab7 拡張）
#
# 前提: このスクリプトは Mac 上の作業ディレクトリ（~/pathd-srv6-lab7）で
# 実行する。docker context は colima-pcep。デーモンバイナリは
# ./pathd-srv6d（linux/arm64）にビルド済みのこと。
#
# 流れ:
#   S0 足場起動＋デーモン起動（-state-timeout 45、検証用に短縮）
#   S1 登録（v1: r2->r4->r6、VRF スコープ vrfA/color 100）
#   S2 更新（v2: r3->r5->r6、PCUpdate）
#   S3 短時間の PCE 停止（45 秒未満）→ 転送維持＋復帰後の再同期で再登録
#   S4 長時間の PCE 停止（State Timeout 満了）→ 台帳・カーネルから削除
#   S5 デーモン再起動 → 起動時突合で孤児掃除、三者の一致を確認
#   S6 （S5 の結果次第）Pola が旧 PLSP-ID を保持している場合に
#      v2 再投入で PCUpdate を誘発し、PCErr 19/3 への Pola の反応を実測
#   S7 後片付け（デーモンログ・Pola ログの回収、compose down）
#
# 判定は PASS/FAIL 行として標準出力（= capture/m5-scenario.log）へ残す。
# 失敗しても可能な限り続行する（実測が目的のため）。

set -u
cd "$(dirname "$0")"

POLA=pcep7-pola
R1=pcep7-r1
HA=pcep7-ha
CAPDIR=./capture
STATE_TIMEOUT=45

say() { echo ""; echo "===== $* ====="; }
note() { echo "[m5] $*"; }
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; }

# check_grep <説明> <パターン> <コマンド...>
check_grep() {
    desc=$1; pat=$2; shift 2
    if "$@" 2>/dev/null | grep -q "$pat"; then pass "$desc"; else fail "$desc"; fi
}

check_no_grep() {
    desc=$1; pat=$2; shift 2
    if "$@" 2>/dev/null | grep -q "$pat"; then fail "$desc"; else pass "$desc"; fi
}

pola_list() { docker exec $POLA pola sr-policy list 2>&1; }
pola_session_sync() { docker exec $POLA pola session 2>/dev/null | grep -qi "finished"; }

wait_sync() {
    # 状態同期の完了を最大 $1 秒待つ
    limit=${1:-60}; i=0
    while [ $i -lt $limit ]; do
        if pola_session_sync; then return 0; fi
        sleep 2; i=$((i+2))
    done
    return 1
}

wait_setup() {
    limit=120; i=0
    while [ $i -lt $limit ]; do
        n=0
        for c in pcep7-pola pcep7-r1 pcep7-r2 pcep7-r3 pcep7-r4 pcep7-r5 pcep7-r6 pcep7-h2 pcep7-ha pcep7-hb; do
            if docker logs $c 2>&1 | grep -q "SETUP_DONE"; then n=$((n+1)); fi
        done
        # pola コンテナには SETUP_DONE が無いので 9 本 + pola 起動で判定
        if [ $n -ge 9 ] && docker exec $POLA pola session > /dev/null 2>&1; then return 0; fi
        sleep 3; i=$((i+3))
    done
    return 1
}

ping_a() { docker exec $HA ping -6 -c 3 -W 2 fd00:100::12 2>&1 | tail -2; }

# capture_start <コンテナ> <ファイル名> / capture_stop <コンテナ>
capture_start() {
    docker exec -d "$1" sh -c "tcpdump -i any -w /capture/$2 ip6 > /dev/null 2>&1"
    sleep 1
}
capture_stop() {
    docker exec "$1" pkill tcpdump 2>/dev/null
    sleep 1
}
segleft_count() { docker exec "$1" sh -c "tcpdump -r /capture/$2 -vv 2>/dev/null | grep -c segleft" ; }

r1_oif() {
    docker exec $R1 sh -c "ip -6 -o addr show | awk '\$4 ~ /^fd00:100::1\// {print \$2; exit}'"
}

start_daemon() {
    OIF=$(r1_oif)
    note "r1 underlay dev = $OIF"
    docker exec -d $R1 sh -c "exec /usr/local/bin/pathd-srv6d \
        -pce '[fd00:100::254]:4189' -local '[fd00:100::1]:0' \
        -keepalive 10 -locators '5f00:1:1::/48' -oif $OIF \
        -steering-file /steering.txt -state-timeout $STATE_TIMEOUT \
        >> /tmp/daemon.log 2>&1"
}

say "S0: 足場起動"
docker compose up -d
if wait_setup; then pass "全ノードのセットアップ完了"; else fail "セットアップ待ちタイムアウト"; fi
docker cp ./pathd-srv6d $R1:/usr/local/bin/pathd-srv6d
docker cp ./steering.txt $R1:/steering.txt
start_daemon
if wait_sync 60; then pass "PCEP セッション確立＋状態同期完了"; else fail "状態同期が完了しない"; fi
docker exec $POLA pola session

say "S1: 登録（v1 = r2 -> r4 -> r6、color 100、vrfA スコープ）"
docker exec $POLA pola sr-policy add -f /pola/policy-r1.yaml --no-sid-validate
sleep 3
pola_list
check_grep "Pola 一覧に PlspID 1 / State up" "PlspID: 1" pola_list
check_grep "r1 に VRF ルール（iif vrfA -> table 10001）" "iif vrfA lookup 10001" docker exec $R1 ip -6 rule show
check_grep "table 10001 に v1 の encap ルート" "5f00:1:2:1::" docker exec $R1 ip -6 route show table 10001
capture_start pcep7-r2 m5-s1-r2.pcap
ping_a
capture_stop pcep7-r2
n=$(segleft_count pcep7-r2 m5-s1-r2.pcap)
if [ "$n" -gt 0 ]; then pass "r2 で SRH 処理を確認（segleft 出現 $n 行）"; else fail "r2 で SRH が見えない"; fi

say "S2: 更新（v2 = r3 -> r5 -> r6、PCUpdate）"
docker exec $POLA pola sr-policy add -f /pola/policy-r1-v2.yaml --no-sid-validate
sleep 3
pola_list
check_grep "table 10001 が v2 の先頭セグメントへ差し替わり" "5f00:1:3:1::" docker exec $R1 ip -6 route show table 10001
check_no_grep "table 10001 から v1 のセグメントが消滅" "5f00:1:2:1::" docker exec $R1 ip -6 route show table 10001
ping_a

say "S3: 短時間の PCE 停止（State Timeout ${STATE_TIMEOUT}s 未満）"
docker stop $POLA > /dev/null
sleep 3
check_grep "PCE 停止中も table 10001 のルートは残存" "encap seg6" docker exec $R1 ip -6 route show table 10001
capture_start pcep7-r3 m5-s3-r3.pcap
ping_a
capture_stop pcep7-r3
n=$(segleft_count pcep7-r3 m5-s3-r3.pcap)
if [ "$n" -gt 0 ]; then pass "PCE 停止中も迂回路で転送（r3 で segleft 出現 $n 行）"; else fail "PCE 停止中に SRH 転送が見えない"; fi
docker start $POLA > /dev/null
if wait_sync 90; then pass "PCE 復帰後の再接続＋状態再同期"; else fail "復帰後の再同期が完了しない"; fi
pola_list
check_grep "保持中ポリシーが再登録され State up" "PlspID: 1" pola_list
check_grep "再登録されたセグメントは v2 のまま" "5f00:1:3:1::" pola_list

say "S4: 長時間の PCE 停止（State Timeout 満了）"
docker stop $POLA > /dev/null
T0=$(date +%s)
sleep 15
check_grep "満了前（+15s）はルート残存" "encap seg6" docker exec $R1 ip -6 route show table 10001
while [ $(( $(date +%s) - T0 )) -lt 65 ]; do sleep 5; done
note "PCE 停止から $(( $(date +%s) - T0 )) 秒経過（timeout ${STATE_TIMEOUT}s）"
check_no_grep "満了後は table 10001 が空" "encap seg6" docker exec $R1 ip -6 route show table 10001
check_no_grep "満了後は VRF ルールも消滅" "lookup 10001" docker exec $R1 ip -6 rule show
docker exec $R1 tail -5 /tmp/daemon.log
capture_start $R1 m5-s4-r1.pcap
ping_a
capture_stop $R1
n=$(segleft_count $R1 m5-s4-r1.pcap)
if [ "$n" -eq 0 ]; then pass "満了後の ping は素通り（SRH なし）で到達"; else fail "満了後も SRH が残っている（$n 行）"; fi
docker start $POLA > /dev/null
if wait_sync 90; then pass "満了後の再同期（空の台帳）"; else fail "満了後の再同期が完了しない"; fi
pola_list
check_grep "Pola 一覧は空（再登録なし）" "No SR Policies" pola_list

say "S5: デーモン再起動と三者の一致"
docker exec $POLA pola sr-policy add -f /pola/policy-r1.yaml --no-sid-validate
sleep 3
pola_list
check_grep "再登録で PlspID 2（使い回しなし）" "PlspID: 2" pola_list
check_grep "table 10002 に encap ルート" "encap seg6" docker exec $R1 ip -6 route show table 10002
check_grep "VRF ルールは table 10002 を指す" "iif vrfA lookup 10002" docker exec $R1 ip -6 rule show
note "デーモンを SIGTERM で停止（Close 送出）して再起動する"
docker exec $R1 pkill -x pathd-srv6d
sleep 3
start_daemon
sleep 2
docker exec $R1 grep "startup reconciliation" /tmp/daemon.log | tail -1
check_no_grep "再起動の突合で table 10002 の孤児ルートを掃除" "encap seg6" docker exec $R1 ip -6 route show table 10002
check_no_grep "再起動の突合で table 10002 向きルールを掃除" "lookup 10002" docker exec $R1 ip -6 rule show
if wait_sync 90; then pass "再起動後の再接続＋状態再同期"; else fail "再起動後の再同期が完了しない"; fi
pola_list
if pola_list | grep -q "PlspID: 2"; then
    echo "M5-S6-ARMED: Pola はセッション断後も PlspID 2 を保持している"
else
    echo "M5-S6-SKIP: Pola はセッション断で PlspID 2 を破棄した（一覧に無い）"
fi

say "S6: PCErr への Pola の反応（S5 で保持されていた場合のみ）"
if pola_list | grep -q "PlspID: 2"; then
    capture_start $R1 m5-s6-pcep.pcap
    docker exec $POLA pola sr-policy add -f /pola/policy-r1-v2.yaml --no-sid-validate
    echo "pola sr-policy add の終了コード: $?"
    sleep 3
    capture_stop $R1
    docker exec $R1 grep "PCErr" /tmp/daemon.log | tail -3
    docker exec $POLA sh -c "cat /var/log/pola/polad.log" | grep -i "pcerr\|error" | tail -5
    docker exec $POLA pola session
    pola_list
else
    note "S5 で Pola がポリシーを保持しなかったため、実 Pola に対する PCErr 誘発は不可。ワイヤレベルの検証は fakepce で実施済み（capture/m5-fakepce.log）"
fi

say "S7: 証跡回収と後片付け"
docker cp $R1:/tmp/daemon.log $CAPDIR/m5-daemon.log 2>/dev/null
docker exec $POLA sh -c "cat /var/log/pola/polad.log" > $CAPDIR/m5-polad.log 2>/dev/null
ls -la $CAPDIR
docker compose down
note "シナリオ終了"
