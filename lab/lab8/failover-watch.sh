#!/bin/bash
# M6 Phase 2 watcher: polls control-plane state every 2s, logs changes with timestamps.
# Runs inside the Lima VM as root. Output: /tmp/watch.log
LOG=/tmp/watch.log
: > $LOG
prev=""
for i in $(seq 1 75); do
  ts=$(date +%s.%N)
  isis=$(docker exec pcep8-r1 vtysh -c "show isis neighbor" 2>/dev/null | grep -c "Up")
  links=$(docker exec pcep8-gobgp /usr/local/bin/lsprobe 2>/dev/null | grep -c "^LINK")
  links13=$(docker exec pcep8-gobgp /usr/local/bin/lsprobe 2>/dev/null | grep -c "fd00:13::")
  upd=$(docker exec pcep8-r1 grep -c "policy updated" /tmp/daemon.log 2>/dev/null)
  crt=$(docker exec pcep8-r1 grep -c "policy created" /tmp/daemon.log 2>/dev/null)
  seg=$(docker exec pcep8-pola pola sr-policy list 2>/dev/null | grep "SegmentList:" | head -1 | sed "s/^ *//")
  cur="isis_up=$isis links=$links links13=$links13 created=$crt updated=$upd seg=[$seg]"
  if [ "$cur" != "$prev" ]; then
    echo "$ts $cur" >> $LOG
    prev="$cur"
  fi
  sleep 2
done
echo "$(date +%s.%N) WATCH-END" >> $LOG
