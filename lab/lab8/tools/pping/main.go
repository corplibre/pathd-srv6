// pping is a minimal timestamped ICMPv6 echo tool for the lab's
// tool-less host containers (debian:bookworm without iputils).
// It prints one line per probe: send timestamp (epoch seconds),
// sequence, and either the round-trip time or TIMEOUT, so lab
// scripts can measure forwarding loss windows during failover
// experiments.
//
// Usage: pping <target> [interval-ms] [count]
package main

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv6"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: pping <target> [interval-ms] [count]")
		os.Exit(1)
	}
	target := os.Args[1]
	interval := 200 * time.Millisecond
	if len(os.Args) > 2 {
		if ms, err := strconv.Atoi(os.Args[2]); err == nil {
			interval = time.Duration(ms) * time.Millisecond
		}
	}
	count := 0 // infinite
	if len(os.Args) > 3 {
		count, _ = strconv.Atoi(os.Args[3])
	}
	dst, err := net.ResolveIPAddr("ip6", target)
	if err != nil {
		fmt.Fprintln(os.Stderr, "resolve:", err)
		os.Exit(1)
	}
	conn, err := icmp.ListenPacket("ip6:ipv6-icmp", "::")
	if err != nil {
		fmt.Fprintln(os.Stderr, "listen:", err)
		os.Exit(1)
	}
	defer conn.Close()
	id := os.Getpid() & 0xffff
	replies := make(chan struct {
		seq int
		rtt time.Duration
	}, 64)
	go func() {
		buf := make([]byte, 1500)
		for {
			n, _, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			msg, err := icmp.ParseMessage(ipv6.ICMPTypeEchoReply.Protocol(), buf[:n])
			if err != nil || msg.Type != ipv6.ICMPTypeEchoReply {
				continue
			}
			body, ok := msg.Body.(*icmp.Echo)
			if !ok || body.ID != id {
				continue
			}
			var sent time.Time
			if len(body.Data) == 8 {
				sent = time.Unix(0, int64(uint64(body.Data[0])|uint64(body.Data[1])<<8|uint64(body.Data[2])<<16|uint64(body.Data[3])<<24|uint64(body.Data[4])<<32|uint64(body.Data[5])<<40|uint64(body.Data[6])<<48|uint64(body.Data[7])<<56))
			}
			replies <- struct {
				seq int
				rtt time.Duration
			}{body.Seq, time.Since(sent)}
		}
	}()
	pending := map[int]time.Time{}
	seq := 0
	tick := time.NewTicker(interval)
	defer tick.Stop()
	deadline := time.NewTimer(0)
	if count > 0 {
		deadline = time.NewTimer(time.Duration(count)*interval + 3*time.Second)
	}
	for {
		select {
		case <-tick.C:
			if count > 0 && seq >= count {
				continue
			}
			seq++
			now := time.Now()
			data := make([]byte, 8)
			ns := uint64(now.UnixNano())
			for i := 0; i < 8; i++ {
				data[i] = byte(ns >> (8 * i))
			}
			msg := icmp.Message{
				Type: ipv6.ICMPTypeEchoRequest, Code: 0,
				Body: &icmp.Echo{ID: id, Seq: seq, Data: data},
			}
			raw, err := msg.Marshal(nil)
			if err != nil {
				continue
			}
			if _, err := conn.WriteTo(raw, dst); err != nil {
				fmt.Printf("%.3f seq=%d SENDERR %v\n", float64(now.UnixMilli())/1000.0, seq, err)
				continue
			}
			pending[seq] = now
		case r := <-replies:
			if sent, ok := pending[r.seq]; ok {
				fmt.Printf("%.3f seq=%d rtt=%.3fms\n", float64(sent.UnixMilli())/1000.0, r.seq, float64(r.rtt.Microseconds())/1000.0)
				delete(pending, r.seq)
			}
		case <-time.After(interval):
			now := time.Now()
			for s, sent := range pending {
				if now.Sub(sent) > 2*time.Second {
					fmt.Printf("%.3f seq=%d TIMEOUT\n", float64(sent.UnixMilli())/1000.0, s)
					delete(pending, s)
				}
			}
		case <-deadline.C:
			for s, sent := range pending {
				fmt.Printf("%.3f seq=%d TIMEOUT\n", float64(sent.UnixMilli())/1000.0, s)
			}
			return
		}
	}
}
