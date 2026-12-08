// Command pathd-srv6d is the entry point of the pathd-srv6 PCC daemon.
//
// M1: the daemon holds a PCEP session with a Stateful PCE (Pola) —
// OPEN negotiation with PST=3 + SRv6 capability advertisement, RFC
// 8231 state synchronization, keepalives, and reconnect with
// close-wait. It holds no policies yet; policy handling lands in M2.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"pathd-srv6/internal/pcep"
)

// version is a placeholder until the release process is decided
// (daemon name and publication form are pending a user decision).
const version = "0.0.0-m1"

func main() {
	var (
		pceAddr   = flag.String("pce", "127.0.0.1:4189", "PCE address (host:port)")
		localAddr = flag.String("local", "", "local source address to bind (host:port, port may be 0)")
		sessionID = flag.Uint("session-id", 1, "PCEP session ID for our OPEN")
		keepalive = flag.Uint("keepalive", 30, "keepalive interval in seconds")
		deadTimer = flag.Uint("deadtimer", 120, "dead timer in seconds")
		showVer   = flag.Bool("version", false, "print version and exit")
	)
	flag.Parse()

	if *showVer {
		fmt.Printf("pathd-srv6d %s\n", version)
		return
	}

	if *sessionID > 255 || *keepalive > 255 || *deadTimer > 255 {
		fmt.Fprintln(os.Stderr, "session-id, keepalive and deadtimer must fit in 8 bits")
		os.Exit(2)
	}

	slog.Info("pathd-srv6d starting", "version", version, "pce", *pceAddr)

	client := pcep.NewClient(pcep.Config{
		PCEAddr:   *pceAddr,
		LocalAddr: *localAddr,
		SessionID: uint8(*sessionID),
		Keepalive: uint8(*keepalive),
		DeadTimer: uint8(*deadTimer),
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := client.Run(ctx); err != nil {
		slog.Error("pcep client stopped", "err", err)
		os.Exit(1)
	}
}
