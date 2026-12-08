// Command pathd-srv6d is the entry point of the pathd-srv6 PCC daemon.
//
// M2: the daemon holds a PCEP session with a Stateful PCE (Pola)
// and gives PCInitiate / PCUpdate substance: received SR Policies
// are recorded in the state ledger and answered with complete PCRpt
// reports (IPV6-LSP-IDENTIFIERS TLV + SR Policy association), so the
// PCE can register, update, and delete them. Kernel installation of
// the policies lands in M3; at M2 the ledger is the boundary.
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
	"pathd-srv6/internal/state"
)

// version is a placeholder until the release process is decided
// (daemon name and publication form are pending a user decision).
const version = "0.0.0-m2"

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

	ledger := state.NewLedger()
	handler := &pcep.PolicyHandler{Ledger: ledger}

	client := pcep.NewClient(pcep.Config{
		PCEAddr:   *pceAddr,
		LocalAddr: *localAddr,
		SessionID: uint8(*sessionID),
		Keepalive: uint8(*keepalive),
		DeadTimer: uint8(*deadTimer),
		Source:    pcep.LedgerSource{Ledger: ledger},
		Handler:   handler,
	})
	// The handler answers operations with PCRpt on the client's
	// active session; wire it up now that the client exists.
	handler.Sender = client

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if err := client.Run(ctx); err != nil {
		slog.Error("pcep client stopped", "err", err)
		os.Exit(1)
	}
}
