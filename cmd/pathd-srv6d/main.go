// Command pathd-srv6d is the entry point of the pathd-srv6 PCC daemon.
//
// M3: on top of the M2 ledger behaviour (PCEP session with a
// Stateful PCE, complete PCRpt registration), received SR Policies
// are now programmed into the Linux kernel by the installer:
// H.Encaps / H.Encaps.Red steering routes in a dedicated table
// range, reached through policy-routing rules. At startup the
// installer reconciles the kernel against the ledger, removing
// orphaned routes left by a previous daemon life. Kernel
// installation can be disabled (-install=false), which restores
// the M2 ledger-only behaviour.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"pathd-srv6/internal/installer"
	"pathd-srv6/internal/pcep"
	"pathd-srv6/internal/state"
)

// version is a placeholder until the release process is decided
// (daemon name and publication form are pending a user decision).
const version = "0.0.0-m3"

func main() {
	var (
		pceAddr   = flag.String("pce", "127.0.0.1:4189", "PCE address (host:port)")
		localAddr = flag.String("local", "", "local source address to bind (host:port, port may be 0)")
		sessionID = flag.Uint("session-id", 1, "PCEP session ID for our OPEN")
		keepalive = flag.Uint("keepalive", 30, "keepalive interval in seconds")
		deadTimer = flag.Uint("deadtimer", 120, "dead timer in seconds")
		showVer   = flag.Bool("version", false, "print version and exit")

		install    = flag.Bool("install", true, "program received policies into the kernel via netlink")
		tableBase  = flag.Int("table-base", installer.DefaultTableBase, "first routing table of the dedicated range")
		tableRange = flag.Int("table-range", installer.DefaultTableRange, "number of routing tables in the dedicated range")
		ruleBase   = flag.Int("rule-priority-base", installer.DefaultRulePriorityBase, "first rule priority used for steering rules")
		locators   = flag.String("locators", "", "this node's SRv6 locator prefixes, comma-separated (own-SID filter input)")
		encapMode  = flag.String("encap-mode", "auto", "seg6 encapsulation mode: auto (probe; selects H.Encaps, reports H.Encaps.Red installability), encap, or red (operator-selected H.Encaps.Red)")
		outIface   = flag.String("oif", "", "egress interface installed routes are bound to (empty: no explicit device)")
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

	ownLocators, err := parsePrefixes(*locators)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid -locators: %v\n", err)
		os.Exit(2)
	}

	slog.Info("pathd-srv6d starting", "version", version, "pce", *pceAddr)

	ledger := state.NewLedger()
	handler := &pcep.PolicyHandler{Ledger: ledger}

	if *install {
		if inst := setupInstaller(installer.Config{
			TableBase:        *tableBase,
			TableRange:       *tableRange,
			RulePriorityBase: *ruleBase,
			OwnLocators:      ownLocators,
			Mode:             *encapMode,
			OutInterface:     *outIface,
		}, ledger); inst != nil {
			handler.Installer = inst
		}
	}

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

// setupInstaller builds the kernel installer, detects the
// encapsulation mode the kernel supports, and reconciles the
// kernel against the ledger (empty at startup, so this is the
// orphan cleanup of routes a previous daemon life left behind).
// It returns nil — leaving the daemon in ledger-only mode — when
// no backend is available on this platform or the kernel cannot
// take seg6 routes at all; both cases are logged loudly.
func setupInstaller(cfg installer.Config, ledger *state.Ledger) *installer.Installer {
	backend, err := installer.NewBackend(cfg.OutInterface)
	if err != nil {
		slog.Warn("kernel installer unavailable; running ledger-only", "err", err)
		return nil
	}

	inst := installer.New(backend, cfg, nil)

	mode, err := inst.DetectMode()
	if err != nil {
		slog.Error("kernel installer disabled; running ledger-only", "err", err)
		return nil
	}
	slog.Info("kernel installer ready",
		"encapMode", mode.String(),
		"tableRange", fmt.Sprintf("%d-%d", cfg.TableBase, cfg.TableBase+cfg.TableRange-1),
		"ownLocators", len(cfg.OwnLocators))

	rep, err := inst.Reconcile(ledger.List())
	if err != nil {
		slog.Error("startup reconciliation failed", "err", err)
	} else {
		slog.Info("startup reconciliation done",
			"addedRoutes", rep.AddedRoutes, "removedRoutes", rep.RemovedRoutes, "fixedRoutes", rep.FixedRoutes,
			"addedRules", rep.AddedRules, "removedRules", rep.RemovedRules, "fixedRules", rep.FixedRules)
	}

	return inst
}

// parsePrefixes parses a comma-separated list of CIDR prefixes.
func parsePrefixes(s string) ([]netip.Prefix, error) {
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	parts := strings.Split(s, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, part := range parts {
		p, err := netip.ParsePrefix(strings.TrimSpace(part))
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}
