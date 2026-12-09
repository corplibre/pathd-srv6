// Command pathd-srv6d is the entry point of the pathd-srv6 PCC daemon.
//
// M5: on top of the M4 VRF-scoped steering, the daemon now covers
// the failure cases of the design (§4). While the PCEP session is
// down, held policies are retained — their kernel steering keeps
// forwarding — for up to the State Timeout Interval
// (-state-timeout, RFC 8231); if the interval expires before the
// session is re-established and synchronized, the policies are
// removed from the ledger and the kernel. Rejected operations
// (unknown or non-delegated PLSP-ID, unacceptable instantiation
// parameters, malformed messages) are answered with PCErr
// carrying the registry values the RFCs mandate, instead of being
// silently dropped. A static bindings file (-steering-file) ties
// colors to VRF names; a policy whose color is bound gets one
// policy-routing rule per VRF (iif = the VRF device, at priorities
// below the kernel's l3mdev rule) instead of the single global
// rule, so only that tenant's traffic takes the policy's path.
// Policies bound to a VRF that does not exist fail installation
// and are reported operationally down. The PCEP session itself
// stays on the underlay (global) side: VRF wiring never affects
// session reachability. At startup the installer reconciles the
// kernel against the ledger, removing orphaned routes left by a
// previous daemon life. Kernel installation can be disabled
// (-install=false), which restores the M2 ledger-only behaviour.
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
	"time"

	"pathd-srv6/internal/installer"
	"pathd-srv6/internal/pcep"
	"pathd-srv6/internal/state"
	"pathd-srv6/internal/steering"
)

// version is a placeholder until the release process is decided
// (daemon name and publication form are pending a user decision).
const version = "0.0.0-m6"

func main() {
	var (
		pceAddr   = flag.String("pce", "127.0.0.1:4189", "PCE address (host:port)")
		localAddr = flag.String("local", "", "local source address to bind (host:port, port may be 0)")
		sessionID = flag.Uint("session-id", 1, "PCEP session ID for our OPEN")
		keepalive = flag.Uint("keepalive", 30, "keepalive interval in seconds")
		deadTimer = flag.Uint("deadtimer", 120, "dead timer in seconds")
		showVer   = flag.Bool("version", false, "print version and exit")

		stateTimeout = flag.Uint("state-timeout", 300, "State Timeout Interval in seconds (RFC 8231): how long held policies survive a lost PCEP session before they are removed from the ledger and the kernel; 0 disables expiry (policies are retained indefinitely)")

		install      = flag.Bool("install", true, "program received policies into the kernel via netlink")
		tableBase    = flag.Int("table-base", installer.DefaultTableBase, "first routing table of the dedicated range")
		tableRange   = flag.Int("table-range", installer.DefaultTableRange, "number of routing tables in the dedicated range")
		ruleBase     = flag.Int("rule-priority-base", installer.DefaultRulePriorityBase, "first rule priority used for global steering rules")
		vrfRuleBase  = flag.Int("vrf-rule-priority-base", installer.DefaultVRFRulePriorityBase, "first rule priority used for VRF-scoped steering rules (must stay below the kernel l3mdev rule at 1000)")
		steeringFile = flag.String("steering-file", "", "static VRF-to-color steering bindings file (\"<vrf-name> <color>\" per line); empty: all policies are steered globally")
		locators     = flag.String("locators", "", "this node's SRv6 locator prefixes, comma-separated (own-SID filter input)")
		encapMode    = flag.String("encap-mode", "auto", "seg6 encapsulation mode: auto (probe; selects H.Encaps, reports H.Encaps.Red installability), encap, or red (operator-selected H.Encaps.Red)")
		outIface     = flag.String("oif", "", "egress interface installed routes are bound to (empty: egress resolved per policy from the route to its first segment)")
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

	// Steering bindings are read once, at startup (the stage-1
	// static rule file of the design). A file that cannot be read
	// or parsed is a startup error, never a silent fall back to
	// global steering: steering a tenant by the wrong scope is
	// worse than not starting.
	var bindings *steering.Bindings
	if *steeringFile != "" {
		bindings, err = steering.Load(*steeringFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "load steering bindings: %v\n", err)
			os.Exit(2)
		}
	}

	slog.Info("pathd-srv6d starting", "version", version, "pce", *pceAddr,
		"stateTimeout", time.Duration(*stateTimeout)*time.Second)
	if bindings != nil {
		slog.Info("steering bindings loaded",
			"file", *steeringFile, "bindings", bindings.Len(), "vrfs", bindings.VRFs())
	}

	ledger := state.NewLedger()
	handler := &pcep.PolicyHandler{
		Ledger:       ledger,
		StateTimeout: time.Duration(*stateTimeout) * time.Second,
	}

	if *install {
		cfg := installer.Config{
			TableBase:           *tableBase,
			TableRange:          *tableRange,
			RulePriorityBase:    *ruleBase,
			VRFRulePriorityBase: *vrfRuleBase,
			OwnLocators:         ownLocators,
			Mode:                *encapMode,
			OutInterface:        *outIface,
		}
		if bindings != nil {
			cfg.VRFScopes = bindings.ScopesFor
			cfg.VRFOrder = bindings.VRFs()
		}
		if inst := setupInstaller(cfg, ledger); inst != nil {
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
		// The State Timeout keeper is driven by the session
		// lifecycle: loss arms it, re-establishment and completed
		// synchronization disarm it.
		OnSessionUp:   handler.SessionEstablished,
		OnSessionDown: handler.SessionLost,
	})
	// The handler answers operations with PCRpt (and, since M5,
	// rejected operations with PCErr) on the client's active
	// session; wire it up now that the client exists.
	handler.Sender = client
	handler.ErrorSender = client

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
