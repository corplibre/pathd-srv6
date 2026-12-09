// Package installer programs the internal policy model into the
// Linux kernel via netlink (seg6 H.Encaps / H.Encaps.Red routes in a
// dedicated routing-table range).
//
// Installer semantics fixed by the trial (MVP plan section 2):
//   - A received segment list is steering-only. The installer never
//     creates local SIDs from ERO contents; ERO SIDs describe SIDs
//     that already exist (RFC 9603).
//   - Only this node's own SIDs may be selected where local handling
//     is required. Installing another node's SID locally was measured
//     to break forwarding (trial result section 8.3). The filter for
//     that selection lives in filter.go.
//   - The Binding SID is the single exception: it is the entry point
//     this node itself terminates. Pola v1.4.0 does not signal a
//     Binding SID to the PCC (no such field in its SR Policy model
//     or in the PCInitiate it builds), so at M3 there is nothing to
//     represent in the kernel; if a future PCE signals one, it must
//     pass the own-SID filter before any local instantiation.
//   - Install and removal are symmetric: an update removes the old
//     segment list's routes before installing the new one, and a
//     failed install rolls back partial state.
//   - Steering is scoped by tenant VRF (M4): a policy whose color
//     is bound to VRFs (internal/steering) gets one rule per VRF,
//     selecting traffic by the VRF device it arrived from; an
//     unbound color keeps the single global rule. All scopes share
//     the policy's one dedicated table — the route itself does not
//     depend on the arrival VRF. A bound VRF that does not exist
//     fails the install as a whole, so the policy is reported down
//     rather than silently half-installed.
//
// No zebra API is used; routes stay inside the dedicated table range
// so they cannot collide with FRR's routing.
package installer

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"sync"

	"pathd-srv6/internal/policy"
	"pathd-srv6/internal/state"
)

// Mode selects the seg6 encapsulation mode of installed steering
// routes.
type Mode int

const (
	// ModeEncap is H.Encaps: the SRH carries the full segment list.
	ModeEncap Mode = iota
	// ModeEncapRed is H.Encaps.Red: the first segment is carried as
	// the outer destination address and omitted from the SRH.
	// Installation requires kernel 6.0 or later (design section
	// 3.4); forwarding additionally depends on the segment
	// endpoints' kernels processing the reduced form, which the
	// M3 lab found is not the case on kernel 6.8 — see DetectMode.
	ModeEncapRed
)

func (m Mode) String() string {
	switch m {
	case ModeEncap:
		return "encap"
	case ModeEncapRed:
		return "encap.red"
	default:
		return fmt.Sprintf("mode(%d)", int(m))
	}
}

// Route is one managed steering route in a dedicated table.
type Route struct {
	Table    int
	Dst      netip.Prefix // policy endpoint, as a host prefix
	Segments []netip.Addr // segment list in path order (headend first)
	Mode     Mode
}

func (r Route) equal(o Route) bool {
	return r.Table == o.Table && r.Dst == o.Dst && r.Mode == o.Mode &&
		slices.Equal(r.Segments, o.Segments)
}

// Rule is one managed policy-routing rule steering traffic for Dst
// into a dedicated table. VRF, when non-empty, scopes the rule to
// traffic arriving from that VRF (the rule's iif selector names the
// VRF device): only that tenant's traffic is steered. An empty VRF
// is the global rule of M3, matching traffic from anywhere.
type Rule struct {
	Priority int
	Dst      netip.Prefix
	Table    int
	VRF      string
}

func (r Rule) equal(o Rule) bool {
	return r.Priority == o.Priority && r.Dst == o.Dst && r.Table == o.Table && r.VRF == o.VRF
}

// Backend abstracts the netlink operations the installer needs. The
// production implementation is Linux-only (backend_linux.go); tests
// substitute a fake. All operations act on IPv6 routes and rules:
// SRv6 policies have IPv6 endpoints by construction.
type Backend interface {
	AddRoute(Route) error
	DelRoute(Route) error
	// ListRoutes returns the seg6 encap routes present in one table.
	ListRoutes(table int) ([]Route, error)
	AddRule(Rule) error
	DelRule(Rule) error
	// ListRules returns all IPv6 policy-routing rules.
	ListRules() ([]Rule, error)
	// Probe installs a scratch route with the given mode in the
	// given table and removes it again, reporting whether the
	// running kernel accepts the mode at all.
	Probe(mode Mode, table int) error
	// CheckVRF reports whether a VRF device with the given name
	// exists. VRF-scoped installation checks this before touching
	// the kernel: a policy bound to a VRF that is not there (never
	// provisioned, or deleted) must fail the install — and be
	// reported down — rather than leave a detached rule behind
	// while claiming success.
	CheckVRF(name string) error
}

// ErrNoSuchVRF is returned (wrapped) by Backend.CheckVRF when no
// VRF device carries the requested name.
var ErrNoSuchVRF = errors.New("no such VRF device")

// ErrUnsupported is returned by the backend on platforms without a
// netlink implementation (anything but Linux).
var ErrUnsupported = errors.New("installer backend is not supported on this platform")

// Config configures an Installer.
type Config struct {
	// TableBase is the first routing table of the dedicated range.
	TableBase int
	// TableRange is the number of tables in the dedicated range.
	// Every route or rule pointing into this range is treated as
	// owned by this daemon during reconciliation.
	TableRange int
	// RulePriorityBase is the first rule priority this daemon uses.
	// Managed rules are recognized by pointing into the table range
	// with a priority at or above this base.
	RulePriorityBase int
	// VRFRulePriorityBase is the first rule priority used for
	// VRF-scoped rules. It must sit below the kernel's l3mdev rule
	// (priority 1000): traffic arriving from a VRF is first offered
	// to the VRF's own table by that rule, so a steering rule at or
	// above it would never be consulted for destinations the VRF
	// table can already reach (measured in the M4 lab). Global
	// rules keep RulePriorityBase; the two bases also delimit the
	// priority window reconciliation treats as managed.
	VRFRulePriorityBase int
	// VRFScopes resolves a policy color to the VRF names its
	// steering is bound to (the steering package's bindings,
	// supplied by main). A nil function — or an empty result —
	// means the policy is steered globally, the M3 behaviour.
	VRFScopes func(color uint32) []string
	// VRFOrder lists every bound VRF name in a stable (sorted)
	// order. Per-VRF rule priorities are derived from a name's
	// index in this list, so the derivation is deterministic for a
	// given binding set; reconciliation repairs the drift when the
	// set changes between runs.
	VRFOrder []string
	// OwnLocators are this node's SRv6 locator prefixes. They are
	// the input of the own-SID filter (filter.go); the installer
	// itself installs no local SIDs, so at M3 they are used for
	// validation logging and as the gate for any future local
	// instantiation.
	OwnLocators []netip.Prefix
	// Mode is "auto" (probe the kernel, select H.Encaps — see
	// DetectMode for why auto does not select Red), "encap", or
	// "red" (H.Encaps.Red, operator-selected).
	Mode string
	// OutInterface, when non-empty, names the egress interface
	// installed routes are bound to. When empty, the egress is
	// resolved per policy at installation time: the route to the
	// policy's first segment is looked up in the main table and
	// its nexthop adopted (see buildRoute in the Linux backend).
	// That is the form for headends with several underlay
	// interfaces, where no single device is the right egress for
	// every policy.
	OutInterface string
}

// Defaults applied to zero Config fields.
const (
	DefaultTableBase        = 10000
	DefaultTableRange       = 1024
	DefaultRulePriorityBase = 1000
	// DefaultVRFRulePriorityBase places VRF-scoped rules below
	// the kernel's l3mdev rule (1000) and above the local rule
	// (0); see Config.VRFRulePriorityBase.
	DefaultVRFRulePriorityBase = 100
	// rulePrioritySpan bounds the priorities recognized as managed
	// during reconciliation (priorities are base+PLSP-ID).
	rulePrioritySpan = 100000
)

// Installer programs ledger policies into the kernel and keeps the
// kernel state matched to the ledger. It is safe for concurrent use.
type Installer struct {
	backend Backend
	cfg     Config
	logger  *slog.Logger

	mu        sync.Mutex
	mode      Mode // resolved encapsulation mode (DetectMode)
	modeReady bool
	installed map[uint32]installedPolicy
}

type installedPolicy struct {
	route Route
	rules []Rule
}

// New returns an Installer. Call DetectMode before installing.
func New(backend Backend, cfg Config, logger *slog.Logger) *Installer {
	if cfg.TableBase == 0 {
		cfg.TableBase = DefaultTableBase
	}
	if cfg.TableRange == 0 {
		cfg.TableRange = DefaultTableRange
	}
	if cfg.RulePriorityBase == 0 {
		cfg.RulePriorityBase = DefaultRulePriorityBase
	}
	if cfg.VRFRulePriorityBase == 0 {
		cfg.VRFRulePriorityBase = DefaultVRFRulePriorityBase
	}
	if cfg.Mode == "" {
		cfg.Mode = "auto"
	}
	locators := make([]netip.Prefix, 0, len(cfg.OwnLocators))
	for _, p := range cfg.OwnLocators {
		locators = append(locators, p.Masked())
	}
	cfg.OwnLocators = locators
	if logger == nil {
		logger = slog.Default()
	}
	return &Installer{
		backend:   backend,
		cfg:       cfg,
		logger:    logger,
		installed: make(map[uint32]installedPolicy),
	}
}

// Mode returns the resolved encapsulation mode.
func (in *Installer) Mode() Mode {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.mode
}

// probeTable is the scratch table used for capability probes. It
// sits one past the dedicated range so reconciliation never treats
// probe leftovers as managed routes (the probe removes them itself).
func (in *Installer) probeTable() int { return in.cfg.TableBase + in.cfg.TableRange }

// DetectMode resolves the encapsulation mode by probing the kernel
// and records the outcome.
//
// The M3 lab measured why "auto" does not simply prefer
// H.Encaps.Red when the probe passes: installing a reduced route
// succeeds on kernel 6.8, and the emitted packet has the correct
// reduced form, but the first segment endpoint drops it with a
// header error (segments_left exceeds the SRH's last entry, which
// the receiving input path rejects) — under both plain local
// locator routes and seg6local End routes. Whether a reduced path
// works depends on the segment endpoints' kernels, which the
// headend cannot probe. So "auto" verifies H.Encaps, reports
// whether H.Encaps.Red is installable, and selects H.Encaps;
// H.Encaps.Red is used only when the operator explicitly selects
// "red" for an environment whose nodes are known to process it.
// This refines the design's startup feature detection (design
// section 3.4) with the measured receiving-side constraint.
func (in *Installer) DetectMode() (Mode, error) {
	in.mu.Lock()
	defer in.mu.Unlock()

	switch in.cfg.Mode {
	case "encap", "auto":
		if err := in.backend.Probe(ModeEncap, in.probeTable()); err != nil {
			return 0, fmt.Errorf("kernel does not accept H.Encaps: %w", err)
		}
		if in.cfg.Mode == "auto" {
			if err := in.backend.Probe(ModeEncapRed, in.probeTable()); err != nil {
				in.logger.Info("H.Encaps.Red is not installable on this kernel", "err", err)
			} else {
				in.logger.Info("H.Encaps.Red is installable but not selected: " +
					"reduced-SRH forwarding depends on segment endpoints' kernels " +
					"(see DetectMode); select it explicitly with -encap-mode red where supported")
			}
		}
		in.mode, in.modeReady = ModeEncap, true
		return in.mode, nil
	case "red":
		if err := in.backend.Probe(ModeEncapRed, in.probeTable()); err != nil {
			return 0, fmt.Errorf("kernel does not accept H.Encaps.Red (required by configuration): %w", err)
		}
		in.logger.Warn("H.Encaps.Red selected explicitly; forwarding requires segment endpoints that process reduced SRH")
		in.mode, in.modeReady = ModeEncapRed, true
		return in.mode, nil
	default:
		return 0, fmt.Errorf("unknown encap mode %q (want auto, encap, or red)", in.cfg.Mode)
	}
}

// tableFor maps a PLSP-ID to its dedicated table. The mapping is
// deterministic so that removal and reconciliation can find a
// policy's routes without extra bookkeeping.
func (in *Installer) tableFor(plspID uint32) int {
	return in.cfg.TableBase + int(plspID%uint32(in.cfg.TableRange))
}

// rulePriorityFor maps a PLSP-ID to the priority of its global
// (unscoped) rule.
func (in *Installer) rulePriorityFor(plspID uint32) int {
	return in.cfg.RulePriorityBase + int(plspID)
}

// vrfRulePriorityFor maps a (PLSP-ID, VRF) pair to the priority of
// its VRF-scoped rule: VRFRulePriorityBase + PLSP-ID*len(VRFOrder)
// + index(VRF). For a fixed binding set this is unique per pair —
// uniqueness matters, because two policies may share an endpoint
// (different colors) and bind the same VRF; with equal priorities
// the kernel would evaluate their rules in insertion order and the
// steering outcome would depend on history instead of derivation.
// A VRF missing from VRFOrder (the scope resolver and the order
// list disagree — main builds both from one binding set, so this
// is defensive) sorts after all listed names, by its position in
// the policy's own scope list.
func (in *Installer) vrfRulePriorityFor(plspID uint32, vrf string, scopeIndex int) int {
	stride := len(in.cfg.VRFOrder)
	if stride == 0 {
		stride = 1
	}
	idx := slices.Index(in.cfg.VRFOrder, vrf)
	if idx < 0 {
		idx = len(in.cfg.VRFOrder) + scopeIndex
	}
	return in.cfg.VRFRulePriorityBase + int(plspID)*stride + idx
}

// scopesFor returns the VRF names a policy's steering is bound to
// (empty: global steering).
func (in *Installer) scopesFor(p policy.Policy) []string {
	if in.cfg.VRFScopes == nil {
		return nil
	}
	return in.cfg.VRFScopes(p.Color)
}

// desired builds the route and rules a ledger entry should have in
// the kernel. The route is scope-independent — the encap route a
// policy installs is the same whichever VRF the traffic arrived
// from — so all scopes share the policy's one dedicated table
// (the M3 placement), and each scope contributes one rule pointing
// into it. A color with no binding gets the single global rule of
// M3. Before building scoped rules, every named VRF is checked
// against the kernel: a missing VRF fails the whole install (the
// caller reports the policy down), never a partial success.
func (in *Installer) desired(e state.Entry) (Route, []Rule, error) {
	p := e.Policy
	cp := p.ActiveCandidatePath()
	if cp == nil || len(cp.Segments) == 0 {
		return Route{}, nil, fmt.Errorf("policy %q has no segment list to install", p.Name)
	}
	if !p.Endpoint.Is6() {
		return Route{}, nil, fmt.Errorf("policy %q: endpoint %v is not IPv6", p.Name, p.Endpoint)
	}
	segments := make([]netip.Addr, 0, len(cp.Segments))
	for _, s := range cp.Segments {
		segments = append(segments, s.SID)
	}
	table := in.tableFor(e.PlspID)
	dst := netip.PrefixFrom(p.Endpoint, p.Endpoint.BitLen())
	route := Route{Table: table, Dst: dst, Segments: segments, Mode: in.mode}

	scopes := in.scopesFor(p)
	if len(scopes) == 0 {
		rule := Rule{Priority: in.rulePriorityFor(e.PlspID), Dst: dst, Table: table}
		return route, []Rule{rule}, nil
	}
	rules := make([]Rule, 0, len(scopes))
	for i, vrf := range scopes {
		if err := in.backend.CheckVRF(vrf); err != nil {
			return Route{}, nil, fmt.Errorf("policy %q: steering scope: %w", p.Name, err)
		}
		rules = append(rules, Rule{
			Priority: in.vrfRulePriorityFor(e.PlspID, vrf, i),
			Dst:      dst,
			Table:    table,
			VRF:      vrf,
		})
	}
	return route, rules, nil
}

// Install programs the active candidate path of a ledger entry into
// the kernel (steering route in the policy's dedicated table, plus
// the rules that steer traffic into it — one global rule, or one
// rule per bound VRF). Installing an entry that is already
// installed replaces the old segment list's routes first (plan
// section 2, item 4). A failed install rolls back whatever was
// partially programmed, so a policy is never left half-steered
// while being reported down.
func (in *Installer) Install(e state.Entry) error {
	in.mu.Lock()
	defer in.mu.Unlock()

	if !in.modeReady {
		return errors.New("installer: DetectMode has not been called")
	}

	route, rules, err := in.desired(e)
	if err != nil {
		return err
	}

	if old, ok := in.installed[e.PlspID]; ok {
		if old.route.equal(route) && rulesEqual(old.rules, rules) {
			return nil
		}
		if err := in.removeLocked(old); err != nil {
			in.logger.Warn("remove previous routes of policy before reinstall",
				"plspID", e.PlspID, "err", err)
		}
		delete(in.installed, e.PlspID)
	}

	if err := in.backend.AddRoute(route); err != nil {
		return fmt.Errorf("install route for policy %q: %w", e.Policy.Name, err)
	}
	added := make([]Rule, 0, len(rules))
	for _, rule := range rules {
		if err := in.backend.AddRule(rule); err != nil {
			// Roll back the rules added so far and the route, so a
			// failed install leaves nothing behind (plan section
			// 1.1, item 6).
			for _, addedRule := range added {
				if derr := in.backend.DelRule(addedRule); derr != nil {
					in.logger.Error("roll back rule after failed install",
						"plspID", e.PlspID, "err", derr)
				}
			}
			if derr := in.backend.DelRoute(route); derr != nil {
				in.logger.Error("roll back route after failed rule install",
					"plspID", e.PlspID, "err", derr)
			}
			return fmt.Errorf("install rule for policy %q: %w", e.Policy.Name, err)
		}
		added = append(added, rule)
	}

	in.installed[e.PlspID] = installedPolicy{route: route, rules: rules}
	in.logSegmentClasses(e)
	return nil
}

func rulesEqual(a, b []Rule) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !a[i].equal(b[i]) {
			return false
		}
	}
	return true
}

// Remove withdraws a ledger entry's routes from the kernel. It is
// idempotent: removing an entry that is not installed is not an
// error, so the removal path can also clean up after a crash.
func (in *Installer) Remove(e state.Entry) error {
	in.mu.Lock()
	defer in.mu.Unlock()

	if rec, ok := in.installed[e.PlspID]; ok {
		err := in.removeLocked(rec)
		delete(in.installed, e.PlspID)
		return err
	}

	// Not tracked (e.g. the daemon restarted after installing):
	// find the entry's routes by their deterministic placement.
	if !e.Policy.Endpoint.IsValid() {
		return nil
	}
	table := in.tableFor(e.PlspID)
	dst := netip.PrefixFrom(e.Policy.Endpoint, e.Policy.Endpoint.BitLen())

	routes, err := in.backend.ListRoutes(table)
	if err != nil {
		return fmt.Errorf("list routes for removal of policy %q: %w", e.Policy.Name, err)
	}
	for _, r := range routes {
		if r.Dst == dst {
			if err := in.backend.DelRoute(r); err != nil {
				return fmt.Errorf("remove route for policy %q: %w", e.Policy.Name, err)
			}
		}
	}
	rules, err := in.backend.ListRules()
	if err != nil {
		return fmt.Errorf("list rules for removal of policy %q: %w", e.Policy.Name, err)
	}
	for _, r := range rules {
		// Any scope: removal takes out the policy's global rule
		// and every VRF-scoped rule alike (they are told apart by
		// their VRF selector, which removal deliberately ignores).
		if r.Dst == dst && r.Table == table {
			if err := in.backend.DelRule(r); err != nil {
				return fmt.Errorf("remove rule for policy %q: %w", e.Policy.Name, err)
			}
		}
	}
	return nil
}

func (in *Installer) removeLocked(rec installedPolicy) error {
	var firstErr error
	for _, rule := range rec.rules {
		if err := in.backend.DelRule(rule); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if err := in.backend.DelRoute(rec.route); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// logSegmentClasses records how the installed segment list splits
// into this node's own SIDs and foreign SIDs. The split is
// informational for the steering installer — foreign SIDs belong
// in the SRH, never in a local route — but it makes the filter's
// view of every installed policy visible in the log.
func (in *Installer) logSegmentClasses(e state.Entry) {
	if len(in.cfg.OwnLocators) == 0 {
		return
	}
	cp := e.Policy.ActiveCandidatePath()
	if cp == nil {
		return
	}
	own, foreign := PartitionSegments(cp.Segments, in.cfg.OwnLocators)
	in.logger.Debug("policy segment classes",
		"plspID", e.PlspID, "policy", e.Policy.Name,
		"ownSegments", len(own), "foreignSegments", len(foreign))
}

// ReconcileReport counts what a Reconcile pass changed.
type ReconcileReport struct {
	AddedRoutes   int
	RemovedRoutes int
	FixedRoutes   int
	AddedRules    int
	RemovedRules  int
	FixedRules    int
}

// Reconcile makes the kernel match the ledger: routes and rules in
// the dedicated range that no ledger entry calls for are removed
// (orphans left by a previous daemon life), entries whose kernel
// state is missing or stale are (re)installed. It runs at daemon
// startup, when the ledger reflects what the PCE has given this
// PCC so far — at first start that is empty, so every managed
// route found is an orphan by definition.
func (in *Installer) Reconcile(entries []state.Entry) (ReconcileReport, error) {
	in.mu.Lock()
	defer in.mu.Unlock()

	var rep ReconcileReport
	if !in.modeReady {
		return rep, errors.New("installer: DetectMode has not been called")
	}

	type routeKey struct {
		table int
		dst   netip.Prefix
	}
	type ruleKey struct {
		priority int
		dst      netip.Prefix
		table    int
		vrf      string
	}

	desiredRoutes := make(map[routeKey]Route)
	desiredRules := make(map[ruleKey]Rule)
	tracked := make(map[uint32]installedPolicy)
	for _, e := range entries {
		route, rules, err := in.desired(e)
		if err != nil {
			in.logger.Warn("reconcile: policy not installable, skipped",
				"plspID", e.PlspID, "policy", e.Policy.Name, "err", err)
			continue
		}
		desiredRoutes[routeKey{route.Table, route.Dst}] = route
		for _, rule := range rules {
			desiredRules[ruleKey{rule.Priority, rule.Dst, rule.Table, rule.VRF}] = rule
		}
		tracked[e.PlspID] = installedPolicy{route: route, rules: rules}
	}

	// Scan the dedicated tables for what is actually installed.
	for table := in.cfg.TableBase; table < in.cfg.TableBase+in.cfg.TableRange; table++ {
		routes, err := in.backend.ListRoutes(table)
		if err != nil {
			return rep, fmt.Errorf("reconcile: list routes in table %d: %w", table, err)
		}
		for _, r := range routes {
			key := routeKey{r.Table, r.Dst}
			want, ok := desiredRoutes[key]
			switch {
			case !ok:
				if err := in.backend.DelRoute(r); err != nil {
					return rep, fmt.Errorf("reconcile: remove orphan route %v in table %d: %w", r.Dst, r.Table, err)
				}
				rep.RemovedRoutes++
			case !want.equal(r):
				if err := in.backend.DelRoute(r); err != nil {
					return rep, fmt.Errorf("reconcile: remove stale route %v in table %d: %w", r.Dst, r.Table, err)
				}
				if err := in.backend.AddRoute(want); err != nil {
					return rep, fmt.Errorf("reconcile: reinstall route %v in table %d: %w", want.Dst, want.Table, err)
				}
				rep.FixedRoutes++
				delete(desiredRoutes, key)
			default:
				delete(desiredRoutes, key)
			}
		}
	}
	for _, want := range desiredRoutes {
		if err := in.backend.AddRoute(want); err != nil {
			return rep, fmt.Errorf("reconcile: install route %v in table %d: %w", want.Dst, want.Table, err)
		}
		rep.AddedRoutes++
	}

	rules, err := in.backend.ListRules()
	if err != nil {
		return rep, fmt.Errorf("reconcile: list rules: %w", err)
	}
	for _, r := range rules {
		if !in.managedRule(r) {
			continue
		}
		key := ruleKey{r.Priority, r.Dst, r.Table, r.VRF}
		want, ok := desiredRules[key]
		switch {
		case !ok:
			if err := in.backend.DelRule(r); err != nil {
				return rep, fmt.Errorf("reconcile: remove orphan rule %+v: %w", r, err)
			}
			rep.RemovedRules++
		case !want.equal(r):
			if err := in.backend.DelRule(r); err != nil {
				return rep, fmt.Errorf("reconcile: remove stale rule %+v: %w", r, err)
			}
			if err := in.backend.AddRule(want); err != nil {
				return rep, fmt.Errorf("reconcile: reinstall rule %+v: %w", want, err)
			}
			rep.FixedRules++
			delete(desiredRules, key)
		default:
			delete(desiredRules, key)
		}
	}
	for _, want := range desiredRules {
		if err := in.backend.AddRule(want); err != nil {
			return rep, fmt.Errorf("reconcile: install rule %+v: %w", want, err)
		}
		rep.AddedRules++
	}

	in.installed = tracked
	return rep, nil
}

// managedRule reports whether a rule found in the kernel belongs to
// this daemon: it points into the dedicated table range and carries
// a priority in the managed window, which spans both priority bases
// (global rules at RulePriorityBase, VRF-scoped rules at
// VRFRulePriorityBase) plus the span this daemon hands out from the
// higher of the two.
func (in *Installer) managedRule(r Rule) bool {
	if r.Table < in.cfg.TableBase || r.Table >= in.cfg.TableBase+in.cfg.TableRange {
		return false
	}
	lo := min(in.cfg.RulePriorityBase, in.cfg.VRFRulePriorityBase)
	hi := max(in.cfg.RulePriorityBase, in.cfg.VRFRulePriorityBase) + rulePrioritySpan
	return r.Priority >= lo && r.Priority < hi
}
