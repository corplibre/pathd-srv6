package installer

import (
	"errors"
	"net/netip"
	"testing"

	"pathd-srv6/internal/state"
)

// scopedConfig returns the test config extended with VRF bindings:
// colors in scopes are bound to the named VRFs, every other color
// stays global. order is the daemon-wide VRF order list.
func scopedConfig(scopes map[uint32][]string, order []string) Config {
	cfg := testConfig()
	cfg.VRFOrder = order
	cfg.VRFScopes = func(color uint32) []string {
		return scopes[color]
	}
	return cfg
}

func newScopedInstaller(t *testing.T, backend Backend, cfg Config) *Installer {
	t.Helper()
	in := New(backend, cfg, nil)
	if _, err := in.DetectMode(); err != nil {
		t.Fatalf("DetectMode: %v", err)
	}
	return in
}

func rulesByVRF(rules []Rule) map[string]Rule {
	out := make(map[string]Rule)
	for _, r := range rules {
		out[r.VRF] = r
	}
	return out
}

// TestInstallVRFScopedRules pins the M4 placement derivation: a
// bound color installs the policy's one route in its dedicated
// table plus one rule per VRF — scoped by the VRF name, at
// priorities below the l3mdev rule — and no global rule.
func TestInstallVRFScopedRules(t *testing.T) {
	backend := newFakeBackend()
	backend.vrfs["vrfA"] = true
	backend.vrfs["vrfB"] = true
	cfg := scopedConfig(map[uint32][]string{100: {"vrfA", "vrfB"}}, []string{"vrfA", "vrfB"})
	in := newScopedInstaller(t, backend, cfg)

	entry := testEntry(1, "fd00:100::12", "5f00:1:2:1::", "5f00:1:4:1::")
	if err := in.Install(entry); err != nil {
		t.Fatalf("Install: %v", err)
	}

	routes := backend.allRoutes()
	if len(routes) != 1 || routes[0].Table != 101 {
		t.Fatalf("routes = %+v, want the one route in table 101", routes)
	}
	if len(backend.rules) != 2 {
		t.Fatalf("rules = %+v, want 2 scoped rules", backend.rules)
	}
	byVRF := rulesByVRF(backend.rules)
	a, okA := byVRF["vrfA"]
	b, okB := byVRF["vrfB"]
	if !okA || !okB {
		t.Fatalf("rules = %+v, want one rule per VRF (vrfA, vrfB)", backend.rules)
	}
	// Priority derivation: VRFRulePriorityBase(100) + PLSP-ID(1) *
	// len(VRFOrder)(2) + index. Both below the l3mdev rule (1000)
	// and distinct per VRF.
	if a.Priority != 102 || b.Priority != 103 {
		t.Errorf("priorities = vrfA:%d vrfB:%d, want 102/103", a.Priority, b.Priority)
	}
	for _, r := range backend.rules {
		if r.Table != 101 || r.Dst != netip.MustParsePrefix("fd00:100::12/128") {
			t.Errorf("rule %+v does not point at the policy table/endpoint", r)
		}
	}
}

// TestInstallUnboundColorStaysGlobal pins that a color with no
// binding keeps the exact M3 placement (one global rule at
// RulePriorityBase+PLSP-ID), even when other colors are bound.
func TestInstallUnboundColorStaysGlobal(t *testing.T) {
	backend := newFakeBackend()
	backend.vrfs["vrfA"] = true
	cfg := scopedConfig(map[uint32][]string{200: {"vrfA"}}, []string{"vrfA"})
	in := newScopedInstaller(t, backend, cfg)

	entry := testEntry(1, "fd00:100::12", "5f00:1:2:1::") // color 100: unbound
	if err := in.Install(entry); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if len(backend.rules) != 1 {
		t.Fatalf("rules = %+v, want 1 global rule", backend.rules)
	}
	r := backend.rules[0]
	if r.VRF != "" || r.Priority != 1001 {
		t.Errorf("rule = %+v, want global rule at priority 1001", r)
	}
}

// TestInstallMissingVRFFailsAtomically is the VRF lifecycle rule of
// M4: a policy bound to a VRF that does not exist fails the install
// as a whole (so the handler reports it down), and the rollback
// leaves neither the route nor the rules of the scopes that did
// exist.
func TestInstallMissingVRFFailsAtomically(t *testing.T) {
	backend := newFakeBackend()
	backend.vrfs["vrfA"] = true // vrfB deliberately absent
	cfg := scopedConfig(map[uint32][]string{100: {"vrfA", "vrfB"}}, []string{"vrfA", "vrfB"})
	in := newScopedInstaller(t, backend, cfg)

	entry := testEntry(1, "fd00:100::12", "5f00:1:2:1::")
	err := in.Install(entry)
	if err == nil {
		t.Fatal("Install succeeded, want failure for missing vrfB")
	}
	if !errors.Is(err, ErrNoSuchVRF) {
		t.Errorf("err = %v, want it to wrap ErrNoSuchVRF", err)
	}
	if got := backend.allRoutes(); len(got) != 0 {
		t.Errorf("routes after failed install = %+v, want none", got)
	}
	if len(backend.rules) != 0 {
		t.Errorf("rules after failed install = %+v, want none", backend.rules)
	}
}

// TestInstallScopedRollbackOnRuleFailure: when the second scoped
// rule fails midway, the first rule and the route are rolled back.
func TestInstallScopedRollbackOnRuleFailure(t *testing.T) {
	backend := newFakeBackend()
	backend.vrfs["vrfA"] = true
	backend.vrfs["vrfB"] = true
	cfg := scopedConfig(map[uint32][]string{100: {"vrfA", "vrfB"}}, []string{"vrfA", "vrfB"})

	// Fail only the second AddRule: wrap the backend.
	flaky := &failSecondRuleBackend{Backend: backend}
	in := New(flaky, cfg, nil)
	if _, err := in.DetectMode(); err != nil {
		t.Fatalf("DetectMode: %v", err)
	}
	if err := in.Install(testEntry(1, "fd00:100::12", "5f00:1:2:1::")); err == nil {
		t.Fatal("Install succeeded, want the injected rule failure")
	}
	if got := backend.allRoutes(); len(got) != 0 {
		t.Errorf("routes after rollback = %+v, want none", got)
	}
	if len(backend.rules) != 0 {
		t.Errorf("rules after rollback = %+v, want none", backend.rules)
	}
}

type failSecondRuleBackend struct {
	Backend
	calls int
}

func (f *failSecondRuleBackend) AddRule(r Rule) error {
	f.calls++
	if f.calls == 2 {
		return errors.New("injected rule failure")
	}
	return f.Backend.AddRule(r)
}

// TestRemoveVRFScopedRules: removal takes out every scoped rule
// and the shared route.
func TestRemoveVRFScopedRules(t *testing.T) {
	backend := newFakeBackend()
	backend.vrfs["vrfA"] = true
	backend.vrfs["vrfB"] = true
	cfg := scopedConfig(map[uint32][]string{100: {"vrfA", "vrfB"}}, []string{"vrfA", "vrfB"})
	in := newScopedInstaller(t, backend, cfg)

	entry := testEntry(1, "fd00:100::12", "5f00:1:2:1::")
	if err := in.Install(entry); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if err := in.Remove(entry); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if got := backend.allRoutes(); len(got) != 0 {
		t.Errorf("routes after Remove = %+v, want none", got)
	}
	if len(backend.rules) != 0 {
		t.Errorf("rules after Remove = %+v, want none", backend.rules)
	}
}

// TestInstallScopeChangeReplacesRules: when the binding set changes
// (here vrfA -> vrfB between two installs of the same entry), the
// old scope's rule is withdrawn and only the new scope remains.
func TestInstallScopeChangeReplacesRules(t *testing.T) {
	backend := newFakeBackend()
	backend.vrfs["vrfA"] = true
	backend.vrfs["vrfB"] = true
	scopes := map[uint32][]string{100: {"vrfA"}}
	cfg := scopedConfig(scopes, []string{"vrfA", "vrfB"})
	in := newScopedInstaller(t, backend, cfg)

	entry := testEntry(1, "fd00:100::12", "5f00:1:2:1::")
	if err := in.Install(entry); err != nil {
		t.Fatalf("Install: %v", err)
	}
	scopes[100] = []string{"vrfB"}
	if err := in.Install(entry); err != nil {
		t.Fatalf("Install after scope change: %v", err)
	}
	if len(backend.rules) != 1 || backend.rules[0].VRF != "vrfB" {
		t.Errorf("rules = %+v, want only the vrfB rule", backend.rules)
	}
}

// TestVRFRulePrioritiesAreUnique pins the determinism requirement:
// two policies sharing an endpoint (different colors) and bound to
// the same VRF must not collide on rule priority, or the kernel
// would order them by insertion history.
func TestVRFRulePrioritiesAreUnique(t *testing.T) {
	backend := newFakeBackend()
	backend.vrfs["vrfA"] = true
	cfg := scopedConfig(map[uint32][]string{100: {"vrfA"}, 200: {"vrfA"}}, []string{"vrfA"})
	in := newScopedInstaller(t, backend, cfg)

	e1 := testEntry(1, "fd00:100::12", "5f00:1:2:1::")
	e2 := testEntry(2, "fd00:100::12", "5f00:1:3:1::")
	e2.Policy.Color = 200
	for _, e := range []state.Entry{e1, e2} {
		if err := in.Install(e); err != nil {
			t.Fatalf("Install(plspID %d): %v", e.PlspID, err)
		}
	}
	if len(backend.rules) != 2 {
		t.Fatalf("rules = %+v, want 2", backend.rules)
	}
	if backend.rules[0].Priority == backend.rules[1].Priority {
		t.Errorf("priorities collide at %d for two policies in one VRF", backend.rules[0].Priority)
	}
}

// TestReconcileVRFScopedRules: reconciliation installs the desired
// scoped rules, removes scoped orphans in the managed window, and
// leaves foreign rules alone. A policy whose VRF has disappeared
// is skipped (its stale rule is treated as an orphan and removed).
func TestReconcileVRFScopedRules(t *testing.T) {
	backend := newFakeBackend()
	backend.vrfs["vrfA"] = true
	cfg := scopedConfig(
		map[uint32][]string{100: {"vrfA"}, 300: {"vrfGone"}},
		[]string{"vrfA", "vrfGone"},
	)
	in := newScopedInstaller(t, backend, cfg)

	// Orphan scoped rule from a previous life (table in range,
	// priority in the managed window, nothing in the ledger asks
	// for it), the stale rule of the vrfGone policy, and a foreign
	// rule reconciliation must not touch.
	orphan := Rule{Priority: 150, Dst: netip.MustParsePrefix("fd00:100::99/128"), Table: 103, VRF: "vrfA"}
	stale := Rule{Priority: 100 + 2*2 + 1, Dst: netip.MustParsePrefix("fd00:100::12/128"), Table: 102, VRF: "vrfGone"}
	foreign := Rule{Priority: 0, Dst: netip.MustParsePrefix("fd00:100::1/128"), Table: 254}
	for _, r := range []Rule{orphan, stale, foreign} {
		if err := backend.AddRule(r); err != nil {
			t.Fatalf("seed rule %+v: %v", r, err)
		}
	}

	live := testEntry(1, "fd00:100::12", "5f00:1:2:1::")
	gone := testEntry(2, "fd00:100::12", "5f00:1:3:1::")
	gone.Policy.Color = 300

	rep, err := in.Reconcile([]state.Entry{live, gone})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if rep.RemovedRules != 2 {
		t.Errorf("RemovedRules = %d, want 2 (orphan + stale vrfGone rule)", rep.RemovedRules)
	}
	byVRF := rulesByVRF(backend.rules)
	if _, ok := byVRF["vrfA"]; !ok {
		t.Errorf("rules = %+v, want the desired vrfA rule installed", backend.rules)
	}
	if _, ok := byVRF["vrfGone"]; ok {
		t.Errorf("rules = %+v, the vrfGone rule must be gone", backend.rules)
	}
	foundForeign := false
	for _, r := range backend.rules {
		if r.equal(foreign) {
			foundForeign = true
		}
	}
	if !foundForeign {
		t.Errorf("rules = %+v, the foreign rule must be untouched", backend.rules)
	}
}
