package installer

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"

	"pathd-srv6/internal/policy"
	"pathd-srv6/internal/state"
)

// fakeBackend is an in-memory Backend with kernel-like strictness:
// duplicate adds fail, deletes of missing entries fail, and errors
// can be injected for rollback tests.
type fakeBackend struct {
	mu            sync.Mutex
	routes        map[int][]Route
	rules         []Rule
	vrfs          map[string]bool // VRF devices that "exist"
	probeEncapErr error
	probeRedErr   error
	addRouteErr   error // one-shot
	addRuleErr    error // one-shot
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{routes: make(map[int][]Route), vrfs: make(map[string]bool)}
}

func (f *fakeBackend) AddRoute(r Route) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.addRouteErr != nil {
		err := f.addRouteErr
		f.addRouteErr = nil
		return err
	}
	for _, existing := range f.routes[r.Table] {
		if existing.Dst == r.Dst {
			return errors.New("file exists")
		}
	}
	f.routes[r.Table] = append(f.routes[r.Table], r)
	return nil
}

func (f *fakeBackend) DelRoute(r Route) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	list := f.routes[r.Table]
	for i, existing := range list {
		if existing.Dst == r.Dst {
			f.routes[r.Table] = append(list[:i], list[i+1:]...)
			return nil
		}
	}
	return errors.New("no such route")
}

func (f *fakeBackend) ListRoutes(table int) ([]Route, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Route(nil), f.routes[table]...), nil
}

func (f *fakeBackend) AddRule(r Rule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.addRuleErr != nil {
		err := f.addRuleErr
		f.addRuleErr = nil
		return err
	}
	for _, existing := range f.rules {
		if existing.equal(r) {
			return errors.New("file exists")
		}
	}
	f.rules = append(f.rules, r)
	return nil
}

func (f *fakeBackend) DelRule(r Rule) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i, existing := range f.rules {
		if existing.equal(r) {
			f.rules = append(f.rules[:i], f.rules[i+1:]...)
			return nil
		}
	}
	return errors.New("no such rule")
}

func (f *fakeBackend) ListRules() ([]Rule, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Rule(nil), f.rules...), nil
}

func (f *fakeBackend) Probe(mode Mode, _ int) error {
	if mode == ModeEncapRed {
		return f.probeRedErr
	}
	return f.probeEncapErr
}

func (f *fakeBackend) CheckVRF(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.vrfs[name] {
		return fmt.Errorf("%w: %q", ErrNoSuchVRF, name)
	}
	return nil
}

func (f *fakeBackend) allRoutes() []Route {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []Route
	for _, list := range f.routes {
		out = append(out, list...)
	}
	return out
}

func testConfig() Config {
	return Config{
		TableBase:        100,
		TableRange:       4,
		RulePriorityBase: 1000,
		OwnLocators:      []netip.Prefix{netip.MustParsePrefix("5f00:1:1::/48")},
		Mode:             "auto",
	}
}

func testEntry(plspID uint32, endpoint string, sids ...string) state.Entry {
	segments := make([]policy.Segment, 0, len(sids))
	for _, s := range sids {
		segments = append(segments, policy.Segment{SID: netip.MustParseAddr(s)})
	}
	return state.Entry{
		PlspID: plspID,
		Policy: policy.Policy{
			Name:     "test-policy",
			Headend:  netip.MustParseAddr("fd00:100::1"),
			Endpoint: netip.MustParseAddr(endpoint),
			Color:    100,
			CandidatePaths: []policy.CandidatePath{
				{Preference: 100, Segments: segments},
			},
		},
		Delegated: true,
	}
}

func newTestInstaller(t *testing.T, backend Backend) *Installer {
	t.Helper()
	in := New(backend, testConfig(), nil)
	if _, err := in.DetectMode(); err != nil {
		t.Fatalf("DetectMode: %v", err)
	}
	return in
}

// TestDetectModeAutoSelectsEncap pins the M3 measurement: even
// when H.Encaps.Red is installable, auto selects H.Encaps, because
// reduced-SRH forwarding depends on the segment endpoints'
// kernels, which a headend probe cannot see.
func TestDetectModeAutoSelectsEncap(t *testing.T) {
	in := New(newFakeBackend(), testConfig(), nil)
	mode, err := in.DetectMode()
	if err != nil {
		t.Fatalf("DetectMode: %v", err)
	}
	if mode != ModeEncap {
		t.Fatalf("mode = %v, want %v", mode, ModeEncap)
	}
}

func TestDetectModeAutoToleratesMissingRed(t *testing.T) {
	backend := newFakeBackend()
	backend.probeRedErr = errors.New("operation not supported")
	in := New(backend, testConfig(), nil)
	mode, err := in.DetectMode()
	if err != nil {
		t.Fatalf("DetectMode: %v", err)
	}
	if mode != ModeEncap {
		t.Fatalf("mode = %v, want %v", mode, ModeEncap)
	}
}

func TestDetectModeRequiresWorkingEncap(t *testing.T) {
	backend := newFakeBackend()
	backend.probeEncapErr = errors.New("operation not supported")
	in := New(backend, testConfig(), nil)
	if _, err := in.DetectMode(); err == nil {
		t.Fatal("DetectMode succeeded, want error when even H.Encaps is not installable")
	}
}

func TestDetectModeRedRequired(t *testing.T) {
	backend := newFakeBackend()
	backend.probeRedErr = errors.New("operation not supported")
	cfg := testConfig()
	cfg.Mode = "red"
	in := New(backend, cfg, nil)
	if _, err := in.DetectMode(); err == nil {
		t.Fatal("DetectMode succeeded, want error when red is required but unsupported")
	}
}

func TestInstallProgramsRouteAndRule(t *testing.T) {
	backend := newFakeBackend()
	in := newTestInstaller(t, backend)

	e := testEntry(1, "fd00:100::12", "5f00:1:2:1::", "5f00:1:4:1::", "5f00:1:6:1::")
	if err := in.Install(e); err != nil {
		t.Fatalf("Install: %v", err)
	}

	routes := backend.allRoutes()
	if len(routes) != 1 {
		t.Fatalf("routes = %v, want exactly one", routes)
	}
	got := routes[0]
	if got.Table != 101 {
		t.Errorf("route table = %d, want 101 (base 100 + plspID 1)", got.Table)
	}
	if got.Dst != netip.MustParsePrefix("fd00:100::12/128") {
		t.Errorf("route dst = %v, want fd00:100::12/128", got.Dst)
	}
	wantSegs := []netip.Addr{
		netip.MustParseAddr("5f00:1:2:1::"),
		netip.MustParseAddr("5f00:1:4:1::"),
		netip.MustParseAddr("5f00:1:6:1::"),
	}
	if len(got.Segments) != len(wantSegs) {
		t.Fatalf("route segments = %v, want %v", got.Segments, wantSegs)
	}
	for i := range wantSegs {
		if got.Segments[i] != wantSegs[i] {
			t.Errorf("segment %d = %v, want %v", i, got.Segments[i], wantSegs[i])
		}
	}
	if got.Mode != ModeEncap {
		t.Errorf("route mode = %v, want %v (auto selects H.Encaps)", got.Mode, ModeEncap)
	}

	rules, _ := backend.ListRules()
	if len(rules) != 1 {
		t.Fatalf("rules = %v, want exactly one", rules)
	}
	if rules[0].Priority != 1001 || rules[0].Table != 101 ||
		rules[0].Dst != netip.MustParsePrefix("fd00:100::12/128") {
		t.Errorf("rule = %+v, want priority 1001, dst fd00:100::12/128, table 101", rules[0])
	}
}

func TestInstallReplaceRemovesOldSegmentList(t *testing.T) {
	backend := newFakeBackend()
	in := newTestInstaller(t, backend)

	v1 := testEntry(1, "fd00:100::12", "5f00:1:2:1::")
	if err := in.Install(v1); err != nil {
		t.Fatalf("Install v1: %v", err)
	}
	v2 := testEntry(1, "fd00:100::12", "5f00:1:3:1::", "5f00:1:5:1::")
	if err := in.Install(v2); err != nil {
		t.Fatalf("Install v2: %v", err)
	}

	routes := backend.allRoutes()
	if len(routes) != 1 {
		t.Fatalf("routes = %v, want exactly one after replace", routes)
	}
	if len(routes[0].Segments) != 2 || routes[0].Segments[0] != netip.MustParseAddr("5f00:1:3:1::") {
		t.Errorf("route segments = %v, want the v2 list", routes[0].Segments)
	}
	rules, _ := backend.ListRules()
	if len(rules) != 1 {
		t.Errorf("rules = %v, want exactly one after replace", rules)
	}
}

func TestInstallRollsBackOnRuleFailure(t *testing.T) {
	backend := newFakeBackend()
	backend.addRuleErr = errors.New("no memory")
	in := newTestInstaller(t, backend)

	e := testEntry(1, "fd00:100::12", "5f00:1:2:1::")
	if err := in.Install(e); err == nil {
		t.Fatal("Install succeeded, want error from rule install")
	}
	if routes := backend.allRoutes(); len(routes) != 0 {
		t.Errorf("routes after rollback = %v, want none", routes)
	}
}

func TestInstallRejectsUninstallablePolicies(t *testing.T) {
	backend := newFakeBackend()
	in := newTestInstaller(t, backend)

	if err := in.Install(testEntry(1, "fd00:100::12")); err == nil {
		t.Error("Install with empty segment list succeeded, want error")
	}
	v4 := testEntry(2, "192.0.2.1", "5f00:1:2:1::")
	if err := in.Install(v4); err == nil {
		t.Error("Install with IPv4 endpoint succeeded, want error")
	}
}

func TestRemoveIsIdempotent(t *testing.T) {
	backend := newFakeBackend()
	in := newTestInstaller(t, backend)

	e := testEntry(1, "fd00:100::12", "5f00:1:2:1::")
	if err := in.Install(e); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if err := in.Remove(e); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := in.Remove(e); err != nil {
		t.Fatalf("second Remove: %v", err)
	}
	if routes := backend.allRoutes(); len(routes) != 0 {
		t.Errorf("routes = %v, want none", routes)
	}
	if rules, _ := backend.ListRules(); len(rules) != 0 {
		t.Errorf("rules = %v, want none", rules)
	}
}

func TestRemoveAfterRestartFindsRoutesByPlacement(t *testing.T) {
	backend := newFakeBackend()
	first := newTestInstaller(t, backend)
	e := testEntry(1, "fd00:100::12", "5f00:1:2:1::")
	if err := first.Install(e); err != nil {
		t.Fatalf("Install: %v", err)
	}

	// A restarted daemon has no in-memory record of the install;
	// removal must find the routes by their deterministic table
	// and rule placement.
	second := New(backend, testConfig(), nil)
	if err := second.Remove(e); err != nil {
		t.Fatalf("Remove after restart: %v", err)
	}
	if routes := backend.allRoutes(); len(routes) != 0 {
		t.Errorf("routes = %v, want none", routes)
	}
	if rules, _ := backend.ListRules(); len(rules) != 0 {
		t.Errorf("rules = %v, want none", rules)
	}
}

func TestReconcileCleansOrphansAndFixesStaleRoutes(t *testing.T) {
	backend := newFakeBackend()
	in := newTestInstaller(t, backend)

	entryA := testEntry(1, "fd00:100::12", "5f00:1:2:1::")
	entryB := testEntry(2, "fd00:100::13", "5f00:1:3:1::")

	// Kernel state before reconcile:
	// - entryA installed correctly,
	// - entryB installed with a stale segment list and no rule,
	// - an orphan route and rule from a dead policy,
	// - an unrelated route and rule outside the managed range.
	routeA, rulesA, err := in.desired(entryA)
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.AddRoute(routeA); err != nil {
		t.Fatal(err)
	}
	for _, ruleA := range rulesA {
		if err := backend.AddRule(ruleA); err != nil {
			t.Fatal(err)
		}
	}
	staleB := Route{Table: 102, Dst: netip.MustParsePrefix("fd00:100::13/128"),
		Segments: []netip.Addr{netip.MustParseAddr("5f00:1:9:1::")}, Mode: ModeEncap}
	if err := backend.AddRoute(staleB); err != nil {
		t.Fatal(err)
	}
	orphanRoute := Route{Table: 103, Dst: netip.MustParsePrefix("fd00:100::99/128"),
		Segments: []netip.Addr{netip.MustParseAddr("5f00:1:2:1::")}, Mode: ModeEncap}
	if err := backend.AddRoute(orphanRoute); err != nil {
		t.Fatal(err)
	}
	orphanRule := Rule{Priority: 1050, Dst: netip.MustParsePrefix("fd00:100::99/128"), Table: 103}
	if err := backend.AddRule(orphanRule); err != nil {
		t.Fatal(err)
	}
	outsideRoute := Route{Table: 999, Dst: netip.MustParsePrefix("2001:db8::1/128"),
		Segments: []netip.Addr{netip.MustParseAddr("2001:db8::2")}, Mode: ModeEncap}
	backend.routes[999] = []Route{outsideRoute}
	outsideRule := Rule{Priority: 10, Dst: netip.MustParsePrefix("2001:db8::/32"), Table: 254}
	backend.rules = append(backend.rules, outsideRule)

	rep, err := in.Reconcile([]state.Entry{entryA, entryB})
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if rep.RemovedRoutes != 1 {
		t.Errorf("RemovedRoutes = %d, want 1 (orphan)", rep.RemovedRoutes)
	}
	if rep.FixedRoutes != 1 {
		t.Errorf("FixedRoutes = %d, want 1 (stale B)", rep.FixedRoutes)
	}
	if rep.RemovedRules != 1 {
		t.Errorf("RemovedRules = %d, want 1 (orphan)", rep.RemovedRules)
	}
	if rep.AddedRules != 1 {
		t.Errorf("AddedRules = %d, want 1 (missing rule for B)", rep.AddedRules)
	}

	// Final kernel state: exactly A's and B's desired routes, the
	// untouched outside route, and rules for A and B plus the
	// untouched outside rule.
	routes := backend.allRoutes()
	if len(routes) != 3 {
		t.Fatalf("routes = %v, want A + B + outside", routes)
	}
	rules, _ := backend.ListRules()
	if len(rules) != 3 {
		t.Fatalf("rules = %v, want A + B + outside", rules)
	}
	routesB, _ := backend.ListRoutes(102)
	if len(routesB) != 1 || len(routesB[0].Segments) != 1 ||
		routesB[0].Segments[0] != netip.MustParseAddr("5f00:1:3:1::") {
		t.Errorf("B route after reconcile = %v, want the desired segment list", routesB)
	}
}

func TestReconcileEmptyLedgerRemovesEverythingManaged(t *testing.T) {
	backend := newFakeBackend()
	in := newTestInstaller(t, backend)

	e := testEntry(1, "fd00:100::12", "5f00:1:2:1::")
	if err := in.Install(e); err != nil {
		t.Fatalf("Install: %v", err)
	}

	rep, err := in.Reconcile(nil)
	if err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	if rep.RemovedRoutes != 1 || rep.RemovedRules != 1 {
		t.Errorf("report = %+v, want one route and one rule removed", rep)
	}
	if routes := backend.allRoutes(); len(routes) != 0 {
		t.Errorf("routes = %v, want none", routes)
	}
}
