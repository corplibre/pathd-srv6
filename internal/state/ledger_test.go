package state

import (
	"net/netip"
	"testing"

	"pathd-srv6/internal/policy"
)

func testPolicy(name string, color uint32, endpoint string, preference uint32, sids ...string) policy.Policy {
	segments := make([]policy.Segment, 0, len(sids))
	for _, s := range sids {
		segments = append(segments, policy.Segment{SID: netip.MustParseAddr(s)})
	}
	return policy.Policy{
		Name:           name,
		Headend:        netip.MustParseAddr("fd00:100::2"),
		Endpoint:       netip.MustParseAddr(endpoint),
		Color:          color,
		CandidatePaths: []policy.CandidatePath{{Preference: preference, Segments: segments}},
	}
}

func TestCreateAssignsPlspIDs(t *testing.T) {
	l := NewLedger()

	e1 := l.Create(testPolicy("a", 100, "fd00:100::3", 100, "5f00:1:2:1::"), true)
	e2 := l.Create(testPolicy("b", 200, "fd00:100::4", 100, "5f00:1:2:1::"), true)

	if e1.PlspID != 1 || e2.PlspID != 2 {
		t.Errorf("assigned PLSP-IDs = %d, %d, want 1, 2", e1.PlspID, e2.PlspID)
	}
	if e1.LSPID != 1 {
		t.Errorf("LSPID = %d, want 1", e1.LSPID)
	}
	if !e1.Delegated {
		t.Error("Delegated = false, want true")
	}
	if l.Len() != 2 {
		t.Errorf("Len = %d, want 2", l.Len())
	}

	got, ok := l.Get(2)
	if !ok || got.Policy.Name != "b" {
		t.Errorf("Get(2) = %+v, %v, want policy b", got, ok)
	}
	if _, ok := l.Get(99); ok {
		t.Error("Get(99) found, want not found")
	}

	byKey, ok := l.FindByKey(testPolicy("x", 100, "fd00:100::3", 0).Key())
	if !ok || byKey.PlspID != 1 {
		t.Errorf("FindByKey = %+v, %v, want PLSP-ID 1", byKey, ok)
	}
}

func TestCreateSameKeyKeepsPlspID(t *testing.T) {
	l := NewLedger()

	e1 := l.Create(testPolicy("a", 100, "fd00:100::3", 100, "5f00:1:2:1::"), true)
	e2 := l.Create(testPolicy("a", 100, "fd00:100::3", 100, "5f00:1:3:1::"), true)

	if e2.PlspID != e1.PlspID {
		t.Errorf("re-create assigned PLSP-ID %d, want the retained %d", e2.PlspID, e1.PlspID)
	}
	if l.Len() != 1 {
		t.Errorf("Len = %d, want 1", l.Len())
	}
	got, _ := l.Get(e1.PlspID)
	if sid := got.Policy.CandidatePaths[0].Segments[0].SID; sid != netip.MustParseAddr("5f00:1:3:1::") {
		t.Errorf("segment after re-create = %v, want 5f00:1:3:1::", sid)
	}
}

func TestUpdateSegmentsTouchesActivePathOnly(t *testing.T) {
	l := NewLedger()

	p := testPolicy("a", 100, "fd00:100::3", 100, "5f00:1:2:1::")
	p.CandidatePaths = append(p.CandidatePaths, policy.CandidatePath{
		Preference: 200,
		Segments:   []policy.Segment{{SID: netip.MustParseAddr("5f00:1:9:1::")}},
	})
	e := l.Create(p, true)

	newSegs := []policy.Segment{
		{SID: netip.MustParseAddr("5f00:1:2:1::")},
		{SID: netip.MustParseAddr("5f00:1:3:1::")},
	}
	updated, ok := l.UpdateSegments(e.PlspID, newSegs)
	if !ok {
		t.Fatal("UpdateSegments: policy not found")
	}

	// The preference-200 path is active, so it is the one replaced.
	if got := updated.Policy.CandidatePaths[1].Segments; len(got) != 2 {
		t.Errorf("active path segments = %d, want 2", len(got))
	}
	if got := updated.Policy.CandidatePaths[0].Segments; len(got) != 1 {
		t.Errorf("inactive path segments = %d, want 1 (untouched)", len(got))
	}
	// Retained identity must survive an update.
	if updated.Policy.Color != 100 || updated.Policy.Endpoint != netip.MustParseAddr("fd00:100::3") {
		t.Errorf("identity after update = color %d endpoint %v, want 100 / fd00:100::3",
			updated.Policy.Color, updated.Policy.Endpoint)
	}

	if _, ok := l.UpdateSegments(99, newSegs); ok {
		t.Error("UpdateSegments(99) succeeded, want not found")
	}
}

func TestRemoveLifecycleAndNoIDReuse(t *testing.T) {
	l := NewLedger()

	e1 := l.Create(testPolicy("a", 100, "fd00:100::3", 100, "5f00:1:2:1::"), true)
	l.Create(testPolicy("b", 200, "fd00:100::4", 100, "5f00:1:2:1::"), true)

	removed, ok := l.Remove(e1.PlspID)
	if !ok {
		t.Fatal("Remove: policy not found")
	}
	if removed.Policy.Name != "a" {
		t.Errorf("removed policy = %q, want a (the removal report needs the last state)", removed.Policy.Name)
	}
	if l.Len() != 1 {
		t.Errorf("Len = %d, want 1", l.Len())
	}
	if _, ok := l.Get(e1.PlspID); ok {
		t.Error("removed policy still in ledger")
	}
	if _, ok := l.Remove(e1.PlspID); ok {
		t.Error("second Remove succeeded, want not found")
	}

	e3 := l.Create(testPolicy("c", 300, "fd00:100::5", 100, "5f00:1:2:1::"), true)
	if e3.PlspID == e1.PlspID {
		t.Errorf("PLSP-ID %d reused after removal; IDs must not be reused", e3.PlspID)
	}
}

func TestListIsInPlspIDOrder(t *testing.T) {
	l := NewLedger()
	l.Create(testPolicy("a", 100, "fd00:100::3", 100, "5f00:1:2:1::"), true)
	l.Create(testPolicy("b", 200, "fd00:100::4", 100, "5f00:1:2:1::"), true)
	l.Create(testPolicy("c", 300, "fd00:100::5", 100, "5f00:1:2:1::"), true)
	l.Remove(2)

	entries := l.List()
	if len(entries) != 2 || entries[0].PlspID != 1 || entries[1].PlspID != 3 {
		t.Errorf("List = %+v, want PLSP-IDs [1 3]", entries)
	}
}
