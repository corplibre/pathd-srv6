package policy

import (
	"net/netip"
	"testing"
)

func TestActiveCandidatePathPicksHighestPreference(t *testing.T) {
	p := &Policy{
		Name:     "p",
		Headend:  netip.MustParseAddr("fd00:100::2"),
		Endpoint: netip.MustParseAddr("fd00:100::3"),
		Color:    100,
		CandidatePaths: []CandidatePath{
			{Preference: 100, Segments: []Segment{{SID: netip.MustParseAddr("5f00:1:2:1::")}}},
			{Preference: 200, Segments: []Segment{{SID: netip.MustParseAddr("5f00:1:3:1::")}}},
			{Preference: 50},
		},
	}

	cp := p.ActiveCandidatePath()
	if cp == nil {
		t.Fatal("ActiveCandidatePath = nil, want the preference-200 path")
	}
	if cp.Preference != 200 {
		t.Errorf("active preference = %d, want 200", cp.Preference)
	}
	if got := p.ActiveCandidateIndex(); got != 1 {
		t.Errorf("ActiveCandidateIndex = %d, want 1", got)
	}
}

func TestActiveCandidatePathEmpty(t *testing.T) {
	p := &Policy{}
	if cp := p.ActiveCandidatePath(); cp != nil {
		t.Errorf("ActiveCandidatePath = %+v, want nil for a policy without candidate paths", cp)
	}
	if got := p.ActiveCandidateIndex(); got != -1 {
		t.Errorf("ActiveCandidateIndex = %d, want -1", got)
	}
}

func TestPolicyKey(t *testing.T) {
	p := &Policy{
		Headend:  netip.MustParseAddr("fd00:100::2"),
		Endpoint: netip.MustParseAddr("fd00:100::3"),
		Color:    100,
	}
	want := Key{
		Headend:  netip.MustParseAddr("fd00:100::2"),
		Color:    100,
		Endpoint: netip.MustParseAddr("fd00:100::3"),
	}
	if got := p.Key(); got != want {
		t.Errorf("Key = %+v, want %+v", got, want)
	}
}
