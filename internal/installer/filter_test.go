package installer

import (
	"net/netip"
	"testing"

	"pathd-srv6/internal/policy"
)

func TestIsOwnSID(t *testing.T) {
	locators := []netip.Prefix{
		netip.MustParsePrefix("5f00:1:1::/48"),
		netip.MustParsePrefix("5f00:2:1::/48"),
	}
	cases := []struct {
		sid  string
		want bool
	}{
		{"5f00:1:1:1::", true},     // own End SID
		{"5f00:1:1:ffff::1", true}, // anywhere under the locator
		{"5f00:2:1:1::", true},     // second locator
		{"5f00:1:2:1::", false},    // another node's locator (trial section 8.3)
		{"5f00:1:3:1::", false},    // another node's locator
		{"fd00:100::1", false},     // underlay address, not a SID of ours
		{"2001:db8::1", false},     // unrelated
		{"192.0.2.1", false},       // IPv4 is never an SRv6 SID of ours
	}
	for _, c := range cases {
		if got := IsOwnSID(netip.MustParseAddr(c.sid), locators); got != c.want {
			t.Errorf("IsOwnSID(%s) = %v, want %v", c.sid, got, c.want)
		}
	}
	if IsOwnSID(netip.MustParseAddr("5f00:1:1:1::"), nil) {
		t.Error("IsOwnSID with no locators = true, want false")
	}
}

func TestPartitionSegments(t *testing.T) {
	locators := []netip.Prefix{netip.MustParsePrefix("5f00:1:1::/48")}
	segments := []policy.Segment{
		{SID: netip.MustParseAddr("5f00:1:2:1::")}, // foreign (next node)
		{SID: netip.MustParseAddr("5f00:1:1:1::")}, // own
		{SID: netip.MustParseAddr("5f00:1:4:1::")}, // foreign
		{SID: netip.MustParseAddr("5f00:1:6:1::")}, // foreign (egress)
	}
	own, foreign := PartitionSegments(segments, locators)
	if len(own) != 1 || own[0].SID != netip.MustParseAddr("5f00:1:1:1::") {
		t.Errorf("own = %v, want only the own SID", own)
	}
	if len(foreign) != 3 {
		t.Errorf("foreign = %v, want the three other nodes' SIDs", foreign)
	}
	if got := OwnSegmentsOnly(segments, locators); len(got) != 1 {
		t.Errorf("OwnSegmentsOnly = %v, want one segment", got)
	}
}
