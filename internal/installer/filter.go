package installer

import (
	"net/netip"

	"pathd-srv6/internal/policy"
)

// IsOwnSID reports whether sid falls under one of this node's own
// SRv6 locator prefixes. The locator prefix is the selection
// criterion fixed for the own-SID filter (MVP plan section 2, item
// 2): a SID belongs to this node exactly when it is addressed from
// one of the node's locators.
func IsOwnSID(sid netip.Addr, ownLocators []netip.Prefix) bool {
	if !sid.Is6() {
		return false
	}
	for _, loc := range ownLocators {
		if loc.Contains(sid) {
			return true
		}
	}
	return false
}

// PartitionSegments splits a segment list into this node's own SIDs
// and foreign SIDs, preserving order within each class.
//
// This is the gate every local instantiation must pass: only the
// own class may ever be selected for local handling. The trial
// measured why (trial result section 8.3): simple-pcc installed
// every ERO SID — including other nodes' — as its own local SID,
// and the foreign segment endpoint then consumed packets addressed
// to a later segment, breaking forwarding outright. The steering
// installer creates no local SIDs at all, so both classes go into
// the SRH as-is; the partition exists so that the one legitimate
// local case (a Binding SID terminated by this node, plan section
// 2 item 3) can never pick a foreign SID by accident.
func PartitionSegments(segments []policy.Segment, ownLocators []netip.Prefix) (own, foreign []policy.Segment) {
	for _, s := range segments {
		if IsOwnSID(s.SID, ownLocators) {
			own = append(own, s)
		} else {
			foreign = append(foreign, s)
		}
	}
	return own, foreign
}

// OwnSegmentsOnly returns the segments of a list that this node may
// instantiate locally — the own class of PartitionSegments. Any
// future local-SID installation (Binding SID handling) must go
// through this filter rather than consuming a received segment list
// directly.
func OwnSegmentsOnly(segments []policy.Segment, ownLocators []netip.Prefix) []policy.Segment {
	own, _ := PartitionSegments(segments, ownLocators)
	return own
}
