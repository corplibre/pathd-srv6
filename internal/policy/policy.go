package policy

import "net/netip"

// Key identifies an SR Policy (RFC 9256 §2.1): the tuple of headend,
// color, and endpoint. The headend is always this node for policies
// this PCC holds, but it is kept in the key so the model does not
// bake that assumption in.
type Key struct {
	Headend  netip.Addr
	Color    uint32
	Endpoint netip.Addr
}

// SIDStructure mirrors the SRv6 SID structure of RFC 9603 §4.3.1:
// the locator block, locator node, function, and argument lengths
// of a SID, in bits.
type SIDStructure struct {
	LocalBlock uint8
	LocalNode  uint8
	LocalFunc  uint8
	LocalArg   uint8
}

// Segment is one entry of a candidate path's segment list.
//
// For SRv6 (PST=3) a segment is an SRv6 SID with an optional node
// address identifier (NAI): LocalAddr is the address of the node
// that owns the SID, RemoteAddr the address of the adjacent node
// for adjacency SIDs. Behavior is the endpoint behavior code
// (RFC 9603 §4.3.1); zero means unknown. USID marks a micro-SID.
//
// The model is deliberately free of wire types: translation between
// PCEP ERO subobjects and this model happens at the pcep boundary
// only (see internal/pcep), so other path setup types can be added
// without touching the ledger or the installer.
type Segment struct {
	SID        netip.Addr
	LocalAddr  netip.Addr
	RemoteAddr netip.Addr
	Behavior   uint16
	Structure  *SIDStructure
	USID       bool
}

// CandidatePath is one candidate path of a policy (RFC 9256 §2.7).
// The candidate path with the highest Preference is the active one.
type CandidatePath struct {
	Preference uint32
	Segments   []Segment
}

// Policy is the internal model of one SR Policy as last signaled by
// the PCE.
type Policy struct {
	Name           string
	Headend        netip.Addr
	Endpoint       netip.Addr
	Color          uint32
	CandidatePaths []CandidatePath
}

// Key returns the policy's identity.
func (p Policy) Key() Key {
	return Key{Headend: p.Headend, Color: p.Color, Endpoint: p.Endpoint}
}

// ActiveCandidatePath returns the candidate path with the highest
// preference, or nil when the policy has none.
func (p *Policy) ActiveCandidatePath() *CandidatePath {
	if i := p.ActiveCandidateIndex(); i >= 0 {
		return &p.CandidatePaths[i]
	}
	return nil
}

// ActiveCandidateIndex returns the index of the active candidate
// path (highest preference; the first one wins ties), or -1.
func (p *Policy) ActiveCandidateIndex() int {
	best := -1
	for i := range p.CandidatePaths {
		if best < 0 || p.CandidatePaths[i].Preference > p.CandidatePaths[best].Preference {
			best = i
		}
	}
	return best
}
