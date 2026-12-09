package pcep

import (
	"fmt"

	wire "github.com/nttcom/pola/pkg/packet/pcep"
	"github.com/nttcom/pola/pkg/table"

	"pathd-srv6/internal/policy"
	"pathd-srv6/internal/state"
)

// Conversion between the wire objects of Pola's codec and the
// daemon's internal policy model. All translation lives in this
// package (the pcep boundary); the rest of the daemon never sees
// wire types (MVP plan §3.1).

// policyFromInitiate converts a decoded PCInitiate (creation form)
// into the internal policy model.
//
// The headend and endpoint come from the END-POINTS object, which
// is authoritative; the ASSOCIATION object carries the same pair
// (its source, and the endpoint in its EXTENDED-ASSOCIATION-ID TLV)
// as a fallback. Color and candidate-path preference come from the
// association, with the LSP object's COLOR TLV as the color
// fallback. This mirrors where Pola itself takes the values when it
// registers the policy from the answering PCRpt (trial result §8.1).
func policyFromInitiate(m *wire.PCInitiateMessage) (policy.Policy, error) {
	p := policy.Policy{Name: m.LSPObject.Name}

	if m.EndpointsObject != nil {
		p.Headend = m.EndpointsObject.SrcAddr
		p.Endpoint = m.EndpointsObject.DstAddr
	}

	var preference uint32
	if a := m.AssociationObject; a != nil {
		if !p.Headend.IsValid() {
			p.Headend = a.AssocSrc
		}
		if ep := a.Endpoint(); !p.Endpoint.IsValid() && ep.IsValid() {
			p.Endpoint = ep
		}
		p.Color = a.Color()
		preference = a.Preference()
	}

	if p.Color == 0 {
		p.Color = m.LSPObject.Color()
	}

	if !p.Headend.IsValid() || !p.Endpoint.IsValid() {
		return p, fmt.Errorf("PCInitiate carries no endpoints (no END-POINTS object and no association source/endpoint)")
	}

	segments, err := segmentsFromERO(m.EroObject)
	if err != nil {
		return p, err
	}
	if len(segments) == 0 {
		// An empty segment list would mean "implicit shortest path",
		// which is ordinary routing, not a policy (design §3.3).
		return p, fmt.Errorf("PCInitiate with an empty segment list is not a policy")
	}

	p.CandidatePaths = []policy.CandidatePath{
		{Preference: preference, Segments: segments},
	}

	return p, nil
}

// segmentsFromERO converts the subobjects of an ERO object into the
// internal segment model. This is the one place where SRv6-specific
// interpretation lives on the receive path (design §3.6): other
// segment kinds are rejected, because this PCC advertises PST=3
// only.
func segmentsFromERO(ero *wire.EroObject) ([]policy.Segment, error) {
	if ero == nil {
		return nil, nil
	}

	var segments []policy.Segment
	for _, seg := range ero.ToSegmentList() {
		s, ok := seg.(table.SegmentSRv6)
		if !ok {
			return nil, fmt.Errorf("unsupported segment type %T: this PCC speaks SRv6 (PST=3) only", seg)
		}

		ps := policy.Segment{
			SID:        s.Sid.Addr(),
			LocalAddr:  s.LocalAddr,
			RemoteAddr: s.RemoteAddr,
			Behavior:   s.Behavior,
			USID:       s.USid,
		}
		if s.Structure != nil {
			ps.Structure = &policy.SIDStructure{
				LocalBlock: s.Structure.LocalBlock,
				LocalNode:  s.Structure.LocalNode,
				LocalFunc:  s.Structure.LocalFunc,
				LocalArg:   s.Structure.LocalArg,
			}
		}
		segments = append(segments, ps)
	}

	return segments, nil
}

// segmentsToTable converts internal segments back into the segment
// type of Pola's codec, for building ERO objects in reports.
func segmentsToTable(segments []policy.Segment) []table.Segment {
	out := make([]table.Segment, 0, len(segments))
	for _, ps := range segments {
		s := table.SegmentSRv6{
			Sid:        table.SRv6SID(ps.SID),
			LocalAddr:  ps.LocalAddr,
			RemoteAddr: ps.RemoteAddr,
			Behavior:   ps.Behavior,
			USid:       ps.USID,
		}
		if ps.Structure != nil {
			s.Structure = &table.SIDStructure{
				LocalBlock: ps.Structure.LocalBlock,
				LocalNode:  ps.Structure.LocalNode,
				LocalFunc:  ps.Structure.LocalFunc,
				LocalArg:   ps.Structure.LocalArg,
			}
		}
		out = append(out, s)
	}
	return out
}

// buildReport assembles the PCRpt state report for a ledger entry.
//
// srpID echoes the SRP-ID of the PCE operation being answered; it
// is 0 for state synchronization reports, where the SRP object is
// omitted. remove marks the final report of a removed policy (the
// R flag of the LSP object, RFC 8231 §7.3).
//
// The report always carries the full registration information
// (trial §7-4 and §8.1): the IPV6-LSP-IDENTIFIERS TLV in the LSP
// object and the SR Policy association object. Both are rebuilt
// from the ledger entry's retained policy fields, so a report
// answering a PCUpdate — which carries neither identifiers nor an
// association on the wire — still registers correctly at the PCE.
// This is the shape the trial's patch 4 proved against Pola.
func buildReport(e state.Entry, srpID uint32, remove bool) (*wire.StateReport, error) {
	p := e.Policy

	color := p.Color
	lsp := wire.NewLSPObject(p.Name, &color, e.PlspID)
	lsp.DFlag = e.Delegated
	if remove {
		lsp.RFlag = true
	}
	// The operational state reflects kernel installation (M3): a
	// policy whose steering routes are installed is reported up.
	// A policy whose installation failed is reported down, which
	// is how the report carries the error state (design section
	// 3.4) for as long as this PCC sends no PCErr. The wire
	// constructor defaults the O flag to up, so the down case
	// must be written explicitly.
	if e.Installed {
		lsp.OFlag = 1 // operational: up (RFC 8231 section 7.3)
	} else {
		lsp.OFlag = 0 // operational: down
	}

	switch {
	case p.Headend.Is6() && p.Endpoint.Is6():
		var extID [16]byte
		copy(extID[:], p.Headend.AsSlice())
		lsp.TLVs = append(lsp.TLVs,
			wire.NewIPv6LSPIdentifiers(p.Headend, p.Endpoint, e.LSPID, 1, extID))
	case p.Headend.Is4() && p.Endpoint.Is4():
		lsp.TLVs = append(lsp.TLVs,
			wire.NewIPv4LSPIdentifiers(p.Headend, p.Endpoint, e.LSPID, 1, 0))
	default:
		return nil, fmt.Errorf("policy %q: headend %v and endpoint %v are not a valid address pair",
			p.Name, p.Headend, p.Endpoint)
	}

	report := &wire.StateReport{LSPObject: lsp}

	if srpID != 0 {
		report.SrpObject = &wire.SrpObject{
			ObjectType: wire.ObjectTypeSRPSRP,
			SrpID:      srpID,
		}
	}

	var preference uint32
	if cp := p.ActiveCandidatePath(); cp != nil {
		preference = cp.Preference
		if len(cp.Segments) > 0 {
			ero, err := wire.NewEroObject(segmentsToTable(cp.Segments))
			if err != nil {
				return nil, fmt.Errorf("build ERO for policy %q: %w", p.Name, err)
			}
			report.EroObject = ero
		}
	}

	assoc, err := wire.NewAssociationObject(p.Headend, p.Endpoint, p.Color, preference)
	if err != nil {
		return nil, fmt.Errorf("build association for policy %q: %w", p.Name, err)
	}
	report.AssociationObjects = []*wire.AssociationObject{assoc}

	return report, nil
}
