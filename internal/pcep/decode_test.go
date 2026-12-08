package pcep

import (
	"bytes"
	"net/netip"
	"testing"

	wire "github.com/nttcom/pola/pkg/packet/pcep"
	"github.com/nttcom/pola/pkg/table"
)

// messageBody strips the PCEP common header from a serialized
// message, returning the body the session layer hands to the
// handler.
func messageBody(t *testing.T, b []byte) []byte {
	t.Helper()

	_, body, err := ReadMessage(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	return body
}

func srv6Segments(headend netip.Addr, sids ...string) []table.Segment {
	segs := make([]table.Segment, 0, len(sids))
	for _, s := range sids {
		segs = append(segs, table.SegmentSRv6{
			Sid:       table.SRv6SID(netip.MustParseAddr(s)),
			LocalAddr: headend,
		})
	}
	return segs
}

func testSRPolicy() table.SRPolicy {
	headend := netip.MustParseAddr("fd00:100::2")
	return table.SRPolicy{
		Headend:  headend,
		Endpoint: netip.MustParseAddr("fd00:100::3"),
		Color:    100,
		Name:     "trial-r2-end",
		SegmentList: srv6Segments(headend,
			"5f00:1:2:1::"),
		CandidatePath: table.CandidatePath{Preference: 100},
	}
}

// TestDecodePCInitiateCreate round-trips a PCInitiate in the form
// Pola sends it (built by Pola's own constructor) through the
// receive framing.
func TestDecodePCInitiateCreate(t *testing.T) {
	msg, err := wire.NewPCInitiateMessage(7, testSRPolicy())
	if err != nil {
		t.Fatalf("NewPCInitiateMessage: %v", err)
	}
	b, err := msg.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}

	got, err := DecodePCInitiate(messageBody(t, b))
	if err != nil {
		t.Fatalf("DecodePCInitiate: %v", err)
	}

	if got.SrpObject.SrpID != 7 {
		t.Errorf("SRP-ID = %d, want 7", got.SrpObject.SrpID)
	}
	if got.SrpObject.RFlag {
		t.Error("SRP R flag set on a creation message")
	}
	if got.LSPObject.Name != "trial-r2-end" {
		t.Errorf("LSP name = %q, want trial-r2-end", got.LSPObject.Name)
	}
	if got.LSPObject.PlspID != 0 {
		t.Errorf("PLSP-ID = %d, want 0 on instantiation (RFC 8281 §5.3.1)", got.LSPObject.PlspID)
	}
	if !got.LSPObject.DFlag {
		t.Error("LSP D flag clear, want delegation offered")
	}
	if got.EndpointsObject == nil {
		t.Fatal("END-POINTS object lost in decode")
	}
	if got.EndpointsObject.SrcAddr != netip.MustParseAddr("fd00:100::2") ||
		got.EndpointsObject.DstAddr != netip.MustParseAddr("fd00:100::3") {
		t.Errorf("endpoints = %v -> %v, want fd00:100::2 -> fd00:100::3",
			got.EndpointsObject.SrcAddr, got.EndpointsObject.DstAddr)
	}
	if got.AssociationObject == nil {
		t.Fatal("ASSOCIATION object lost in decode")
	}
	if c := got.AssociationObject.Color(); c != 100 {
		t.Errorf("association color = %d, want 100", c)
	}
	if p := got.AssociationObject.Preference(); p != 100 {
		t.Errorf("association preference = %d, want 100", p)
	}
	if ep := got.AssociationObject.Endpoint(); ep != netip.MustParseAddr("fd00:100::3") {
		t.Errorf("association endpoint = %v, want fd00:100::3", ep)
	}
	if got.EroObject == nil || len(got.EroObject.EroSubobjects) != 1 {
		t.Fatalf("ERO = %+v, want exactly one subobject", got.EroObject)
	}
}

// TestDecodePCInitiateDelete checks the delete form: SRP R flag
// set, policy identified by PLSP-ID only.
func TestDecodePCInitiateDelete(t *testing.T) {
	pol := testSRPolicy()
	pol.PlspID = 5

	msg, err := wire.NewPCInitiateDeleteMessage(9, pol)
	if err != nil {
		t.Fatalf("NewPCInitiateDeleteMessage: %v", err)
	}
	b, err := msg.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}

	got, err := DecodePCInitiate(messageBody(t, b))
	if err != nil {
		t.Fatalf("DecodePCInitiate: %v", err)
	}

	if !got.SrpObject.RFlag {
		t.Error("SRP R flag clear on a delete message")
	}
	if got.SrpObject.SrpID != 9 {
		t.Errorf("SRP-ID = %d, want 9", got.SrpObject.SrpID)
	}
	if got.LSPObject.PlspID != 5 {
		t.Errorf("PLSP-ID = %d, want 5", got.LSPObject.PlspID)
	}
	if got.EndpointsObject != nil || got.AssociationObject != nil {
		t.Error("delete form unexpectedly carries END-POINTS or ASSOCIATION")
	}
}

// TestDecodePCUpdate round-trips a PCUpdate: SRP + LSP + ERO only.
func TestDecodePCUpdate(t *testing.T) {
	pol := testSRPolicy()
	pol.PlspID = 3
	pol.SegmentList = srv6Segments(pol.Headend, "5f00:1:2:1::", "5f00:1:3:1::")

	msg, err := wire.NewPCUpdMessage(11, pol)
	if err != nil {
		t.Fatalf("NewPCUpdMessage: %v", err)
	}
	b, err := msg.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}

	got, err := DecodePCUpdate(messageBody(t, b))
	if err != nil {
		t.Fatalf("DecodePCUpdate: %v", err)
	}

	if got.SrpObject.SrpID != 11 {
		t.Errorf("SRP-ID = %d, want 11", got.SrpObject.SrpID)
	}
	if got.LSPObject.PlspID != 3 {
		t.Errorf("PLSP-ID = %d, want 3", got.LSPObject.PlspID)
	}

	segments, err := segmentsFromERO(got.EroObject)
	if err != nil {
		t.Fatalf("segmentsFromERO: %v", err)
	}
	if len(segments) != 2 ||
		segments[0].SID != netip.MustParseAddr("5f00:1:2:1::") ||
		segments[1].SID != netip.MustParseAddr("5f00:1:3:1::") {
		t.Errorf("segments = %+v, want [5f00:1:2:1:: 5f00:1:3:1::]", segments)
	}
}

// TestDecodeRejectsTruncated makes sure truncated bodies fail
// instead of decoding garbage.
func TestDecodeRejectsTruncated(t *testing.T) {
	msg, err := wire.NewPCInitiateMessage(7, testSRPolicy())
	if err != nil {
		t.Fatalf("NewPCInitiateMessage: %v", err)
	}
	b, err := msg.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	body := messageBody(t, b)

	if _, err := DecodePCInitiate(body[:len(body)-3]); err == nil {
		t.Error("expected error for a truncated PCInitiate body")
	}
	if _, err := DecodePCInitiate(nil); err == nil {
		t.Error("expected error for an empty PCInitiate body")
	}
	if _, err := DecodePCUpdate(nil); err == nil {
		t.Error("expected error for an empty PCUpdate body")
	}
}
