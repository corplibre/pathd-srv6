package pcep

import (
	"bytes"
	"net/netip"
	"testing"

	wire "github.com/nttcom/pola/pkg/packet/pcep"
	"github.com/nttcom/pola/pkg/table"
)

func decodePCRpt(t *testing.T, b []byte) *wire.PCRptMessage {
	t.Helper()

	msgType, body, err := ReadMessage(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	if msgType != wire.MessageTypeReport {
		t.Fatalf("message type = %v, want Report", msgType)
	}

	var m wire.PCRptMessage
	if err := m.DecodeFromBytes(body); err != nil {
		t.Fatalf("PCRpt DecodeFromBytes: %v", err)
	}

	return &m
}

// TestSerializePCRptEndOfSync checks the end-of-sync marker framing:
// a PCRpt carrying a single report whose LSP object has PLSP-ID 0.
// The trial measured this exact message as 12 bytes on the wire.
func TestSerializePCRptEndOfSync(t *testing.T) {
	b, err := SerializePCRpt(EndOfSyncReport())
	if err != nil {
		t.Fatalf("SerializePCRpt: %v", err)
	}

	if len(b) != 12 {
		t.Errorf("end-of-sync PCRpt = %d bytes, want 12 (header 4 + LSP object 8)", len(b))
	}

	m := decodePCRpt(t, b)
	if len(m.StateReports) != 1 {
		t.Fatalf("state reports = %d, want 1", len(m.StateReports))
	}
	if got := m.StateReports[0].LSPObject.PlspID; got != 0 {
		t.Errorf("PLSP-ID = %d, want 0 (end-of-sync marker)", got)
	}
}

// TestSerializePCRptFullReport round-trips a report in the shape M2
// will send for a registered SR Policy: SRP + LSP (with the
// IPV6-LSP-IDENTIFIERS TLV) + ERO + SR Policy association, decoded by
// Pola's own PCRpt decoder.
func TestSerializePCRptFullReport(t *testing.T) {
	headend := netip.MustParseAddr("fd00:100::2")
	endpoint := netip.MustParseAddr("fd00:100::3")
	sid := netip.MustParseAddr("5f00:1:2:1::")
	color := uint32(100)

	lsp := wire.NewLSPObject("trial-r2-end", &color, 1)
	var extID [16]byte
	copy(extID[:], headend.AsSlice())
	lsp.TLVs = append(lsp.TLVs, wire.NewIPv6LSPIdentifiers(headend, endpoint, 1, 1, extID))

	ero, err := wire.NewEroObject([]table.Segment{
		table.SegmentSRv6{Sid: table.SRv6SID(sid), LocalAddr: headend},
	})
	if err != nil {
		t.Fatalf("NewEroObject: %v", err)
	}

	assoc, err := wire.NewAssociationObject(headend, endpoint, color, 100)
	if err != nil {
		t.Fatalf("NewAssociationObject: %v", err)
	}

	report := &wire.StateReport{
		SrpObject:          &wire.SrpObject{SrpID: 7},
		LSPObject:          lsp,
		EroObject:          ero,
		AssociationObjects: []*wire.AssociationObject{assoc},
	}

	b, err := SerializePCRpt(report)
	if err != nil {
		t.Fatalf("SerializePCRpt: %v", err)
	}

	m := decodePCRpt(t, b)
	if len(m.StateReports) != 1 {
		t.Fatalf("state reports = %d, want 1", len(m.StateReports))
	}

	got := m.StateReports[0]
	if got.SrpObject.SrpID != 7 {
		t.Errorf("SRP-ID = %d, want 7", got.SrpObject.SrpID)
	}
	if got.LSPObject.PlspID != 1 {
		t.Errorf("PLSP-ID = %d, want 1", got.LSPObject.PlspID)
	}
	if got.LSPObject.SrcAddr != headend || got.LSPObject.DstAddr != endpoint {
		t.Errorf("LSP identifiers src=%v dst=%v, want %v -> %v",
			got.LSPObject.SrcAddr, got.LSPObject.DstAddr, headend, endpoint)
	}
	if len(got.LSPObject.TLVs) == 0 {
		t.Error("LSP TLVs lost in round trip")
	}
	if len(got.EroObject.EroSubobjects) != 1 {
		t.Errorf("ERO subobjects = %d, want 1", len(got.EroObject.EroSubobjects))
	}
	if len(got.AssociationObjects) != 1 {
		t.Fatalf("association objects = %d, want 1", len(got.AssociationObjects))
	}
	if got.AssociationObjects[0].AssocSrc != headend {
		t.Errorf("association src = %v, want %v", got.AssociationObjects[0].AssocSrc, headend)
	}
}

// TestSerializeStateReportRequiresLSP guards the mandatory-object rule.
func TestSerializeStateReportRequiresLSP(t *testing.T) {
	if _, err := SerializeStateReport(&wire.StateReport{}); err == nil {
		t.Error("expected error for a report without an LSP object")
	}
	if _, err := SerializePCRpt(); err == nil {
		t.Error("expected error for a PCRpt without reports")
	}
}

// TestReadMessageRejectsGarbage makes sure a malformed header fails
// instead of producing a bogus message.
func TestReadMessageRejectsGarbage(t *testing.T) {
	if _, _, err := ReadMessage(bytes.NewReader([]byte{0xFF, 0xFF, 0xFF, 0xFF})); err == nil {
		t.Error("expected error for a garbage common header")
	}
}
