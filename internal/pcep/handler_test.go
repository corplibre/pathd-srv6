package pcep

import (
	"bytes"
	"sync"
	"testing"

	wire "github.com/nttcom/pola/pkg/packet/pcep"
	"github.com/nttcom/pola/pkg/table"

	"pathd-srv6/internal/policy"
	"pathd-srv6/internal/state"
)

// captureSender records the reports the handler answers with.
type captureSender struct {
	mu      sync.Mutex
	reports []*wire.StateReport
}

func (s *captureSender) SendReports(reports ...*wire.StateReport) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reports = append(s.reports, reports...)
	return nil
}

func (s *captureSender) all() []*wire.StateReport {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*wire.StateReport(nil), s.reports...)
}

func (s *captureSender) last(t *testing.T) *wire.StateReport {
	t.Helper()
	reports := s.all()
	if len(reports) == 0 {
		t.Fatal("no PCRpt was sent")
	}
	return reports[len(reports)-1]
}

// decodeReport runs a captured report through Pola's own PCRpt
// decoder, the same check the PCE applies, and returns the decoded
// form.
func decodeReport(t *testing.T, r *wire.StateReport) *wire.StateReport {
	t.Helper()

	b, err := SerializePCRpt(r)
	if err != nil {
		t.Fatalf("SerializePCRpt: %v", err)
	}

	_, body, err := ReadMessage(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}

	var m wire.PCRptMessage
	if err := m.DecodeFromBytes(body); err != nil {
		t.Fatalf("PCRpt DecodeFromBytes: %v", err)
	}
	if len(m.StateReports) != 1 {
		t.Fatalf("state reports = %d, want 1", len(m.StateReports))
	}
	return m.StateReports[0]
}

func newTestHandler() (*PolicyHandler, *state.Ledger, *captureSender) {
	ledger := state.NewLedger()
	sender := &captureSender{}
	return &PolicyHandler{Ledger: ledger, Sender: sender}, ledger, sender
}

func initiateBody(t *testing.T, srpID uint32, pol table.SRPolicy) []byte {
	t.Helper()
	msg, err := wire.NewPCInitiateMessage(srpID, pol)
	if err != nil {
		t.Fatalf("NewPCInitiateMessage: %v", err)
	}
	b, err := msg.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	return messageBody(t, b)
}

// TestHandlerCreateUpdateDelete walks the full policy lifecycle of
// trial §8.2 through the handler: create by PCInitiate, update by
// PCUpdate, remove by delete-form PCInitiate — checking the ledger
// and the registration completeness of every answering PCRpt
// (trial §7-4).
func TestHandlerCreateUpdateDelete(t *testing.T) {
	handler, ledger, sender := newTestHandler()
	pol := testSRPolicy()

	// --- create ---
	handler.HandleMessage(wire.MessageTypeLSPInitReq, initiateBody(t, 7, pol))

	if ledger.Len() != 1 {
		t.Fatalf("ledger holds %d policies after create, want 1", ledger.Len())
	}
	entry, ok := ledger.FindByKey(policy.Key{Headend: pol.Headend, Color: pol.Color, Endpoint: pol.Endpoint})
	if !ok {
		t.Fatal("created policy not findable by key")
	}
	if entry.PlspID != 1 {
		t.Errorf("assigned PLSP-ID = %d, want 1", entry.PlspID)
	}
	if !entry.Delegated {
		t.Error("policy not marked delegated")
	}

	rep := decodeReport(t, sender.last(t))
	if rep.SrpObject.SrpID != 7 {
		t.Errorf("report SRP-ID = %d, want 7 (echo of the PCInitiate)", rep.SrpObject.SrpID)
	}
	if rep.LSPObject.PlspID != 1 {
		t.Errorf("report PLSP-ID = %d, want 1", rep.LSPObject.PlspID)
	}
	if rep.LSPObject.SrcAddr != pol.Headend || rep.LSPObject.DstAddr != pol.Endpoint {
		t.Errorf("report identifiers = %v -> %v, want %v -> %v (IPV6-LSP-IDENTIFIERS TLV)",
			rep.LSPObject.SrcAddr, rep.LSPObject.DstAddr, pol.Headend, pol.Endpoint)
	}
	if len(rep.AssociationObjects) != 1 {
		t.Fatalf("report associations = %d, want 1", len(rep.AssociationObjects))
	}
	assoc := rep.AssociationObjects[0]
	if assoc.AssocSrc != pol.Headend {
		t.Errorf("association source = %v, want %v", assoc.AssocSrc, pol.Headend)
	}
	if assoc.Color() != 100 || assoc.Endpoint() != pol.Endpoint || assoc.Preference() != 100 {
		t.Errorf("association = color %d endpoint %v preference %d, want 100 / %v / 100",
			assoc.Color(), assoc.Endpoint(), assoc.Preference(), pol.Endpoint)
	}
	if len(rep.EroObject.EroSubobjects) != 1 {
		t.Errorf("report ERO subobjects = %d, want 1", len(rep.EroObject.EroSubobjects))
	}

	// --- update (PCUpdate carries no identifiers/association) ---
	upd := pol
	upd.PlspID = entry.PlspID
	upd.SegmentList = srv6Segments(pol.Headend, "5f00:1:2:1::", "5f00:1:3:1::")
	updMsg, err := wire.NewPCUpdMessage(8, upd)
	if err != nil {
		t.Fatalf("NewPCUpdMessage: %v", err)
	}
	updBytes, err := updMsg.Serialize()
	if err != nil {
		t.Fatalf("Serialize PCUpdate: %v", err)
	}
	handler.HandleMessage(wire.MessageTypeUpdate, messageBody(t, updBytes))

	entry, _ = ledger.Get(entry.PlspID)
	if cp := entry.Policy.ActiveCandidatePath(); cp == nil || len(cp.Segments) != 2 {
		t.Fatalf("segments after update = %+v, want 2 segments", cp)
	}

	rep = decodeReport(t, sender.last(t))
	if rep.SrpObject.SrpID != 8 {
		t.Errorf("update report SRP-ID = %d, want 8", rep.SrpObject.SrpID)
	}
	if rep.LSPObject.SrcAddr != pol.Headend || rep.LSPObject.DstAddr != pol.Endpoint {
		t.Errorf("update report identifiers = %v -> %v, want the retained %v -> %v",
			rep.LSPObject.SrcAddr, rep.LSPObject.DstAddr, pol.Headend, pol.Endpoint)
	}
	if len(rep.AssociationObjects) != 1 || rep.AssociationObjects[0].Color() != 100 {
		t.Errorf("update report association missing or wrong: %+v", rep.AssociationObjects)
	}
	if len(rep.EroObject.EroSubobjects) != 2 {
		t.Errorf("update report ERO subobjects = %d, want 2", len(rep.EroObject.EroSubobjects))
	}

	// --- delete ---
	del := pol
	del.PlspID = entry.PlspID
	delMsg, err := wire.NewPCInitiateDeleteMessage(9, del)
	if err != nil {
		t.Fatalf("NewPCInitiateDeleteMessage: %v", err)
	}
	delBytes, err := delMsg.Serialize()
	if err != nil {
		t.Fatalf("Serialize delete: %v", err)
	}
	handler.HandleMessage(wire.MessageTypeLSPInitReq, messageBody(t, delBytes))

	if ledger.Len() != 0 {
		t.Errorf("ledger holds %d policies after delete, want 0", ledger.Len())
	}

	rep = decodeReport(t, sender.last(t))
	if rep.SrpObject.SrpID != 9 {
		t.Errorf("delete report SRP-ID = %d, want 9", rep.SrpObject.SrpID)
	}
	if !rep.LSPObject.RFlag {
		t.Error("delete report LSP R flag clear, want set (removal report)")
	}
	if rep.LSPObject.SrcAddr != pol.Headend {
		t.Errorf("delete report identifiers source = %v, want the retained %v",
			rep.LSPObject.SrcAddr, pol.Headend)
	}
}

// TestHandlerUnknownPlspID makes sure operations against policies
// the PCC does not hold are dropped without a report.
func TestHandlerUnknownPlspID(t *testing.T) {
	handler, ledger, sender := newTestHandler()
	pol := testSRPolicy()
	pol.PlspID = 42

	updMsg, err := wire.NewPCUpdMessage(3, pol)
	if err != nil {
		t.Fatalf("NewPCUpdMessage: %v", err)
	}
	b, err := updMsg.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	handler.HandleMessage(wire.MessageTypeUpdate, messageBody(t, b))

	delMsg, err := wire.NewPCInitiateDeleteMessage(4, pol)
	if err != nil {
		t.Fatalf("NewPCInitiateDeleteMessage: %v", err)
	}
	b, err = delMsg.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	handler.HandleMessage(wire.MessageTypeLSPInitReq, messageBody(t, b))

	if ledger.Len() != 0 {
		t.Errorf("ledger holds %d policies, want 0", ledger.Len())
	}
	if n := len(sender.all()); n != 0 {
		t.Errorf("%d reports sent for unknown PLSP-IDs, want 0", n)
	}
}

// TestLedgerSourceSyncReports checks that state synchronization
// reports every held policy in full form.
func TestLedgerSourceSyncReports(t *testing.T) {
	handler, ledger, _ := newTestHandler()
	pol := testSRPolicy()
	handler.HandleMessage(wire.MessageTypeLSPInitReq, initiateBody(t, 7, pol))

	source := LedgerSource{Ledger: ledger}
	reports := source.SyncReports()
	if len(reports) != 1 {
		t.Fatalf("sync reports = %d, want 1", len(reports))
	}

	rep := decodeReport(t, reports[0])
	if rep.SrpObject != nil && rep.SrpObject.SrpID != 0 {
		t.Errorf("sync report SRP-ID = %d, want none/0 (not an operation answer)", rep.SrpObject.SrpID)
	}
	if rep.LSPObject.PlspID != 1 || rep.LSPObject.SrcAddr != pol.Headend {
		t.Errorf("sync report = PLSP-ID %d src %v, want 1 / %v",
			rep.LSPObject.PlspID, rep.LSPObject.SrcAddr, pol.Headend)
	}
	if len(rep.AssociationObjects) != 1 {
		t.Errorf("sync report associations = %d, want 1", len(rep.AssociationObjects))
	}

	empty := LedgerSource{Ledger: state.NewLedger()}
	if n := len(empty.SyncReports()); n != 0 {
		t.Errorf("sync reports for an empty ledger = %d, want 0", n)
	}
}
