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

// captureErrorSender records the PCErr messages the handler sends.
type captureErrorSender struct {
	mu   sync.Mutex
	errs []*wire.PCErrMessage
}

func (s *captureErrorSender) SendError(msg *wire.PCErrMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.errs = append(s.errs, msg)
	return nil
}

func (s *captureErrorSender) all() []*wire.PCErrMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]*wire.PCErrMessage(nil), s.errs...)
}

// lastDecoded returns the most recent PCErr, round-tripped through
// Pola's own PCErr decoder (the same check the PCE applies).
func (s *captureErrorSender) lastDecoded(t *testing.T) *wire.PCErrMessage {
	t.Helper()

	errs := s.all()
	if len(errs) == 0 {
		t.Fatal("no PCErr was sent")
	}
	m := errs[len(errs)-1]

	b, err := m.Serialize()
	if err != nil {
		t.Fatalf("PCErr Serialize: %v", err)
	}
	_, body, err := ReadMessage(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("ReadMessage: %v", err)
	}
	var decoded wire.PCErrMessage
	if err := decoded.DecodeFromBytes(body); err != nil {
		t.Fatalf("PCErr DecodeFromBytes: %v", err)
	}
	return &decoded
}

func newPCErrTestHandler() (*PolicyHandler, *state.Ledger, *captureSender, *captureErrorSender) {
	ledger := state.NewLedger()
	sender := &captureSender{}
	errSender := &captureErrorSender{}
	h := &PolicyHandler{Ledger: ledger, Sender: sender, ErrorSender: errSender}
	return h, ledger, sender, errSender
}

func expectPCErr(t *testing.T, s *captureErrorSender, wantType, wantValue uint8, wantSRP uint32) {
	t.Helper()

	m := s.lastDecoded(t)
	if len(m.Errors) != 1 {
		t.Fatalf("PCErr carries %d error objects, want 1", len(m.Errors))
	}
	e := m.Errors[0]
	if e.ErrorType != wantType || e.ErrorValue != wantValue {
		t.Errorf("PCErr = type %d value %d, want %d/%d", e.ErrorType, e.ErrorValue, wantType, wantValue)
	}
	ids := m.SRPIDs()
	if wantSRP == 0 {
		if len(ids) != 0 {
			t.Errorf("PCErr SRP-IDs = %v, want none", ids)
		}
		return
	}
	if len(ids) != 1 || ids[0] != wantSRP {
		t.Errorf("PCErr SRP-IDs = %v, want [%d] (the failed operation's SRP-ID)", ids, wantSRP)
	}
}

// TestPCErrOnUnknownPlspIDUpdate: RFC 8231 §5.8.3 — a PCUpdate for
// a PLSP-ID the PCC does not hold MUST be answered with PCErr
// Error-Type 19, value 3, carrying the operation's SRP-ID.
func TestPCErrOnUnknownPlspIDUpdate(t *testing.T) {
	handler, ledger, sender, errSender := newPCErrTestHandler()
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

	expectPCErr(t, errSender, errTypeInvalidOperation, errValueUnknownPlspID, 3)
	if ledger.Len() != 0 {
		t.Errorf("ledger holds %d policies, want 0", ledger.Len())
	}
	if n := len(sender.all()); n != 0 {
		t.Errorf("%d PCRpt sent for a rejected update, want 0", n)
	}
}

// TestPCErrOnUnknownPlspIDDelete: RFC 8281 §5.4 — the delete form
// of PCInitiate for an unknown PLSP-ID gets the same answer.
func TestPCErrOnUnknownPlspIDDelete(t *testing.T) {
	handler, _, sender, errSender := newPCErrTestHandler()
	pol := testSRPolicy()
	pol.PlspID = 42

	delMsg, err := wire.NewPCInitiateDeleteMessage(4, pol)
	if err != nil {
		t.Fatalf("NewPCInitiateDeleteMessage: %v", err)
	}
	b, err := delMsg.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	handler.HandleMessage(wire.MessageTypeLSPInitReq, messageBody(t, b))

	expectPCErr(t, errSender, errTypeInvalidOperation, errValueUnknownPlspID, 4)
	if n := len(sender.all()); n != 0 {
		t.Errorf("%d PCRpt sent for a rejected delete, want 0", n)
	}
}

// TestPCErrOnNonDelegated: operations against an LSP that is not
// delegated to the PCE are answered with Error-Type 19, value 1
// (RFC 8231 §5.8.3 for updates, RFC 8281 §5.4 for deletions), and
// the policy stays in the ledger.
func TestPCErrOnNonDelegated(t *testing.T) {
	handler, ledger, _, errSender := newPCErrTestHandler()
	pol := testSRPolicy()

	headend := pol.Headend
	entry := ledger.Create(policy.Policy{
		Name:     pol.Name,
		Headend:  pol.Headend,
		Endpoint: pol.Endpoint,
		Color:    pol.Color,
		CandidatePaths: []policy.CandidatePath{{
			Preference: 100,
			Segments:   []policy.Segment{{SID: mustAddr(t, "5f00:1:2:1::"), LocalAddr: headend}},
		}},
	}, false) // not delegated

	upd := pol
	upd.PlspID = entry.PlspID
	updMsg, err := wire.NewPCUpdMessage(5, upd)
	if err != nil {
		t.Fatalf("NewPCUpdMessage: %v", err)
	}
	b, err := updMsg.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	handler.HandleMessage(wire.MessageTypeUpdate, messageBody(t, b))
	expectPCErr(t, errSender, errTypeInvalidOperation, errValueNotDelegated, 5)

	delMsg, err := wire.NewPCInitiateDeleteMessage(6, upd)
	if err != nil {
		t.Fatalf("NewPCInitiateDeleteMessage: %v", err)
	}
	b, err = delMsg.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	handler.HandleMessage(wire.MessageTypeLSPInitReq, messageBody(t, b))
	expectPCErr(t, errSender, errTypeInvalidOperation, errValueNotDelegated, 6)

	if ledger.Len() != 1 {
		t.Errorf("ledger holds %d policies, want 1 (non-delegated policy untouched)", ledger.Len())
	}
}

// TestPCErrOnUnacceptableInitiate: RFC 8281 §5.3 — instantiation
// parameters this PCC cannot accept (here: an SR-MPLS segment for
// an SRv6-only PCC) are answered with Error-Type 24, value 1.
func TestPCErrOnUnacceptableInitiate(t *testing.T) {
	handler, ledger, sender, errSender := newPCErrTestHandler()
	pol := testSRPolicy()
	pol.SegmentList = []table.Segment{table.SegmentSRMPLS{Sid: 16001}}

	handler.HandleMessage(wire.MessageTypeLSPInitReq, initiateBody(t, 7, pol))

	expectPCErr(t, errSender, errTypeLSPInstantiationError, errValueUnacceptableParameters, 7)
	if ledger.Len() != 0 {
		t.Errorf("ledger holds %d policies, want 0", ledger.Len())
	}
	if n := len(sender.all()); n != 0 {
		t.Errorf("%d PCRpt sent for a rejected initiate, want 0", n)
	}
}

// TestPCErrOnMissingSymbolicPathName: RFC 8281 §5.1 — a PCInitiate
// without a SYMBOLIC-PATH-NAME TLV is answered with Error-Type 10,
// value 8.
func TestPCErrOnMissingSymbolicPathName(t *testing.T) {
	handler, ledger, _, errSender := newPCErrTestHandler()
	pol := testSRPolicy()
	pol.Name = ""

	handler.HandleMessage(wire.MessageTypeLSPInitReq, initiateBody(t, 7, pol))

	expectPCErr(t, errSender, errTypeInvalidObject, errValueSymbolicPathNameMissing, 7)
	if ledger.Len() != 0 {
		t.Errorf("ledger holds %d policies, want 0", ledger.Len())
	}
}

// TestPCErrOnMalformedBody: a PCInitiate whose tail is truncated
// mid-object cannot be decoded; the answer is the invalid-object
// fallback, still carrying the SRP-ID recovered from the raw body.
func TestPCErrOnMalformedBody(t *testing.T) {
	handler, _, _, errSender := newPCErrTestHandler()

	body := initiateBody(t, 7, testSRPolicy())
	truncated := body[:len(body)-4]
	handler.HandleMessage(wire.MessageTypeLSPInitReq, truncated)

	expectPCErr(t, errSender, errTypeInvalidObject, errValueMalformedObject, 7)
}

// TestPCErrOnMissingERO: a PCUpdate without its ERO object is a
// mandatory-object-missing error (Error-Type 6, value 9).
func TestPCErrOnMissingERO(t *testing.T) {
	handler, _, _, errSender := newPCErrTestHandler()
	pol := testSRPolicy()
	pol.PlspID = 1

	updMsg, err := wire.NewPCUpdMessage(3, pol)
	if err != nil {
		t.Fatalf("NewPCUpdMessage: %v", err)
	}
	b, err := updMsg.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	body := messageBody(t, b)

	// Reassemble the body without the ERO object.
	var stripped []byte
	offset := 0
	for offset < len(body) {
		var hdr wire.CommonObjectHeader
		if err := hdr.DecodeFromBytes(body[offset:]); err != nil {
			t.Fatalf("walk objects: %v", err)
		}
		if hdr.ObjectClass != wire.ObjectClassERO {
			stripped = append(stripped, body[offset:offset+int(hdr.ObjectLength)]...)
		}
		offset += int(hdr.ObjectLength)
	}
	if len(stripped) == len(body) {
		t.Fatal("test setup: no ERO object found to strip")
	}

	handler.HandleMessage(wire.MessageTypeUpdate, stripped)

	expectPCErr(t, errSender, errTypeMandatoryObjectMissing, errValueEROObjectMissing, 3)
}

// TestDeleteAllWithPlspIDZero: RFC 8281 §5.4 — a delete-form
// PCInitiate with PLSP-ID 0 removes every PCE-initiated LSP
// delegated to the PCE, reporting each removal.
func TestDeleteAllWithPlspIDZero(t *testing.T) {
	handler, ledger, sender, errSender := newPCErrTestHandler()
	inst := &fakeInstaller{}
	handler.Installer = inst

	polA := testSRPolicy()
	handler.HandleMessage(wire.MessageTypeLSPInitReq, initiateBody(t, 7, polA))

	polB := testSRPolicy()
	polB.Name = "trial-r2-second"
	polB.Color = 200
	polB.Endpoint = mustAddr(t, "fd00:100::4")
	handler.HandleMessage(wire.MessageTypeLSPInitReq, initiateBody(t, 8, polB))

	if ledger.Len() != 2 {
		t.Fatalf("ledger holds %d policies, want 2", ledger.Len())
	}
	reportsBefore := len(sender.all())

	del := polA
	del.PlspID = 0
	delMsg, err := wire.NewPCInitiateDeleteMessage(9, del)
	if err != nil {
		t.Fatalf("NewPCInitiateDeleteMessage: %v", err)
	}
	b, err := delMsg.Serialize()
	if err != nil {
		t.Fatalf("Serialize: %v", err)
	}
	handler.HandleMessage(wire.MessageTypeLSPInitReq, messageBody(t, b))

	if ledger.Len() != 0 {
		t.Errorf("ledger holds %d policies after PLSP-ID 0 delete, want 0", ledger.Len())
	}
	if len(inst.removed) != 2 {
		t.Errorf("installer Remove calls = %d, want 2", len(inst.removed))
	}
	reports := sender.all()[reportsBefore:]
	if len(reports) != 2 {
		t.Fatalf("removal reports = %d, want 2", len(reports))
	}
	for _, r := range reports {
		rep := decodeReport(t, r)
		if !rep.LSPObject.RFlag {
			t.Errorf("removal report for PLSP-ID %d lacks the R flag", rep.LSPObject.PlspID)
		}
		if rep.SrpObject.SrpID != 9 {
			t.Errorf("removal report SRP-ID = %d, want 9", rep.SrpObject.SrpID)
		}
	}
	if n := len(errSender.all()); n != 0 {
		t.Errorf("%d PCErr sent for a valid PLSP-ID 0 delete, want 0", n)
	}
}
