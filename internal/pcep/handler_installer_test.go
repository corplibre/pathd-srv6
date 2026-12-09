package pcep

import (
	"errors"
	"sync"
	"testing"

	wire "github.com/nttcom/pola/pkg/packet/pcep"

	"pathd-srv6/internal/state"
)

// fakeInstaller records the handler's kernel-programming calls.
type fakeInstaller struct {
	mu         sync.Mutex
	installed  []state.Entry
	removed    []state.Entry
	installErr error
}

func (f *fakeInstaller) Install(e state.Entry) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.installed = append(f.installed, e)
	return f.installErr
}

func (f *fakeInstaller) Remove(e state.Entry) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removed = append(f.removed, e)
	return nil
}

// TestHandlerInstallsPolicies checks the M3 wiring: create and
// update go through the installer, delete removes from the kernel,
// and the answering PCRpt reports the LSP operationally up when
// installation succeeded.
func TestHandlerInstallsPolicies(t *testing.T) {
	handler, ledger, sender := newTestHandler()
	inst := &fakeInstaller{}
	handler.Installer = inst
	pol := testSRPolicy()

	handler.HandleMessage(wire.MessageTypeLSPInitReq, initiateBody(t, 7, pol))

	if len(inst.installed) != 1 {
		t.Fatalf("installer Install calls = %d, want 1", len(inst.installed))
	}
	entry, _ := ledger.Get(1)
	if !entry.Installed {
		t.Error("ledger entry not marked installed after successful install")
	}
	if rep := decodeReport(t, sender.last(t)); rep.LSPObject.OFlag != 1 {
		t.Errorf("create report O flag = %d, want 1 (operationally up)", rep.LSPObject.OFlag)
	}

	upd := pol
	upd.PlspID = 1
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

	if len(inst.installed) != 2 {
		t.Fatalf("installer Install calls after update = %d, want 2", len(inst.installed))
	}
	if got := inst.installed[1].Policy.ActiveCandidatePath(); got == nil || len(got.Segments) != 2 {
		t.Errorf("update install carried %+v, want the new 2-segment list", got)
	}

	del := pol
	del.PlspID = 1
	delMsg, err := wire.NewPCInitiateDeleteMessage(9, del)
	if err != nil {
		t.Fatalf("NewPCInitiateDeleteMessage: %v", err)
	}
	delBytes, err := delMsg.Serialize()
	if err != nil {
		t.Fatalf("Serialize delete: %v", err)
	}
	handler.HandleMessage(wire.MessageTypeLSPInitReq, messageBody(t, delBytes))

	if len(inst.removed) != 1 {
		t.Errorf("installer Remove calls = %d, want 1", len(inst.removed))
	}
}

// TestHandlerReportsDownOnInstallFailure checks the design §3.4
// error path: installation fails, the policy stays in the ledger
// but is reported operationally down.
func TestHandlerReportsDownOnInstallFailure(t *testing.T) {
	handler, ledger, sender := newTestHandler()
	inst := &fakeInstaller{installErr: errors.New("netlink: no such device")}
	handler.Installer = inst

	handler.HandleMessage(wire.MessageTypeLSPInitReq, initiateBody(t, 7, testSRPolicy()))

	entry, ok := ledger.Get(1)
	if !ok {
		t.Fatal("policy missing from ledger after failed install")
	}
	if entry.Installed {
		t.Error("ledger entry marked installed although installation failed")
	}
	if rep := decodeReport(t, sender.last(t)); rep.LSPObject.OFlag != 0 {
		t.Errorf("report O flag = %d, want 0 (operationally down)", rep.LSPObject.OFlag)
	}
}
