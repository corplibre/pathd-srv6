package pcep

import (
	"net/netip"
	"testing"
	"time"

	wire "github.com/nttcom/pola/pkg/packet/pcep"

	"pathd-srv6/internal/state"
)

func mustAddr(t *testing.T, s string) netip.Addr {
	t.Helper()
	return netip.MustParseAddr(s)
}

// newTimeoutTestHandler returns a handler with a fake installer and
// the given State Timeout, holding one installed policy.
func newTimeoutTestHandler(t *testing.T, timeout time.Duration) (*PolicyHandler, *state.Ledger, *fakeInstaller) {
	t.Helper()

	ledger := state.NewLedger()
	inst := &fakeInstaller{}
	h := &PolicyHandler{
		Ledger:       ledger,
		Sender:       &captureSender{},
		Installer:    inst,
		StateTimeout: timeout,
	}
	h.HandleMessage(wire.MessageTypeLSPInitReq, initiateBody(t, 7, testSRPolicy()))
	if ledger.Len() != 1 {
		t.Fatalf("ledger holds %d policies after create, want 1", ledger.Len())
	}
	return h, ledger, inst
}

func waitForLedgerLen(t *testing.T, ledger *state.Ledger, want int, within time.Duration) {
	t.Helper()

	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if ledger.Len() == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("ledger holds %d policies after %s, want %d", ledger.Len(), within, want)
}

// TestStateTimeoutExpires: with the session lost and not
// re-established, the held policy is removed from the ledger and
// withdrawn from the kernel once the interval expires (RFC 8231
// §5.6, design §4).
func TestStateTimeoutExpires(t *testing.T) {
	h, ledger, inst := newTimeoutTestHandler(t, 60*time.Millisecond)

	h.SessionLost()
	waitForLedgerLen(t, ledger, 0, 3*time.Second)

	if len(inst.removed) != 1 {
		t.Errorf("installer Remove calls = %d, want 1 (kernel withdrawal on expiry)", len(inst.removed))
	}
}

// TestStateTimeoutCancelledByReestablishment: a session that comes
// back and completes synchronization before the interval expires
// keeps the policy.
func TestStateTimeoutCancelledByReestablishment(t *testing.T) {
	h, ledger, inst := newTimeoutTestHandler(t, 60*time.Millisecond)

	h.SessionLost()
	h.SessionEstablished()
	time.Sleep(200 * time.Millisecond)

	if ledger.Len() != 1 {
		t.Errorf("ledger holds %d policies, want 1 (expiry cancelled by re-establishment)", ledger.Len())
	}
	if len(inst.removed) != 0 {
		t.Errorf("installer Remove calls = %d, want 0", len(inst.removed))
	}
}

// TestStateTimeoutDisabled: a zero interval disables expiry —
// policies are retained indefinitely (the design's "keep" setting).
func TestStateTimeoutDisabled(t *testing.T) {
	h, ledger, _ := newTimeoutTestHandler(t, 0)

	h.SessionLost()
	time.Sleep(150 * time.Millisecond)

	if ledger.Len() != 1 {
		t.Errorf("ledger holds %d policies, want 1 (expiry disabled)", ledger.Len())
	}
}

// TestStateTimeoutNotArmedWhenEmpty: a session loss with an empty
// ledger arms nothing; a policy created afterwards (while still
// disconnected, e.g. by a racing operation) is not retroactively
// expired.
func TestStateTimeoutNotArmedWhenEmpty(t *testing.T) {
	ledger := state.NewLedger()
	h := &PolicyHandler{
		Ledger:       ledger,
		Sender:       &captureSender{},
		Installer:    &fakeInstaller{},
		StateTimeout: 60 * time.Millisecond,
	}

	h.SessionLost() // nothing held: no timer
	h.HandleMessage(wire.MessageTypeLSPInitReq, initiateBody(t, 7, testSRPolicy()))
	time.Sleep(200 * time.Millisecond)

	if ledger.Len() != 1 {
		t.Errorf("ledger holds %d policies, want 1 (no timer was armed)", ledger.Len())
	}
}
