package pcep

import (
	"sync"
	"time"
)

// State Timeout (RFC 8231 §5.6, design §4): while the PCEP session
// is down, the PCC retains the policies it holds — their kernel
// steering keeps forwarding — for up to the State Timeout Interval.
// If the session is re-established and state synchronization
// completes before the interval expires, the policies stay and are
// simply re-reported. If the interval expires first, the policies
// are removed from the ledger and from the kernel, and nothing of
// them is left to report when a session eventually returns.
//
// The interval is a local PCC configuration (the STATEFUL-PCE-
// CAPABILITY TLV carries no field for it), set from the daemon's
// -state-timeout flag. Zero disables expiry: policies are retained
// indefinitely, the design's "keep" end of the setting.
//
// The keeper lives on the PolicyHandler because expiry needs the
// two things the handler already owns: the ledger and the kernel
// installer. The session layer only reports the transitions through
// the Config.OnSessionUp / OnSessionDown callbacks, which main
// wires to SessionEstablished and SessionLost below.

type stateTimeoutKeeper struct {
	mu    sync.Mutex
	timer *time.Timer
}

// SessionEstablished is called by the session layer each time a
// session has been established and state synchronization has
// completed. It cancels a pending State Timeout expiry: the held
// policies have just been re-reported and stay.
func (h *PolicyHandler) SessionEstablished() {
	h.stk.mu.Lock()
	defer h.stk.mu.Unlock()

	if h.stk.timer != nil {
		h.stk.timer.Stop()
		h.stk.timer = nil
		h.logger().Info("pcep session established; state timeout disarmed")
	}
}

// SessionLost is called by the session layer when an established
// session ends. It arms the State Timeout: unless the session is
// re-established in time, expireState removes every held policy.
// A session that never came up does not reach this callback, and
// repeated calls keep the first deadline (the interval runs from
// the original loss, not from the latest reconnect attempt).
func (h *PolicyHandler) SessionLost() {
	if h.StateTimeout <= 0 {
		return
	}

	h.stk.mu.Lock()
	defer h.stk.mu.Unlock()

	if h.Ledger == nil || h.Ledger.Len() == 0 {
		return
	}
	if h.stk.timer != nil {
		return
	}

	h.logger().Warn("pcep session lost; state timeout armed",
		"timeout", h.StateTimeout, "heldPolicies", h.Ledger.Len())
	h.stk.timer = time.AfterFunc(h.StateTimeout, h.expireState)
}

// expireState runs when the State Timeout Interval expires with no
// session re-established: every held policy is removed from the
// ledger and withdrawn from the kernel. The removal is deliberately
// the same shape as a PCE-initiated deletion, minus the report —
// there is no session to report on, and a later synchronization
// will simply find an empty ledger.
func (h *PolicyHandler) expireState() {
	h.stk.mu.Lock()
	h.stk.timer = nil
	h.stk.mu.Unlock()

	entries := h.Ledger.List()
	for _, e := range entries {
		removed, ok := h.Ledger.Remove(e.PlspID)
		if !ok {
			continue
		}
		h.uninstall(removed)
		h.logger().Warn("state timeout expired; policy removed",
			"plspID", removed.PlspID, "policy", removed.Policy.Name,
			"color", removed.Policy.Color, "endpoint", removed.Policy.Endpoint)
	}
	if len(entries) > 0 {
		h.logger().Warn("state timeout expiry complete", "removedPolicies", len(entries))
	}
}
