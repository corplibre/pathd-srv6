package pcep

import (
	"log/slog"

	wire "github.com/nttcom/pola/pkg/packet/pcep"

	"pathd-srv6/internal/state"
)

// ReportSender sends state reports on the active PCEP session. It
// is satisfied by *Client; the indirection keeps the handler
// testable and free of session internals.
type ReportSender interface {
	SendReports(reports ...*wire.StateReport) error
}

// LedgerSource adapts the state ledger to the session layer's
// ReportSource: on every (re)connect, each held policy is reported
// in full — with identifiers TLV and SR Policy association, via
// buildReport — before the session layer appends the PLSP-ID 0
// end-of-sync marker.
type LedgerSource struct {
	Ledger *state.Ledger
	Logger *slog.Logger
}

// SyncReports implements ReportSource.
func (s LedgerSource) SyncReports() []*wire.StateReport {
	entries := s.Ledger.List()
	reports := make([]*wire.StateReport, 0, len(entries))
	for _, e := range entries {
		r, err := buildReport(e, 0, false)
		if err != nil {
			s.logger().Error("build sync report", "plspID", e.PlspID, "policy", e.Policy.Name, "err", err)
			continue
		}
		reports = append(reports, r)
	}
	return reports
}

func (s LedgerSource) logger() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

// PolicyInstaller programs ledger changes into the kernel. It is
// satisfied by *installer.Installer; the interface is declared here
// so the pcep package does not depend on the installer package —
// the two meet only in main (MVP plan §3.1).
type PolicyInstaller interface {
	Install(state.Entry) error
	Remove(state.Entry) error
}

// PolicyHandler is the MessageHandler that gives PCInitiate and
// PCUpdate their substance (MVP plan §4, milestones M2–M3): each
// operation is applied to the state ledger, programmed into the
// kernel through the Installer (when one is wired), and answered
// with a PCRpt built from the ledger's retained state. The flow
// order is fixed by the design (§3.4): installation succeeds, then
// the policy is reported; installation fails, the partial state is
// rolled back by the installer and the policy is reported in the
// error state (LSP operationally down).
type PolicyHandler struct {
	Ledger *state.Ledger
	// Sender delivers the answering PCRpt on the active session.
	// It must be set before messages arrive (main wires it to the
	// Client after construction).
	Sender ReportSender
	// Installer programs ledger changes into the kernel. When nil,
	// the handler stops at the ledger (the M2 behaviour, kept for
	// platforms without a netlink backend and for handler tests).
	Installer PolicyInstaller
	Logger    *slog.Logger
}

// HandleMessage implements MessageHandler. It is called from the
// session's serve loop; the answering PCRpt goes out through the
// Sender, which is safe to call from here (session sends are
// serialized independently of reads).
func (h *PolicyHandler) HandleMessage(msgType wire.MessageType, body []byte) {
	switch msgType {
	case wire.MessageTypeLSPInitReq:
		h.handleInitiate(body)
	case wire.MessageTypeUpdate:
		h.handleUpdate(body)
	default:
		h.logger().Debug("policy handler ignoring message", "type", msgType.String())
	}
}

func (h *PolicyHandler) handleInitiate(body []byte) {
	m, err := DecodePCInitiate(body)
	if err != nil {
		h.logger().Error("decode PCInitiate", "err", err)
		return
	}

	// The delete form is a PCInitiate whose SRP object carries the
	// R flag (RFC 8281 §5.2); it identifies the policy by PLSP-ID
	// and carries nothing else.
	if m.SrpObject.RFlag {
		e, ok := h.Ledger.Remove(m.LSPObject.PlspID)
		if !ok {
			h.logger().Warn("PCInitiate (delete) for unknown PLSP-ID",
				"plspID", m.LSPObject.PlspID, "srpID", m.SrpObject.SrpID)
			return
		}
		h.uninstall(e)
		h.logger().Info("policy removed",
			"plspID", e.PlspID, "policy", e.Policy.Name, "color", e.Policy.Color, "endpoint", e.Policy.Endpoint)
		h.report(e, m.SrpObject.SrpID, true)
		return
	}

	p, err := policyFromInitiate(m)
	if err != nil {
		h.logger().Error("PCInitiate rejected", "srpID", m.SrpObject.SrpID, "err", err)
		return
	}

	e := h.Ledger.Create(p, m.LSPObject.DFlag)
	h.logger().Info("policy created",
		"plspID", e.PlspID, "policy", p.Name, "color", p.Color,
		"headend", p.Headend, "endpoint", p.Endpoint, "delegated", e.Delegated)
	h.report(h.install(e), m.SrpObject.SrpID, false)
}

func (h *PolicyHandler) handleUpdate(body []byte) {
	m, err := DecodePCUpdate(body)
	if err != nil {
		h.logger().Error("decode PCUpdate", "err", err)
		return
	}

	segments, err := segmentsFromERO(m.EroObject)
	if err != nil {
		h.logger().Error("PCUpdate rejected", "plspID", m.LSPObject.PlspID, "srpID", m.SrpObject.SrpID, "err", err)
		return
	}
	if len(segments) == 0 {
		h.logger().Error("PCUpdate rejected: empty segment list",
			"plspID", m.LSPObject.PlspID, "srpID", m.SrpObject.SrpID)
		return
	}

	// PCUpdate carries no END-POINTS and no ASSOCIATION: the
	// ledger's retained headend, endpoint, color, and preference
	// are what the answering report is built from (trial §8.1).
	e, ok := h.Ledger.UpdateSegments(m.LSPObject.PlspID, segments)
	if !ok {
		h.logger().Warn("PCUpdate for unknown PLSP-ID",
			"plspID", m.LSPObject.PlspID, "srpID", m.SrpObject.SrpID)
		return
	}
	h.logger().Info("policy updated",
		"plspID", e.PlspID, "policy", e.Policy.Name, "segments", len(segments))
	h.report(h.install(e), m.SrpObject.SrpID, false)
}

// install programs an entry into the kernel through the Installer
// (when wired) and mirrors the outcome in the ledger, so the PCRpt
// answering the operation — and every later sync report — carries
// the true operational state. It returns the entry as it should be
// reported.
func (h *PolicyHandler) install(e state.Entry) state.Entry {
	if h.Installer == nil {
		return e
	}
	if err := h.Installer.Install(e); err != nil {
		h.logger().Error("install policy in kernel",
			"plspID", e.PlspID, "policy", e.Policy.Name, "err", err)
		h.Ledger.SetInstalled(e.PlspID, false)
	} else {
		h.Ledger.SetInstalled(e.PlspID, true)
	}
	if updated, ok := h.Ledger.Get(e.PlspID); ok {
		return updated
	}
	return e
}

// uninstall withdraws an entry's routes from the kernel (when an
// installer is wired). A failure is logged, not fatal: the policy
// is already out of the ledger, and the installer's startup
// reconciliation removes any orphan it left behind.
func (h *PolicyHandler) uninstall(e state.Entry) {
	if h.Installer == nil {
		return
	}
	if err := h.Installer.Remove(e); err != nil {
		h.logger().Error("remove policy from kernel",
			"plspID", e.PlspID, "policy", e.Policy.Name, "err", err)
	}
}

// report builds the PCRpt answering an operation and sends it on
// the active session.
func (h *PolicyHandler) report(e state.Entry, srpID uint32, remove bool) {
	if h.Sender == nil {
		h.logger().Error("no report sender wired; PCRpt not sent", "plspID", e.PlspID)
		return
	}

	r, err := buildReport(e, srpID, remove)
	if err != nil {
		h.logger().Error("build PCRpt", "plspID", e.PlspID, "err", err)
		return
	}

	if err := h.Sender.SendReports(r); err != nil {
		h.logger().Error("send PCRpt", "plspID", e.PlspID, "err", err)
	}
}

func (h *PolicyHandler) logger() *slog.Logger {
	if h.Logger != nil {
		return h.Logger
	}
	return slog.Default()
}
