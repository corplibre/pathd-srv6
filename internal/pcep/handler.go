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

// PolicyHandler is the MessageHandler that gives PCInitiate and
// PCUpdate their substance (MVP plan §4, milestone M2): each
// operation is applied to the state ledger and answered with a
// PCRpt built from the ledger's retained state.
//
// Kernel installation is M3. The handler stops at the ledger: a
// policy recorded here is reported to the PCE as held by this PCC,
// but no route is programmed yet.
type PolicyHandler struct {
	Ledger *state.Ledger
	// Sender delivers the answering PCRpt on the active session.
	// It must be set before messages arrive (main wires it to the
	// Client after construction).
	Sender ReportSender
	Logger *slog.Logger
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
	h.report(e, m.SrpObject.SrpID, false)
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
	h.report(e, m.SrpObject.SrpID, false)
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
