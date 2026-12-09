package pcep

import (
	wire "github.com/nttcom/pola/pkg/packet/pcep"
)

// PCEP-ERROR types and values this PCC sends (M5). The values are
// the IANA "PCEP-ERROR Object Error Types and Values" registry
// entries the RFCs mandate for the failure at hand:
//
//   - PCUpdate for an unknown PLSP-ID: Error-Type 19, value 3
//     (RFC 8231 §5.8.3: "Attempted LSP Update Request for an LSP
//     identified by an unknown PLSP-ID" — a MUST).
//   - Delete-form PCInitiate for an unknown PLSP-ID: Error-Type 19,
//     value 3 (RFC 8281 §5.4, citing the same registry value).
//   - PCUpdate / LSP deletion against an LSP that is not delegated
//     to the PCE: Error-Type 19, value 1 (RFC 8231 §5.8.3 and
//     RFC 8281 §5.4 — a MUST).
//   - PCInitiate whose parameters this PCC cannot accept:
//     Error-Type 24, value 1, "Unacceptable instantiation
//     parameters" (RFC 8281 §5.3 — a MUST).
//   - PCInitiate without a SYMBOLIC-PATH-NAME TLV: Error-Type 10,
//     value 8 (RFC 8281 §5.1 — a MUST).
//   - A mandatory object missing from PCInitiate/PCUpdate:
//     Error-Type 6 with the per-object values of RFC 8231 §8.5.
const (
	errTypeMandatoryObjectMissing = 6  // RFC 5440
	errTypeInvalidObject          = 10 // RFC 5440: Reception of an invalid object
	errTypeInvalidOperation       = 19 // RFC 8231
	errTypeLSPInstantiationError  = 24 // RFC 8281: LSP instantiation error

	errValueLSPObjectMissing = 8  // RFC 8231 §8.5 (Error-Type 6)
	errValueEROObjectMissing = 9  // RFC 8231 §8.5 (Error-Type 6)
	errValueSRPObjectMissing = 10 // RFC 8231 §8.5 (Error-Type 6)

	errValueNotDelegated  = 1 // Error-Type 19
	errValueUnknownPlspID = 3 // Error-Type 19

	errValueSymbolicPathNameMissing = 8 // Error-Type 10 (RFC 8281)

	errValueUnacceptableParameters = 1 // Error-Type 24
)

// errValueMalformedObject is the fallback for a message body that
// fails decoding in a way the registry has no exact value for
// (truncated objects, invalid lengths, undecodable subobjects).
// Error-Type 10 is the "invalid object" type; the registry defines
// no generic malformed-body value, so value 1 is used as a local
// convention and the precise cause is kept in the daemon log.
const errValueMalformedObject = 1

// ErrorSender sends a PCErr message on the active PCEP session. It
// is satisfied by *Client; the indirection mirrors ReportSender and
// keeps the handler testable.
type ErrorSender interface {
	SendError(msg *wire.PCErrMessage) error
}

// sendError answers a failed PCE operation with a PCErr message
// (M5; until M4 the handler only logged these). The SRP object of
// the failed operation is echoed whenever its SRP-ID is known:
// RFC 8231 §5.3 requires PCErr messages triggered by a PCUpdate to
// include the SRP-ID-number, and the same correlation is applied to
// PCInitiate answers.
//
// One registry requirement is not met: for Error-Type 19 value 1
// the PCEP-ERROR object is to be followed by the LSP object that
// identifies the LSP (RFC 8231 §8.5), but Pola's PCErrMessage has
// no LSP-object field (Errors, SRPs, and Open only), so this PCC
// cannot attach it without leaving the reused codec. The SRP
// correlation is always present; the omission is recorded in the
// M5 result.
//
// A PCErr that cannot be sent (no session, no sender wired) is
// logged, never fatal: the operation has already failed, and the
// session layer owns reconnection.
func (h *PolicyHandler) sendError(srpID uint32, errType, errValue uint8, context string) {
	h.logger().Warn("PCE operation rejected; answering with PCErr",
		"srpID", srpID, "errorType", errType, "errorValue", errValue, "context", context)

	if h.ErrorSender == nil {
		h.logger().Error("no error sender wired; PCErr not sent", "srpID", srpID)
		return
	}

	msg := &wire.PCErrMessage{
		Errors: []*wire.ErrorObject{wire.NewErrorObject(errType, errValue, nil)},
	}
	if srpID != 0 {
		msg.SRPs = []*wire.SrpObject{{ObjectType: wire.ObjectTypeSRPSRP, SrpID: srpID}}
	}

	if err := h.ErrorSender.SendError(msg); err != nil {
		h.logger().Error("send PCErr", "srpID", srpID, "err", err)
	}
}
