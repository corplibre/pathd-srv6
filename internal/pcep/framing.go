package pcep

import (
	"fmt"
	"io"

	wire "github.com/nttcom/pola/pkg/packet/pcep"
)

// ReadMessage reads exactly one PCEP message from r and returns its
// message type and body (the bytes following the common header). The
// common header is validated by Pola's decoder (version, length, and
// the Keepalive length rule).
func ReadMessage(r io.Reader) (wire.MessageType, []byte, error) {
	headerBytes := make([]byte, wire.CommonHeaderLength)
	if _, err := io.ReadFull(r, headerBytes); err != nil {
		return 0, nil, err
	}

	var header wire.CommonHeader
	if err := header.DecodeFromBytes(headerBytes); err != nil {
		return 0, nil, err
	}

	body := make([]byte, int(header.MessageLength)-int(wire.CommonHeaderLength))
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}

	return header.MessageType, body, nil
}

// SerializeStateReport encodes one state report (RFC 8231 §7.3) into
// wire bytes: the object sequence of a single <state-report>, without
// the PCEP common header.
//
// Pola's PCRptMessage provides only DecodeFromBytes (the PCE is the
// receiving side), so the send framing is assembled here from the
// per-object Serialize methods — one of the bounded gaps recorded in
// the M0 result (§3.2-1).
//
// Objects are emitted in the RFC 8231 order. Optional objects that
// carry no information are skipped: the SRP object is emitted only
// when it identifies a PCE-initiated operation (non-zero SRP-ID, the
// R flag, or TLVs), the ERO only when it has subobjects, the LSPA only
// when a field is set, and the vendor-information object only when it
// names an enterprise. The LSP object is mandatory.
func SerializeStateReport(r *wire.StateReport) ([]byte, error) {
	if r == nil || r.LSPObject == nil {
		return nil, fmt.Errorf("state report without LSP object")
	}

	objects := [][]byte{}
	add := func(b []byte, err error) error {
		if err != nil {
			return err
		}
		objects = append(objects, b)
		return nil
	}

	if srp := r.SrpObject; srp != nil && (srp.SrpID != 0 || srp.RFlag || len(srp.TLVs) > 0) {
		if err := add(srp.Serialize()); err != nil {
			return nil, fmt.Errorf("serialize SRP object: %w", err)
		}
	}

	if err := add(r.LSPObject.Serialize()); err != nil {
		return nil, fmt.Errorf("serialize LSP object: %w", err)
	}

	if ero := r.EroObject; ero != nil && len(ero.EroSubobjects) > 0 {
		if err := add(ero.Serialize()); err != nil {
			return nil, fmt.Errorf("serialize ERO object: %w", err)
		}
	}

	if lspa := r.LSPAObject; lspa != nil &&
		(lspa.ExcludeAny != 0 || lspa.IncludeAny != 0 || lspa.IncludeAll != 0 ||
			lspa.SetupPriority != 0 || lspa.HoldingPriority != 0 || lspa.LFlag) {
		// LSPAObject.Serialize returns bytes without an error.
		objects = append(objects, lspa.Serialize())
	}

	// Pola's BandwidthObject is decode-only (no Serialize). Fail
	// loudly instead of silently dropping the object; SR Policy
	// reports do not carry BANDWIDTH, so this stays a bounded gap.
	if len(r.BandwidthObjects) > 0 {
		return nil, fmt.Errorf("BANDWIDTH object serialization is not provided by the Pola library")
	}

	for _, m := range r.MetricObjects {
		// MetricObject.Serialize returns bytes without an error.
		objects = append(objects, m.Serialize())
	}

	for _, a := range r.AssociationObjects {
		if err := add(a.Serialize()); err != nil {
			return nil, fmt.Errorf("serialize ASSOCIATION object: %w", err)
		}
	}

	if vio := r.VendorInformationObject; vio != nil &&
		(vio.EnterpriseNumber != 0 || len(vio.TLVs) > 0) {
		if err := add(vio.Serialize()); err != nil {
			return nil, fmt.Errorf("serialize VENDOR-INFORMATION object: %w", err)
		}
	}

	return wire.AppendByteSlices(objects...), nil
}

// SerializePCRpt assembles a complete PCRpt message (common header
// plus the encoded state reports).
func SerializePCRpt(reports ...*wire.StateReport) ([]byte, error) {
	if len(reports) == 0 {
		return nil, fmt.Errorf("PCRpt without state reports")
	}

	parts := make([][]byte, 0, len(reports))
	total := int(wire.CommonHeaderLength)
	for _, r := range reports {
		b, err := SerializeStateReport(r)
		if err != nil {
			return nil, err
		}
		parts = append(parts, b)
		total += len(b)
	}

	if total > 0xFFFF {
		return nil, fmt.Errorf("PCRpt message length %d exceeds %d", total, 0xFFFF)
	}

	header := wire.NewCommonHeader(wire.MessageTypeReport, uint16(total))

	return wire.AppendByteSlices(append([][]byte{header.Serialize()}, parts...)...), nil
}

// EndOfSyncReport returns the RFC 8231 end-of-state-synchronization
// marker: a state report whose LSP object carries PLSP-ID 0.
func EndOfSyncReport() *wire.StateReport {
	return &wire.StateReport{
		LSPObject: &wire.LSPObject{ObjectType: wire.ObjectTypeLSPLSP, PlspID: 0},
	}
}
