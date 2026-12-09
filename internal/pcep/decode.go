package pcep

import (
	"fmt"
	"net/netip"

	wire "github.com/nttcom/pola/pkg/packet/pcep"
)

// Receive framing for PCInitiate and PCUpdate.
//
// Pola's library provides Serialize only for these two messages (in
// Pola the PCE is the sending side), so decoding is assembled here
// from the per-object DecodeFromBytes methods — one of the bounded
// gaps recorded in the M0 result (§3.2-2). Objects this PCC does not
// consume are skipped.

// iterateObjects walks the objects of a message body, calling fn
// for each with the decoded common object header and the object
// body (the bytes after the 4-byte object header).
func iterateObjects(body []byte, fn func(hdr wire.CommonObjectHeader, objectBody []byte) error) error {
	for len(body) > 0 {
		if len(body) < 4 {
			return fmt.Errorf("trailing %d bytes too short for an object header", len(body))
		}

		var hdr wire.CommonObjectHeader
		if err := hdr.DecodeFromBytes(body); err != nil {
			return err
		}

		if int(hdr.ObjectLength) < 4 || int(hdr.ObjectLength) > len(body) {
			return fmt.Errorf("object class %d: invalid object length %d with %d bytes remaining",
				hdr.ObjectClass, hdr.ObjectLength, len(body))
		}

		if err := fn(hdr, body[4:hdr.ObjectLength]); err != nil {
			return err
		}

		body = body[hdr.ObjectLength:]
	}

	return nil
}

// DecodeError classifies a message body that could not be decoded
// with the PCEP-ERROR values the handler answers with (M5). Only the
// cases with exact registry values are classified here (mandatory
// object missing, RFC 8231 §8.5); any other decode failure is
// returned unclassified and the handler falls back to a generic
// invalid-object error (see errors.go).
type DecodeError struct {
	ErrorType  uint8
	ErrorValue uint8
	Err        error
}

func (e *DecodeError) Error() string { return e.Err.Error() }
func (e *DecodeError) Unwrap() error { return e.Err }

func missingObject(errType, errValue uint8, what string) *DecodeError {
	return &DecodeError{
		ErrorType:  errType,
		ErrorValue: errValue,
		Err:        fmt.Errorf("mandatory object missing: %s", what),
	}
}

// scanSRPID makes a best-effort pass over a (possibly malformed)
// message body and returns the SRP-ID of the first SRP object that
// decodes, or 0. It exists so a PCErr answering an undecodable
// PCInitiate/PCUpdate can still carry the SRP correlation the RFC
// requires (RFC 8231 §5.3) whenever the SRP object itself survived.
func scanSRPID(body []byte) uint32 {
	var id uint32
	errStop := fmt.Errorf("srp found")
	_ = iterateObjects(body, func(hdr wire.CommonObjectHeader, objectBody []byte) error {
		if hdr.ObjectClass != wire.ObjectClassSRP {
			return nil
		}
		o := &wire.SrpObject{}
		if err := o.DecodeFromBytes(hdr.ObjectType, objectBody); err == nil {
			id = o.SrpID
		}
		return errStop
	})
	return id
}

// DecodePCInitiate decodes the body of a PCInitiate message (the
// bytes after the PCEP common header) into a PCInitiateMessage.
// Both the creation form and the delete form (SRP R flag set,
// RFC 8281 §5.2) are accepted; the caller tells them apart by
// m.SrpObject.RFlag.
func DecodePCInitiate(body []byte) (*wire.PCInitiateMessage, error) {
	m := &wire.PCInitiateMessage{}

	err := iterateObjects(body, func(hdr wire.CommonObjectHeader, objectBody []byte) error {
		switch hdr.ObjectClass {
		case wire.ObjectClassSRP:
			o := &wire.SrpObject{}
			if err := o.DecodeFromBytes(hdr.ObjectType, objectBody); err != nil {
				return fmt.Errorf("SRP object: %w", err)
			}
			m.SrpObject = o
		case wire.ObjectClassLSP:
			o := &wire.LSPObject{}
			if err := o.DecodeFromBytes(hdr.ObjectType, objectBody); err != nil {
				return fmt.Errorf("LSP object: %w", err)
			}
			m.LSPObject = o
		case wire.ObjectClassEndpoints:
			o, err := decodeEndpointsObject(hdr.ObjectType, objectBody)
			if err != nil {
				return err
			}
			m.EndpointsObject = o
		case wire.ObjectClassERO:
			o := &wire.EroObject{}
			if err := o.DecodeFromBytes(hdr.ObjectType, objectBody); err != nil {
				return fmt.Errorf("ERO object: %w", err)
			}
			m.EroObject = o
		case wire.ObjectClassAssociation:
			o := &wire.AssociationObject{}
			if err := o.DecodeFromBytes(hdr.ObjectType, objectBody); err != nil {
				return fmt.Errorf("ASSOCIATION object: %w", err)
			}
			m.AssociationObject = o
		case wire.ObjectClassVendorInformation:
			o := &wire.VendorInformationObject{}
			if err := o.DecodeFromBytes(hdr.ObjectType, objectBody); err != nil {
				return fmt.Errorf("VENDOR-INFORMATION object: %w", err)
			}
			m.VendorInformationObject = o
		default:
			// Not consumed by this PCC; skip.
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	if m.SrpObject == nil {
		return nil, missingObject(errTypeMandatoryObjectMissing, errValueSRPObjectMissing, "SRP object in PCInitiate")
	}
	if m.LSPObject == nil {
		return nil, missingObject(errTypeMandatoryObjectMissing, errValueLSPObjectMissing, "LSP object in PCInitiate")
	}

	return m, nil
}

// DecodePCUpdate decodes the body of a PCUpdate message into a
// PCUpdMessage. A PCUpdate carries only the SRP, LSP, and path
// (ERO) objects: no END-POINTS and no ASSOCIATION (trial result
// §8.1), which is why the handler answers it from the ledger's
// retained values.
func DecodePCUpdate(body []byte) (*wire.PCUpdMessage, error) {
	m := &wire.PCUpdMessage{}

	err := iterateObjects(body, func(hdr wire.CommonObjectHeader, objectBody []byte) error {
		switch hdr.ObjectClass {
		case wire.ObjectClassSRP:
			o := &wire.SrpObject{}
			if err := o.DecodeFromBytes(hdr.ObjectType, objectBody); err != nil {
				return fmt.Errorf("SRP object: %w", err)
			}
			m.SrpObject = o
		case wire.ObjectClassLSP:
			o := &wire.LSPObject{}
			if err := o.DecodeFromBytes(hdr.ObjectType, objectBody); err != nil {
				return fmt.Errorf("LSP object: %w", err)
			}
			m.LSPObject = o
		case wire.ObjectClassERO:
			o := &wire.EroObject{}
			if err := o.DecodeFromBytes(hdr.ObjectType, objectBody); err != nil {
				return fmt.Errorf("ERO object: %w", err)
			}
			m.EroObject = o
		default:
			// Not consumed by this PCC; skip.
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	if m.SrpObject == nil {
		return nil, missingObject(errTypeMandatoryObjectMissing, errValueSRPObjectMissing, "SRP object in PCUpdate")
	}
	if m.LSPObject == nil {
		return nil, missingObject(errTypeMandatoryObjectMissing, errValueLSPObjectMissing, "LSP object in PCUpdate")
	}
	if m.EroObject == nil {
		return nil, missingObject(errTypeMandatoryObjectMissing, errValueEROObjectMissing, "ERO object in PCUpdate")
	}

	return m, nil
}

// decodeEndpointsObject decodes an END-POINTS object body. Pola's
// EndpointsObject provides Serialize only, so the decode lives
// here: the body is the source address followed by the destination
// address, 4 bytes each for IPv4 endpoints (object type 1) and 16
// bytes each for IPv6 endpoints (object type 2).
func decodeEndpointsObject(typ wire.ObjectType, objectBody []byte) (*wire.EndpointsObject, error) {
	var size int
	switch typ {
	case wire.ObjectTypeEndpointIPv4:
		size = 4
	case wire.ObjectTypeEndpointIPv6:
		size = 16
	default:
		return nil, fmt.Errorf("END-POINTS object: unknown object type %d", typ)
	}

	if len(objectBody) < 2*size {
		return nil, fmt.Errorf("END-POINTS object body too short: got %d bytes, need %d", len(objectBody), 2*size)
	}

	src, ok := netip.AddrFromSlice(objectBody[:size])
	if !ok {
		return nil, fmt.Errorf("END-POINTS object: invalid source address")
	}
	dst, ok := netip.AddrFromSlice(objectBody[size : 2*size])
	if !ok {
		return nil, fmt.Errorf("END-POINTS object: invalid destination address")
	}

	return &wire.EndpointsObject{ObjectType: typ, SrcAddr: src, DstAddr: dst}, nil
}
