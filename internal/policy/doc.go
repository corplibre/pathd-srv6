// Package policy defines the protocol-independent internal model of
// an SR Policy: color, endpoint, candidate paths (preference),
// segment (SID) lists, and the Binding SID.
//
// It is the hub of the daemon's loose coupling: pcep translates wire
// objects into this model, and installer/steering consume only this
// model. Nothing in this package imports protocol or kernel code.
//
// Note: Pola's pkg/table types (SRPolicy, Segment, SegmentSRv6) are
// the currency of the reused wire codec. Conversion between those
// types and this model happens at the pcep boundary only; the rest
// of the daemon never sees them.
package policy
