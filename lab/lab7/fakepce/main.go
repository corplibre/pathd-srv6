// Command fakepce is a minimal stand-in PCE for the M5 lab: it
// plays just enough of the PCE side (OPEN negotiation, state
// synchronization) to put the daemon on the other end of a real
// TCP session, then sends operations the daemon must refuse and
// checks that the answers on the wire are the PCErr messages the
// RFCs mandate:
//
//  1. PCUpdate for an unknown PLSP-ID
//     -> PCErr Error-Type 19, value 3, SRP-ID echoed
//  2. PCUpdate without an ERO object
//     -> PCErr Error-Type 6, value 9 (ERO object missing)
//  3. PCInitiate with a truncated tail object
//     -> PCErr Error-Type 10, value 1 (malformed-body fallback),
//     SRP-ID recovered from the raw body
//
// It exists because the real PCE (Pola) cannot be made to send
// these operations on demand: Pola only updates LSPs it believes
// exist, and its policy database is rebuilt from PCC reports, so
// the "unknown PLSP-ID" state does not survive a session restart
// on the Pola side. The Pola-side view of a PCErr is measured
// separately in the lab scenario (see ../README.md, M5 section).
//
// Usage: fakepce [-listen 127.0.0.1:4189]
package main

import (
	"bytes"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"time"

	wire "github.com/nttcom/pola/pkg/packet/pcep"
	"github.com/nttcom/pola/pkg/table"

	"pathd-srv6/internal/pcep"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:4189", "address to listen on for the PCC")
	flag.Parse()

	if err := run(*listen); err != nil {
		fmt.Fprintf(os.Stderr, "fakepce: %v\n", err)
		os.Exit(1)
	}
}

func run(addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer ln.Close()

	fmt.Printf("fakepce: listening on %s\n", addr)

	conn, err := ln.Accept()
	if err != nil {
		return fmt.Errorf("accept: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))

	if err := negotiate(conn); err != nil {
		return err
	}
	fmt.Println("fakepce: session up, state synchronization done")

	failures := 0
	check := func(name string, err error) {
		if err != nil {
			fmt.Printf("FAIL %s: %v\n", name, err)
			failures++
			return
		}
		fmt.Printf("PASS %s\n", name)
	}

	check("PCUpdate unknown PLSP-ID -> PCErr 19/3", caseUnknownPlspID(conn))
	check("PCUpdate without ERO -> PCErr 6/9", caseMissingERO(conn))
	check("truncated PCInitiate -> PCErr 10/1", caseTruncatedInitiate(conn))

	if failures > 0 {
		return fmt.Errorf("%d of 3 cases failed", failures)
	}
	fmt.Println("fakepce: all cases passed")
	return nil
}

// negotiate runs the PCE side of OPEN negotiation and reads the
// PCC's state synchronization up to the PLSP-ID 0 marker. The PCC
// sends its OPEN first (trial lesson L1); the exchange mirrors the
// fake PCE of the session unit tests.
func negotiate(conn net.Conn) error {
	msgType, _, err := pcep.ReadMessage(conn)
	if err != nil {
		return fmt.Errorf("read PCC OPEN: %w", err)
	}
	if msgType != wire.MessageTypeOpen {
		return fmt.Errorf("first PCC message = %v, want Open", msgType)
	}

	own := wire.NewOpenMessage(1, 30, 120, wire.DefaultCapabilities())
	b, err := own.Serialize()
	if err != nil {
		return fmt.Errorf("serialize OPEN: %w", err)
	}
	if _, err := conn.Write(b); err != nil {
		return fmt.Errorf("write OPEN: %w", err)
	}

	msgType, _, err = pcep.ReadMessage(conn)
	if err != nil {
		return fmt.Errorf("read PCC Keepalive: %w", err)
	}
	if msgType != wire.MessageTypeKeepalive {
		return fmt.Errorf("message after OPEN = %v, want Keepalive", msgType)
	}

	ka, err := wire.NewKeepaliveMessage().Serialize()
	if err != nil {
		return fmt.Errorf("serialize Keepalive: %w", err)
	}
	if _, err := conn.Write(ka); err != nil {
		return fmt.Errorf("write Keepalive: %w", err)
	}

	for {
		msgType, body, err := pcep.ReadMessage(conn)
		if err != nil {
			return fmt.Errorf("read synchronization PCRpt: %w", err)
		}
		if msgType != wire.MessageTypeReport {
			return fmt.Errorf("message during sync = %v, want Report", msgType)
		}
		var m wire.PCRptMessage
		if err := m.DecodeFromBytes(body); err != nil {
			return fmt.Errorf("decode PCRpt: %w", err)
		}
		for _, r := range m.StateReports {
			if r.LSPObject.PlspID == 0 {
				return nil
			}
		}
	}
}

func testPolicy() table.SRPolicy {
	headend := netip.MustParseAddr("fd00:100::1")
	return table.SRPolicy{
		Headend:  headend,
		Endpoint: netip.MustParseAddr("fd00:100::12"),
		Color:    100,
		Name:     "fakepce-probe",
		SegmentList: []table.Segment{table.SegmentSRv6{
			Sid:       table.SRv6SID(netip.MustParseAddr("5f00:1:2:1::")),
			LocalAddr: headend,
		}},
		CandidatePath: table.CandidatePath{Preference: 100},
	}
}

// readPCErr reads messages until a PCErr arrives (skipping
// Keepalives) and returns it decoded.
func readPCErr(conn net.Conn) (*wire.PCErrMessage, error) {
	for {
		msgType, body, err := pcep.ReadMessage(conn)
		if err != nil {
			return nil, fmt.Errorf("read answer: %w", err)
		}
		switch msgType {
		case wire.MessageTypeKeepalive:
			continue
		case wire.MessageTypeError:
			var m wire.PCErrMessage
			if err := m.DecodeFromBytes(body); err != nil {
				return nil, fmt.Errorf("decode PCErr: %w", err)
			}
			return &m, nil
		default:
			return nil, fmt.Errorf("answer = %v, want PCErr (Error)", msgType)
		}
	}
}

func expectPCErr(conn net.Conn, wantType, wantValue uint8, wantSRP uint32) error {
	m, err := readPCErr(conn)
	if err != nil {
		return err
	}
	if len(m.Errors) != 1 {
		return fmt.Errorf("PCErr carries %d error objects, want 1", len(m.Errors))
	}
	e := m.Errors[0]
	if e.ErrorType != wantType || e.ErrorValue != wantValue {
		return fmt.Errorf("PCErr = type %d value %d, want %d/%d", e.ErrorType, e.ErrorValue, wantType, wantValue)
	}
	ids := m.SRPIDs()
	if len(ids) != 1 || ids[0] != wantSRP {
		return fmt.Errorf("PCErr SRP-IDs = %v, want [%d]", ids, wantSRP)
	}
	return nil
}

func caseUnknownPlspID(conn net.Conn) error {
	pol := testPolicy()
	pol.PlspID = 99

	msg, err := wire.NewPCUpdMessage(4242, pol)
	if err != nil {
		return fmt.Errorf("NewPCUpdMessage: %w", err)
	}
	b, err := msg.Serialize()
	if err != nil {
		return fmt.Errorf("Serialize: %w", err)
	}
	if _, err := conn.Write(b); err != nil {
		return fmt.Errorf("write PCUpdate: %w", err)
	}
	return expectPCErr(conn, 19, 3, 4242)
}

func caseMissingERO(conn net.Conn) error {
	pol := testPolicy()
	pol.PlspID = 1

	msg, err := wire.NewPCUpdMessage(4243, pol)
	if err != nil {
		return fmt.Errorf("NewPCUpdMessage: %w", err)
	}
	b, err := msg.Serialize()
	if err != nil {
		return fmt.Errorf("Serialize: %w", err)
	}

	// Strip the common header, remove the ERO object from the
	// body, and re-frame.
	_, body, err := pcep.ReadMessage(bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("ReadMessage: %w", err)
	}
	var stripped []byte
	for offset := 0; offset < len(body); {
		var hdr wire.CommonObjectHeader
		if err := hdr.DecodeFromBytes(body[offset:]); err != nil {
			return fmt.Errorf("walk objects: %w", err)
		}
		if hdr.ObjectClass != wire.ObjectClassERO {
			stripped = append(stripped, body[offset:offset+int(hdr.ObjectLength)]...)
		}
		offset += int(hdr.ObjectLength)
	}
	if len(stripped) == len(body) {
		return fmt.Errorf("test setup: no ERO object found to strip")
	}

	hdr := wire.NewCommonHeader(wire.MessageTypeUpdate, uint16(int(wire.CommonHeaderLength)+len(stripped)))
	if _, err := conn.Write(append(hdr.Serialize(), stripped...)); err != nil {
		return fmt.Errorf("write stripped PCUpdate: %w", err)
	}
	return expectPCErr(conn, 6, 9, 4243)
}

func caseTruncatedInitiate(conn net.Conn) error {
	msg, err := wire.NewPCInitiateMessage(4244, testPolicy())
	if err != nil {
		return fmt.Errorf("NewPCInitiateMessage: %w", err)
	}
	b, err := msg.Serialize()
	if err != nil {
		return fmt.Errorf("Serialize: %w", err)
	}

	_, body, err := pcep.ReadMessage(bytes.NewReader(b))
	if err != nil {
		return fmt.Errorf("ReadMessage: %w", err)
	}
	truncated := body[:len(body)-4]

	hdr := wire.NewCommonHeader(wire.MessageTypeLSPInitReq, uint16(int(wire.CommonHeaderLength)+len(truncated)))
	if _, err := conn.Write(append(hdr.Serialize(), truncated...)); err != nil {
		return fmt.Errorf("write truncated PCInitiate: %w", err)
	}
	return expectPCErr(conn, 10, 1, 4244)
}
