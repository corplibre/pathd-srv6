package pcep

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	wire "github.com/nttcom/pola/pkg/packet/pcep"
)

type recordingHandler struct {
	mu    sync.Mutex
	types []wire.MessageType
}

func (h *recordingHandler) HandleMessage(msgType wire.MessageType, _ []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.types = append(h.types, msgType)
}

func (h *recordingHandler) seen(msgType wire.MessageType) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, t := range h.types {
		if t == msgType {
			return true
		}
	}
	return false
}

// fakePCE plays the PCE side of OPEN negotiation and state
// synchronization on conn, mirroring Pola's strictness: it fails the
// test if the PCC sends anything before its OPEN (trial lesson L1).
// It reports the decoded synchronization reports on syncCh, then
// sends one Notification (a message type the session layer only
// classifies in M1) and waits for the connection to close.
func fakePCE(t *testing.T, conn net.Conn, syncCh chan<- *wire.PCRptMessage) {
	t.Helper()

	// 1. The first message from the PCC must be its OPEN.
	msgType, body, err := ReadMessage(conn)
	if err != nil {
		t.Errorf("fake PCE: read PCC OPEN: %v", err)
		return
	}
	if msgType != wire.MessageTypeOpen {
		t.Errorf("fake PCE: first PCC message = %v, want Open (OPEN must precede any Keepalive)", msgType)
		return
	}
	var peerOpen wire.OpenMessage
	if err := peerOpen.DecodeFromBytes(body); err != nil {
		t.Errorf("fake PCE: decode PCC OPEN: %v", err)
		return
	}

	// 2. Send our OPEN, expect the PCC's Keepalive acknowledgement,
	//    then acknowledge the PCC's OPEN with our Keepalive.
	own := wire.NewOpenMessage(1, 30, 120, wire.DefaultCapabilities())
	b, err := own.Serialize()
	if err != nil {
		t.Errorf("fake PCE: serialize OPEN: %v", err)
		return
	}
	if _, err := conn.Write(b); err != nil {
		t.Errorf("fake PCE: write OPEN: %v", err)
		return
	}

	msgType, _, err = ReadMessage(conn)
	if err != nil {
		t.Errorf("fake PCE: read PCC Keepalive: %v", err)
		return
	}
	if msgType != wire.MessageTypeKeepalive {
		t.Errorf("fake PCE: message after OPEN = %v, want Keepalive", msgType)
		return
	}

	ka, err := wire.NewKeepaliveMessage().Serialize()
	if err != nil {
		t.Errorf("fake PCE: serialize Keepalive: %v", err)
		return
	}
	if _, err := conn.Write(ka); err != nil {
		t.Errorf("fake PCE: write Keepalive: %v", err)
		return
	}

	// 3. Read PCRpt messages until the end-of-sync marker arrives.
	for {
		msgType, body, err := ReadMessage(conn)
		if err != nil {
			t.Errorf("fake PCE: read PCRpt: %v", err)
			return
		}
		if msgType != wire.MessageTypeReport {
			t.Errorf("fake PCE: message during sync = %v, want Report", msgType)
			return
		}
		var m wire.PCRptMessage
		if err := m.DecodeFromBytes(body); err != nil {
			t.Errorf("fake PCE: decode PCRpt: %v", err)
			return
		}
		for _, r := range m.StateReports {
			if r.LSPObject.PlspID == 0 {
				syncCh <- &m
				goto synced
			}
		}
	}
synced:

	// 4. Send a Notification; the M1 session layer must classify and
	//    forward it to the handler, not choke on it.
	hdr := wire.NewCommonHeader(wire.MessageTypeNotification, wire.CommonHeaderLength)
	if _, err := conn.Write(hdr.Serialize()); err != nil {
		t.Errorf("fake PCE: write Notification: %v", err)
		return
	}

	// 5. Drain until the PCC closes (the test cancels the context,
	//    which makes the client send Close and drop the connection).
	for {
		if _, _, err := ReadMessage(conn); err != nil {
			return
		}
	}
}

func TestSessionNegotiationAndSync(t *testing.T) {
	clientConn, pceConn := net.Pipe()
	defer pceConn.Close()

	syncCh := make(chan *wire.PCRptMessage, 1)
	go fakePCE(t, pceConn, syncCh)

	handler := &recordingHandler{}
	client := NewClient(Config{
		PCEAddr:   "pipe",
		Keepalive: 30,
		DeadTimer: 120,
		Handler:   handler,
	})

	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() {
		s := &session{cfg: client.cfg, conn: clientConn, client: client}
		serveErr <- s.run(ctx)
	}()

	select {
	case m := <-syncCh:
		found := false
		for _, r := range m.StateReports {
			if r.LSPObject.PlspID == 0 {
				found = true
			}
		}
		if !found {
			t.Error("synchronization finished without a PLSP-ID 0 report")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for state synchronization")
	}

	deadline := time.Now().Add(5 * time.Second)
	for !handler.seen(wire.MessageTypeNotification) {
		if time.Now().After(deadline) {
			t.Fatal("Notification was not forwarded to the handler")
		}
		time.Sleep(10 * time.Millisecond)
	}

	if _, ok := client.Peer(); !ok {
		t.Error("peer info not recorded after negotiation")
	}

	cancel()
	select {
	case err := <-serveErr:
		if err != nil {
			t.Errorf("session run returned %v, want nil on context cancel", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("session did not stop after context cancel")
	}
}
