package pcep

import (
	"context"
	"net"
	"testing"
	"time"

	wire "github.com/nttcom/pola/pkg/packet/pcep"
)

// TestSessionUpDownCallbacks checks the M5 session lifecycle
// callbacks over a real TCP connection: OnSessionUp fires once the
// session is established and synchronized, OnSessionDown fires
// when that session ends. The State Timeout keeper hangs off these
// two callbacks.
func TestSessionUpDownCallbacks(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	syncCh := make(chan *wire.PCRptMessage, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		fakePCE(t, conn, syncCh)
	}()

	up := make(chan struct{}, 1)
	down := make(chan struct{}, 1)
	signal := func(ch chan struct{}) func() {
		return func() {
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}

	client := NewClient(Config{
		PCEAddr:       ln.Addr().String(),
		Keepalive:     30,
		DeadTimer:     120,
		ReconnectMin:  50 * time.Millisecond,
		ReconnectMax:  100 * time.Millisecond,
		OnSessionUp:   signal(up),
		OnSessionDown: signal(down),
	})

	ctx, cancel := context.WithCancel(context.Background())
	runErr := make(chan error, 1)
	go func() { runErr <- client.Run(ctx) }()

	select {
	case <-up:
	case <-time.After(10 * time.Second):
		t.Fatal("OnSessionUp was not called after synchronization")
	}

	cancel()

	select {
	case <-down:
	case <-time.After(5 * time.Second):
		t.Fatal("OnSessionDown was not called after the session ended")
	}

	select {
	case err := <-runErr:
		if err != nil {
			t.Errorf("client Run returned %v, want nil on context cancel", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client Run did not return after context cancel")
	}
}
