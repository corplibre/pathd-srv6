package pcep

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	wire "github.com/nttcom/pola/pkg/packet/pcep"
)

// ReportSource provides the PCC's current LSP state for RFC 8231 state
// synchronization. The session calls SyncReports once per (re)connect,
// after OPEN negotiation, sends the returned reports, and appends the
// PLSP-ID 0 end-of-sync marker itself.
type ReportSource interface {
	SyncReports() []*wire.StateReport
}

// MessageHandler receives the PCEP messages the session layer does not
// consume itself (PCInitiate, PCUpdate, PCReq, Notification, ...).
// M1 only classifies messages by type and forwards them; the policy
// handling lands in M2.
type MessageHandler interface {
	HandleMessage(msgType wire.MessageType, body []byte)
}

// PeerInfo describes the PCE as learned from its OPEN object.
type PeerInfo struct {
	SessionID    uint8
	Keepalive    uint8
	DeadTimer    uint8
	Capabilities []wire.CapabilityInterface
}

// Config configures a Client. Zero fields take the defaults noted per
// field.
type Config struct {
	// PCEAddr is the host:port of the PCE (PCEP port, normally 4189).
	PCEAddr string
	// LocalAddr optionally binds the source address (host:port; the
	// port may be 0). Empty means the kernel chooses.
	LocalAddr string
	// SessionID is the PCEP session ID sent in our OPEN (default 1).
	SessionID uint8
	// Keepalive is the keepalive interval in seconds advertised in our
	// OPEN and used for sending (default 30).
	Keepalive uint8
	// DeadTimer is the dead timer in seconds advertised in our OPEN
	// (default 120).
	DeadTimer uint8
	// OpenWait bounds OPEN negotiation (default 60s).
	OpenWait time.Duration
	// ReconnectMin and ReconnectMax bound the reconnect backoff
	// (defaults 1s and 30s). Reconnecting also waits for the previous
	// session to close completely (see session.run).
	ReconnectMin time.Duration
	ReconnectMax time.Duration
	// Logger defaults to slog.Default().
	Logger *slog.Logger
	// Source provides the state reports for synchronization; nil
	// means the PCC holds no LSPs (an empty synchronization).
	Source ReportSource
	// Handler receives messages the session layer does not consume;
	// nil means they are logged and ignored.
	Handler MessageHandler
	// OnSessionUp is called after a session is established and
	// state synchronization has completed; OnSessionDown is called
	// when an established session ends, for any reason (peer close,
	// dead timer, dial failure of a later attempt does not re-fire
	// it). Both are optional, run on the client's goroutine, and
	// must be quick and non-blocking. The State Timeout keeper is
	// driven through these callbacks (M5).
	OnSessionUp   func()
	OnSessionDown func()
}

func (c Config) withDefaults() Config {
	if c.SessionID == 0 {
		c.SessionID = 1
	}
	if c.Keepalive == 0 {
		c.Keepalive = 30
	}
	if c.DeadTimer == 0 {
		c.DeadTimer = 120
	}
	if c.OpenWait <= 0 {
		c.OpenWait = 60 * time.Second
	}
	if c.ReconnectMin <= 0 {
		c.ReconnectMin = time.Second
	}
	if c.ReconnectMax <= 0 {
		c.ReconnectMax = 30 * time.Second
	}
	if c.ReconnectMax < c.ReconnectMin {
		c.ReconnectMax = c.ReconnectMin
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	return c
}

// Client is a PCEP client (PCC) that maintains a session with one PCE,
// reconnecting with backoff until the context is cancelled.
type Client struct {
	cfg Config

	mu     sync.Mutex
	active *session
	peer   PeerInfo
	hasPCE bool
}

// NewClient creates a Client. Call Run to connect.
func NewClient(cfg Config) *Client {
	return &Client{cfg: cfg.withDefaults()}
}

// Peer returns the OPEN parameters of the currently connected PCE.
func (c *Client) Peer() (PeerInfo, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.peer, c.hasPCE
}

// SendReports sends state reports on the active session (used by the
// state/policy layers from M2 on to report changes outside of
// synchronization). It fails when no session is up.
func (c *Client) SendReports(reports ...*wire.StateReport) error {
	c.mu.Lock()
	s := c.active
	c.mu.Unlock()

	if s == nil {
		return errors.New("no active PCEP session")
	}

	b, err := SerializePCRpt(reports...)
	if err != nil {
		return err
	}

	return s.sendRaw(b)
}

// SendError sends a PCErr message on the active session (used by
// the policy handler from M5 on to answer operations it cannot
// honour). It fails when no session is up.
func (c *Client) SendError(msg *wire.PCErrMessage) error {
	c.mu.Lock()
	s := c.active
	c.mu.Unlock()

	if s == nil {
		return errors.New("no active PCEP session")
	}

	return s.sendMessage(msg)
}

// Run connects to the PCE and maintains the session, reconnecting with
// backoff after failures, until ctx is cancelled. It returns nil on
// context cancellation.
func (c *Client) Run(ctx context.Context) error {
	backoff := c.cfg.ReconnectMin

	for {
		start := time.Now()
		err := c.serveOnce(ctx)

		if ctx.Err() != nil {
			return nil
		}

		if err != nil {
			c.cfg.Logger.Warn("pcep session ended", "err", err)
		}

		// A session that survived a while resets the backoff.
		if time.Since(start) > time.Minute {
			backoff = c.cfg.ReconnectMin
		}

		c.cfg.Logger.Info("reconnecting to PCE", "after", backoff)

		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}

		backoff *= 2
		if backoff > c.cfg.ReconnectMax {
			backoff = c.cfg.ReconnectMax
		}
	}
}

// serveOnce dials the PCE and runs one session to completion.
func (c *Client) serveOnce(ctx context.Context) error {
	dialer := net.Dialer{Timeout: 10 * time.Second}
	if c.cfg.LocalAddr != "" {
		local, err := net.ResolveTCPAddr("tcp", c.cfg.LocalAddr)
		if err != nil {
			return fmt.Errorf("resolve local address: %w", err)
		}
		dialer.LocalAddr = local
	}

	conn, err := dialer.DialContext(ctx, "tcp", c.cfg.PCEAddr)
	if err != nil {
		return fmt.Errorf("dial PCE %s: %w", c.cfg.PCEAddr, err)
	}

	s := &session{cfg: c.cfg, conn: conn}

	c.mu.Lock()
	c.active = s
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		if c.active == s {
			c.active = nil
		}
		c.hasPCE = false
		c.mu.Unlock()
	}()

	s.client = c
	err = s.run(ctx)

	// The session counts as lost for State Timeout purposes only
	// if it had actually been established and synchronized; a
	// failed dial or negotiation never armed anything.
	if s.established && c.cfg.OnSessionDown != nil {
		c.cfg.OnSessionDown()
	}

	return err
}

type session struct {
	cfg    Config
	client *Client
	conn   net.Conn

	sendMu   sync.Mutex
	lastRecv atomic.Int64 // UnixNano of the last received message
	peer     PeerInfo

	// established is set once OPEN negotiation and state
	// synchronization have both completed (see run).
	established bool
}

func (s *session) log() *slog.Logger { return s.cfg.Logger }

func (s *session) touch() { s.lastRecv.Store(time.Now().UnixNano()) }

func (s *session) sendRaw(b []byte) error {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()

	_, err := s.conn.Write(b)
	return err
}

func (s *session) sendMessage(m wire.Message) error {
	b, err := m.Serialize()
	if err != nil {
		return fmt.Errorf("serialize %T: %w", m, err)
	}

	return s.sendRaw(b)
}

// run executes one session: OPEN negotiation, state synchronization,
// then steady state. It returns only after the connection is closed
// and the reader goroutine has exited, so a reconnect never overlaps
// the previous session on the PCE side (trial §7-6: Pola rejects a
// second session attempt while the old one is still closing).
func (s *session) run(ctx context.Context) error {
	var readerDone chan struct{}
	defer func() {
		s.conn.Close()
		if readerDone != nil {
			<-readerDone
		}
	}()

	if err := s.negotiate(); err != nil {
		return err
	}

	if err := s.synchronize(); err != nil {
		return fmt.Errorf("state synchronization: %w", err)
	}

	s.established = true
	if s.cfg.OnSessionUp != nil {
		s.cfg.OnSessionUp()
	}

	s.log().Info("pcep session established and synchronized",
		"peerSessionID", s.peer.SessionID,
		"peerKeepalive", s.peer.Keepalive,
		"peerDeadTimer", s.peer.DeadTimer)

	readerDone = make(chan struct{})
	return s.serve(ctx, readerDone)
}

// negotiate runs OPEN negotiation (RFC 5440 §6.2).
//
// Trial lesson L1 (§7-1): our OPEN goes out first, before anything
// else. A Keepalive answering the peer's OPEN must never precede our
// own OPEN on the wire; strict PCEs (Pola) reject that sequence with
// PCErr Error-Type=1 / Error-Value=1.
func (s *session) negotiate() error {
	openMsg := wire.NewOpenMessage(s.cfg.SessionID, s.cfg.Keepalive, s.cfg.DeadTimer, AdvertisedCapabilities())
	if err := s.sendMessage(openMsg); err != nil {
		return fmt.Errorf("send OPEN: %w", err)
	}

	deadline := time.Now().Add(s.cfg.OpenWait)
	peerOpened := false

	for {
		if err := s.conn.SetReadDeadline(deadline); err != nil {
			return fmt.Errorf("set read deadline: %w", err)
		}

		msgType, body, err := ReadMessage(s.conn)
		if err != nil {
			return fmt.Errorf("OPEN negotiation: %w", err)
		}
		s.touch()

		switch msgType {
		case wire.MessageTypeOpen:
			if peerOpened {
				return errors.New("second OPEN during negotiation")
			}

			var peerOpen wire.OpenMessage
			if err := peerOpen.DecodeFromBytes(body); err != nil {
				return fmt.Errorf("decode peer OPEN: %w", err)
			}

			s.peer = PeerInfo{
				SessionID:    peerOpen.OpenObject.Sid,
				Keepalive:    peerOpen.OpenObject.Keepalive,
				DeadTimer:    peerOpen.OpenObject.Deadtime,
				Capabilities: peerOpen.OpenObject.Caps,
			}
			if s.client != nil {
				s.client.mu.Lock()
				s.client.peer = s.peer
				s.client.hasPCE = true
				s.client.mu.Unlock()
			}
			peerOpened = true

			// Acknowledge the peer's OPEN (our OPEN is already out).
			if err := s.sendMessage(wire.NewKeepaliveMessage()); err != nil {
				return fmt.Errorf("send Keepalive: %w", err)
			}
		case wire.MessageTypeKeepalive:
			// The peer acknowledged our OPEN.
			if !peerOpened {
				return errors.New("Keepalive received before the peer's OPEN")
			}
			return nil
		case wire.MessageTypeError:
			var errMsg wire.PCErrMessage
			if err := errMsg.DecodeFromBytes(body); err != nil {
				return fmt.Errorf("PCErr during negotiation (undecodable body): %w", err)
			}
			return fmt.Errorf("PCErr during negotiation: %s", formatErrors(errMsg.Errors))
		case wire.MessageTypeClose:
			return errors.New("peer closed the session during OPEN negotiation")
		default:
			return fmt.Errorf("unexpected %s during OPEN negotiation", msgType)
		}
	}
}

// synchronize performs RFC 8231 state synchronization: the reports
// from the ReportSource (if any), followed by the PLSP-ID 0
// end-of-sync marker. Pola keeps the session in "LSP-DB Sync:
// pending" and refuses policy operations until the marker arrives
// (trial §7-2).
func (s *session) synchronize() error {
	var reports []*wire.StateReport
	if s.cfg.Source != nil {
		reports = s.cfg.Source.SyncReports()
	}

	if len(reports) > 0 {
		b, err := SerializePCRpt(reports...)
		if err != nil {
			return err
		}
		if err := s.sendRaw(b); err != nil {
			return fmt.Errorf("send PCRpt (state reports): %w", err)
		}
	}

	b, err := SerializePCRpt(EndOfSyncReport())
	if err != nil {
		return err
	}
	if err := s.sendRaw(b); err != nil {
		return fmt.Errorf("send PCRpt (end of sync): %w", err)
	}

	return nil
}

type incoming struct {
	msgType wire.MessageType
	body    []byte
	err     error
}

// serve is the steady-state loop: keepalives out, dead-timer
// watchdog, and dispatch of received messages.
func (s *session) serve(ctx context.Context, readerDone chan struct{}) error {
	if err := s.conn.SetReadDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clear read deadline: %w", err)
	}

	stop := make(chan struct{})
	defer close(stop)

	msgs := make(chan incoming, 16)
	go func() {
		defer close(readerDone)
		for {
			msgType, body, err := ReadMessage(s.conn)
			if err != nil {
				select {
				case msgs <- incoming{err: err}:
				case <-stop:
				}
				return
			}
			s.touch()
			select {
			case msgs <- incoming{msgType: msgType, body: body}:
			case <-stop:
				return
			}
		}
	}()

	var keepaliveC <-chan time.Time
	if s.cfg.Keepalive > 0 {
		ticker := time.NewTicker(time.Duration(s.cfg.Keepalive) * time.Second)
		defer ticker.Stop()
		keepaliveC = ticker.C
	}

	watchdog := time.NewTicker(time.Second)
	defer watchdog.Stop()

	deadAfter := s.peerDeadDuration()

	for {
		select {
		case <-ctx.Done():
			// Graceful close so the PCE drops the session at once
			// instead of waiting for its dead timer.
			_ = s.sendMessage(wire.NewCloseMessage(wire.CloseReasonNoExplanationProvided))
			return nil
		case in := <-msgs:
			if in.err != nil {
				if errors.Is(in.err, io.EOF) {
					return errors.New("peer closed the TCP connection")
				}
				return fmt.Errorf("read PCEP message: %w", in.err)
			}
			if err := s.dispatch(in.msgType, in.body); err != nil {
				return err
			}
		case <-keepaliveC:
			if err := s.sendMessage(wire.NewKeepaliveMessage()); err != nil {
				return fmt.Errorf("send Keepalive: %w", err)
			}
		case <-watchdog.C:
			if deadAfter > 0 && time.Since(time.Unix(0, s.lastRecv.Load())) > deadAfter {
				_ = s.sendMessage(wire.NewCloseMessage(wire.CloseReasonDeadTimerExpired))
				return fmt.Errorf("dead timer expired: no message from PCE for %s", deadAfter)
			}
		}
	}
}

// peerDeadDuration derives how long the peer may stay silent before
// the session is declared dead, from the peer's OPEN: its DeadTimer
// when given, else four times its Keepalive (the multiplier Pola
// itself uses), else 0 (watchdog disabled).
func (s *session) peerDeadDuration() time.Duration {
	if s.peer.DeadTimer > 0 {
		return time.Duration(s.peer.DeadTimer) * time.Second
	}
	if s.peer.Keepalive > 0 {
		return time.Duration(wire.DeadTimerFor(s.peer.Keepalive)) * time.Second
	}
	return 0
}

// dispatch handles one steady-state message. It returns an error only
// when the session must end.
func (s *session) dispatch(msgType wire.MessageType, body []byte) error {
	switch msgType {
	case wire.MessageTypeKeepalive:
		// Liveness only; lastRecv was updated by the reader.
		return nil
	case wire.MessageTypeError:
		var errMsg wire.PCErrMessage
		if err := errMsg.DecodeFromBytes(body); err != nil {
			s.log().Warn("undecodable PCErr received", "err", err)
			return nil
		}
		s.log().Warn("PCErr received", "errors", formatErrors(errMsg.Errors), "srpIDs", errMsg.SRPIDs())
		return nil
	case wire.MessageTypeClose:
		return errors.New("peer sent a Close message")
	default:
		// PCInitiate, PCUpdate, PCReq, Notification, and anything
		// else: M1 classifies by type and forwards; the handling
		// itself lands in M2.
		if s.cfg.Handler != nil {
			s.cfg.Handler.HandleMessage(msgType, body)
		} else {
			s.log().Debug("ignoring message (no handler registered)", "type", msgType.String())
		}
		return nil
	}
}

func formatErrors(errs []*wire.ErrorObject) string {
	parts := make([]string, 0, len(errs))
	for _, e := range errs {
		parts = append(parts, fmt.Sprintf("error-type=%d error-value=%d", e.ErrorType, e.ErrorValue))
	}
	return strings.Join(parts, ", ")
}
