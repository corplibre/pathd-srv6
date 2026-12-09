package state

import (
	"sort"
	"sync"

	"pathd-srv6/internal/policy"
)

// Entry is one ledger record: a policy held by this PCC plus the
// PCEP bookkeeping that belongs to it.
type Entry struct {
	// PlspID is the PCC-assigned PLSP-ID (RFC 8231 §5.3). PLSP-ID 0
	// is reserved (it marks the end of state synchronization) and is
	// never assigned to a policy.
	PlspID uint32
	// LSPID is the LSP-ID reported in the LSP identifiers TLV of
	// PCRpt messages. This PCC instantiates one candidate path per
	// policy, so the value is 1 for every entry; the field exists so
	// the identifiers of a policy stay attached to its ledger record
	// (and a second instance could be told apart later).
	LSPID uint16
	// Policy is the internal model as last signaled by the PCE. Its
	// headend, endpoint, color, and candidate-path preference are
	// also the retained source of the SR Policy association reported
	// in PCRpt: PCUpdate carries neither an END-POINTS nor an
	// ASSOCIATION object, so the values retained at PCInitiate time
	// are the only source for later reports (trial result §8.1).
	Policy policy.Policy
	// Delegated records whether the PCE holds delegation for this
	// policy (the D flag of RFC 8231). Only delegated policies may
	// be updated or removed by the PCE.
	Delegated bool
	// Installed records whether the policy's steering routes are
	// currently programmed in the kernel by the installer (M3). It
	// is what the LSP operational state of PCRpt reports: a policy
	// whose installation failed is reported down rather than up
	// (design section 3.4). The ledger itself never touches the
	// kernel; the handler updates this flag from the installer's
	// outcome.
	Installed bool
}

// Ledger is the PCC's policy ledger (MVP plan §4, milestone M2):
// PLSP-ID allocation and management, delegation state, and the
// policy lifecycle (create -> update -> remove). It is the source
// the session layer reports from during RFC 8231 state
// synchronization.
//
// The ledger is in memory only. Since M3 the handler programs
// entries into the kernel through the installer and mirrors the
// outcome in Entry.Installed; reconciliation between the ledger
// and the kernel lives in the installer (it owns the kernel side).
// State Timeout handling lives with the handler (M5): the session
// layer reports loss and re-establishment, and on expiry the
// handler removes entries here and withdraws them from the kernel
// through the installer.
//
// A Ledger is safe for concurrent use.
type Ledger struct {
	mu       sync.Mutex
	byPlspID map[uint32]*Entry
	byKey    map[policy.Key]uint32
	next     uint32
}

// NewLedger returns an empty ledger.
func NewLedger() *Ledger {
	return &Ledger{
		byPlspID: make(map[uint32]*Entry),
		byKey:    make(map[policy.Key]uint32),
		next:     1,
	}
}

// Create registers a policy and assigns its PLSP-ID.
//
// If a policy with the same key already exists, it is replaced in
// place and keeps its PLSP-ID: a repeated PCInitiate for the same
// policy re-creates the same LSP rather than minting a second one.
func (l *Ledger) Create(p policy.Policy, delegated bool) Entry {
	l.mu.Lock()
	defer l.mu.Unlock()

	if id, ok := l.byKey[p.Key()]; ok {
		e := l.byPlspID[id]
		e.Policy = p
		e.Delegated = delegated
		return *e
	}

	e := &Entry{
		PlspID:    l.allocLocked(),
		LSPID:     1,
		Policy:    p,
		Delegated: delegated,
	}
	l.byPlspID[e.PlspID] = e
	l.byKey[p.Key()] = e.PlspID

	return *e
}

// Get returns the entry with the given PLSP-ID.
func (l *Ledger) Get(plspID uint32) (Entry, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	e, ok := l.byPlspID[plspID]
	if !ok {
		return Entry{}, false
	}
	return *e, true
}

// FindByKey returns the entry for the policy with the given key.
func (l *Ledger) FindByKey(k policy.Key) (Entry, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	id, ok := l.byKey[k]
	if !ok {
		return Entry{}, false
	}
	return *l.byPlspID[id], true
}

// UpdateSegments replaces the segment list of the active candidate
// path of the policy with the given PLSP-ID (the PCUpdate
// operation). The retained headend, endpoint, color, and preference
// are not touched: PCUpdate does not carry them. It returns the
// updated entry, or false when no such policy exists.
func (l *Ledger) UpdateSegments(plspID uint32, segments []policy.Segment) (Entry, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	e, ok := l.byPlspID[plspID]
	if !ok {
		return Entry{}, false
	}

	if i := e.Policy.ActiveCandidateIndex(); i >= 0 {
		e.Policy.CandidatePaths[i].Segments = segments
	} else {
		e.Policy.CandidatePaths = []policy.CandidatePath{{Segments: segments}}
	}

	return *e, true
}

// SetInstalled records the kernel installation state of the policy
// with the given PLSP-ID (see Entry.Installed). It returns false
// when no such policy exists.
func (l *Ledger) SetInstalled(plspID uint32, installed bool) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	e, ok := l.byPlspID[plspID]
	if !ok {
		return false
	}
	e.Installed = installed
	return true
}

// Remove deletes the policy with the given PLSP-ID and returns its
// last recorded state, which the caller needs to build the removal
// report. It returns false when no such policy exists.
func (l *Ledger) Remove(plspID uint32) (Entry, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()

	e, ok := l.byPlspID[plspID]
	if !ok {
		return Entry{}, false
	}

	delete(l.byPlspID, plspID)
	delete(l.byKey, e.Policy.Key())

	return *e, true
}

// List returns all entries in PLSP-ID order, giving state
// synchronization a deterministic report order.
func (l *Ledger) List() []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()

	ids := make([]uint32, 0, len(l.byPlspID))
	for id := range l.byPlspID {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	entries := make([]Entry, 0, len(ids))
	for _, id := range ids {
		entries = append(entries, *l.byPlspID[id])
	}
	return entries
}

// Len returns the number of policies in the ledger.
func (l *Ledger) Len() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.byPlspID)
}

// allocLocked returns the next free PLSP-ID. IDs increase
// monotonically and are not reused after removal, so a stale report
// can never collide with a new policy.
func (l *Ledger) allocLocked() uint32 {
	for {
		id := l.next
		l.next++
		if id == 0 {
			continue
		}
		if _, used := l.byPlspID[id]; !used {
			return id
		}
	}
}
