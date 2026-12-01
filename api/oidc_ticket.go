package api

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
)

// OIDC login state tickets are valid for ten minutes. A callback that arrives
// after this window is rejected before any user or session row is written.
const oidcTicketTTL = pendingSessionMaxAge

// Ticket claim outcomes. The unknown/expired sentinel keeps the historical
// user-facing message so existing clients and tests keep seeing
// "unknown or expired state".
var (
	ErrOIDCStateUnknown        = errors.New("unknown or expired state")
	ErrOIDCTicketBusy          = errors.New("state is already being processed")
	ErrOIDCTicketUsed          = errors.New("state has already been used")
	ErrOIDCFingerprintMismatch = errors.New("client fingerprint mismatch")
)

type oidcTicketKind string

const (
	oidcTicketLogin    oidcTicketKind = "login"
	oidcTicketElevate  oidcTicketKind = "elevate"
	oidcTicketExternal oidcTicketKind = "external"
)

type oidcTicketStatus string

const (
	oidcTicketOpen      oidcTicketStatus = "open"
	oidcTicketClaimed   oidcTicketStatus = "claimed"
	oidcTicketCompleted oidcTicketStatus = "completed"
)

type oidcAuditAction string

const (
	auditTicketIssued        oidcAuditAction = "ticket_issued"
	auditTicketClaimed       oidcAuditAction = "ticket_claimed"
	auditTicketContended     oidcAuditAction = "ticket_claim_contended"
	auditTicketReleased      oidcAuditAction = "ticket_released"
	auditTicketCompleted     oidcAuditAction = "ticket_completed"
	auditTicketReplayed      oidcAuditAction = "ticket_replay_blocked"
	auditTicketExpired       oidcAuditAction = "ticket_expired_destroyed"
	auditTicketUnknown       oidcAuditAction = "ticket_unknown_state"
	auditFingerprintMismatch oidcAuditAction = "fingerprint_mismatch"
)

// oidcTicketPayload holds the flow-specific data that must survive from the
// authorization start until the callback is validated.
type oidcTicketPayload struct {
	RedirectURI string
	ClientName  string
	Elevate     *pendingElevation
}

// oidcReceipt is the one-time success outcome of a completed ticket.
type oidcReceipt struct {
	UserID   uint
	ClientID uint
}

// oidcTicket is a single OIDC authorization state with its lifecycle.
type oidcTicket struct {
	State       string
	Kind        oidcTicketKind
	RedirectURI string
	ClientName  string
	Elevate     *pendingElevation
	CreatedAt   time.Time
	ExpiresAt   time.Time
	Fingerprint string
	Status      oidcTicketStatus
	ClaimID     string
	ClaimedAt   time.Time
	CompletedAt time.Time
	ReceiptSeq  uint64
	UserID      uint
	ClientID    uint
}

// oidcAuditEvent is one append-only ledger entry. Every state transition and
// every rejected attempt leaves a sequenced record (and a structured log line).
type oidcAuditEvent struct {
	Seq         uint64
	At          time.Time
	StateRef    string
	Kind        oidcTicketKind
	Action      oidcAuditAction
	Status      oidcTicketStatus
	Fingerprint string
	ClaimID     string
	Detail      string
}

// oidcTicketStore is the atomic, single-winner registry for OIDC state
// tickets. All operations are guarded by one mutex so a concurrent callback
// pair can never both win the same ticket.
type oidcTicketStore struct {
	mu       sync.Mutex
	now      func() time.Time
	ttl      time.Duration
	tickets  map[string]*oidcTicket
	audit    []oidcAuditEvent
	nextSeq  uint64
	claimSeq uint64
}

func newOIDCTicketStore(now func() time.Time, ttl time.Duration) *oidcTicketStore {
	if now == nil {
		now = time.Now
	}
	if ttl <= 0 {
		ttl = oidcTicketTTL
	}
	return &oidcTicketStore{
		now:     now,
		ttl:     ttl,
		tickets: make(map[string]*oidcTicket),
	}
}

// Issue creates a fresh ticket with its expiry and client fingerprint.
func (s *oidcTicketStore) Issue(state string, kind oidcTicketKind, payload oidcTicketPayload, fingerprint string) *oidcTicket {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	s.sweepExpiredLocked(now)

	ticket := &oidcTicket{
		State:       state,
		Kind:        kind,
		RedirectURI: payload.RedirectURI,
		ClientName:  payload.ClientName,
		Elevate:     payload.Elevate,
		CreatedAt:   now,
		ExpiresAt:   now.Add(s.ttl),
		Fingerprint: fingerprint,
		Status:      oidcTicketOpen,
	}
	s.tickets[state] = ticket
	s.appendAuditLocked(now, ticket, auditTicketIssued, "", "ticket issued")
	return cloneOIDCTicket(ticket)
}

// Claim atomically takes ownership of a ticket. Exactly one caller for an open
// ticket receives the ticket; every other caller gets a distinct error. An
// expired ticket is destroyed immediately and audited.
func (s *oidcTicketStore) Claim(state, fingerprint string) (*oidcTicket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	ticket, ok := s.tickets[state]
	if !ok {
		event := s.appendAuditLocked(now, &oidcTicket{State: state, Fingerprint: fingerprint}, auditTicketUnknown, "", "state was not found")
		emitOIDCAuditLog(event)
		return nil, ErrOIDCStateUnknown
	}

	if !now.Before(ticket.ExpiresAt) {
		delete(s.tickets, state)
		event := s.appendAuditLocked(now, ticket, auditTicketExpired, ticket.ClaimID,
			fmt.Sprintf("ticket expired after %s", now.Sub(ticket.CreatedAt).Round(time.Second)))
		emitOIDCAuditLog(event)
		return nil, ErrOIDCStateUnknown
	}

	if ticket.Fingerprint != "" && fingerprint != "" && ticket.Fingerprint != fingerprint {
		event := s.appendAuditLocked(now, ticket, auditFingerprintMismatch, ticket.ClaimID,
			"request fingerprint does not match the ticket fingerprint")
		emitOIDCAuditLog(event)
		return nil, ErrOIDCFingerprintMismatch
	}

	switch ticket.Status {
	case oidcTicketOpen:
		s.claimSeq++
		ticket.Status = oidcTicketClaimed
		ticket.ClaimID = fmt.Sprintf("claim-%d", s.claimSeq)
		ticket.ClaimedAt = now
		event := s.appendAuditLocked(now, ticket, auditTicketClaimed, ticket.ClaimID, "single winner claimed the ticket")
		emitOIDCAuditLog(event)
		return cloneOIDCTicket(ticket), nil
	case oidcTicketClaimed:
		event := s.appendAuditLocked(now, ticket, auditTicketContended, ticket.ClaimID,
			"another callback already owns this ticket")
		emitOIDCAuditLog(event)
		return nil, ErrOIDCTicketBusy
	case oidcTicketCompleted:
		event := s.appendAuditLocked(now, ticket, auditTicketReplayed, ticket.ClaimID,
			"callback arrived after the success receipt was issued")
		emitOIDCAuditLog(event)
		return nil, ErrOIDCTicketUsed
	default:
		return nil, ErrOIDCStateUnknown
	}
}

// Release returns a claimed ticket to the open pool after a step before the
// final commit failed (for example the upstream token exchange). The state is
// therefore not eaten by an upstream failure and may be claimed again within
// its validity window.
func (s *oidcTicketStore) Release(state, claimID, reason string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	ticket, ok := s.tickets[state]
	if !ok || ticket.Status != oidcTicketClaimed || ticket.ClaimID != claimID {
		return false
	}
	ticket.Status = oidcTicketOpen
	ticket.ClaimID = ""
	ticket.ClaimedAt = time.Time{}
	event := s.appendAuditLocked(s.now(), ticket, auditTicketReleased, claimID, reason)
	emitOIDCAuditLog(event)
	return true
}

// Complete terminalizes a claimed ticket and records the one success receipt.
// It is a compare-and-set on the claim identity so the receipt can be issued
// at most once.
func (s *oidcTicketStore) Complete(state, claimID string, receipt oidcReceipt) (*oidcTicket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	ticket, ok := s.tickets[state]
	if !ok {
		return nil, ErrOIDCStateUnknown
	}
	if ticket.Status == oidcTicketCompleted {
		return nil, ErrOIDCTicketUsed
	}
	if ticket.Status != oidcTicketClaimed || ticket.ClaimID != claimID {
		return nil, ErrOIDCTicketBusy
	}

	ticket.Status = oidcTicketCompleted
	ticket.CompletedAt = now
	ticket.UserID = receipt.UserID
	ticket.ClientID = receipt.ClientID
	event := s.appendAuditLocked(now, ticket, auditTicketCompleted, claimID,
		fmt.Sprintf("success receipt issued: user_id=%d client_id=%d", receipt.UserID, receipt.ClientID))
	ticket.ReceiptSeq = event.Seq
	emitOIDCAuditLog(event)
	return cloneOIDCTicket(ticket), nil
}

// SweepExpired destroys every expired ticket immediately and audits each one.
func (s *oidcTicketStore) SweepExpired() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sweepExpiredLocked(s.now())
}

func (s *oidcTicketStore) sweepExpiredLocked(now time.Time) int {
	removed := 0
	for state, ticket := range s.tickets {
		if now.Before(ticket.ExpiresAt) {
			continue
		}
		delete(s.tickets, state)
		event := s.appendAuditLocked(now, ticket, auditTicketExpired, ticket.ClaimID, "expired ticket swept")
		emitOIDCAuditLog(event)
		removed++
	}
	return removed
}

// Ticket returns a copy of a ticket for inspection (tests and diagnostics).
func (s *oidcTicketStore) Ticket(state string) (*oidcTicket, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ticket, ok := s.tickets[state]
	if !ok {
		return nil, false
	}
	return cloneOIDCTicket(ticket), true
}

// Audit returns a copy of the ordered audit ledger.
func (s *oidcTicketStore) Audit() []oidcAuditEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	events := make([]oidcAuditEvent, len(s.audit))
	copy(events, s.audit)
	return events
}

func (s *oidcTicketStore) appendAuditLocked(now time.Time, ticket *oidcTicket, action oidcAuditAction, claimID, detail string) oidcAuditEvent {
	s.nextSeq++
	event := oidcAuditEvent{
		Seq:         s.nextSeq,
		At:          now,
		StateRef:    stateRef(ticket.State),
		Kind:        ticket.Kind,
		Action:      action,
		Status:      ticket.Status,
		Fingerprint: ticket.Fingerprint,
		ClaimID:     claimID,
		Detail:      detail,
	}
	s.audit = append(s.audit, event)
	return event
}

func cloneOIDCTicket(ticket *oidcTicket) *oidcTicket {
	if ticket == nil {
		return nil
	}
	clone := *ticket
	if ticket.Elevate != nil {
		elevate := *ticket.Elevate
		clone.Elevate = &elevate
	}
	return &clone
}

func stateRef(state string) string {
	sum := sha256.Sum256([]byte(state))
	return hex.EncodeToString(sum[:])[:16]
}

// fingerprintFromHTTPRequest derives a stable client fingerprint from the
// network identity and user agent. It binds a ticket to the client that
// started the flow so a stolen or replayed state from another client cannot
// be wired onto the same login.
func fingerprintFromHTTPRequest(request *http.Request) string {
	if request == nil {
		return ""
	}
	ip := strings.TrimSpace(request.RemoteAddr)
	if host, _, err := net.SplitHostPort(ip); err == nil {
		ip = host
	}
	if forwarded := request.Header.Get("X-Forwarded-For"); forwarded != "" {
		if first := strings.TrimSpace(strings.Split(forwarded, ",")[0]); first != "" {
			ip = first
		}
	}
	fingerprintInput := ip + "|" + request.UserAgent()
	sum := sha256.Sum256([]byte(fingerprintInput))
	return hex.EncodeToString(sum[:])
}

func emitOIDCAuditLog(event oidcAuditEvent) {
	eventLog := log.With().
		Str("component", "oidc").
		Str("audit_action", string(event.Action)).
		Str("state_ref", event.StateRef).
		Str("ticket_kind", string(event.Kind)).
		Str("claim_id", event.ClaimID).
		Str("detail", event.Detail).
		Logger()
	switch event.Action {
	case auditTicketIssued, auditTicketClaimed, auditTicketCompleted:
		eventLog.Info().Msg("OIDC state ticket audit")
	default:
		eventLog.Warn().Msg("OIDC state ticket audit")
	}
}

// oidcClaimErrorStatus maps a ticket store error to an HTTP status.
func oidcClaimErrorStatus(err error) (int, string) {
	switch {
	case errors.Is(err, ErrOIDCFingerprintMismatch):
		return http.StatusForbidden, err.Error()
	case errors.Is(err, ErrOIDCTicketBusy):
		return http.StatusConflict, err.Error()
	case errors.Is(err, ErrOIDCTicketUsed):
		return http.StatusBadRequest, err.Error()
	case errors.Is(err, ErrOIDCStateUnknown):
		return http.StatusBadRequest, ErrOIDCStateUnknown.Error()
	default:
		return http.StatusBadRequest, ErrOIDCStateUnknown.Error()
	}
}
