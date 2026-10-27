package secretdelivery

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"
)

// The frame handler (contract §5.1, §5.3, §5.4, §5.9, §5.10): everything the
// WebSocket client needs to run host secret delivery commands, independent of
// the WebSocket itself. internal/ws decodes frames, hands them to a Handler and
// provides the frame writer and the proof signer; the Handler never touches a
// connection.
//
// # One command
//
//	secret_delivery frame
//	  → secret:deliver granted AND policy usable      else refused_disabled
//	  → payload decodes strictly (§3.2)               else refused_invalid_payload
//	  → per-target lock (serial key, §3.4), one of MaxConcurrentDeliveries slots
//	  apply:  Host.PrepareApply (local gates + manifest decision, no value)
//	          → secret_material_request (fresh X25519 key, signed proof)
//	          → secret_material → OpenHostMaterial (AAD rebuilt locally) → Host.Apply
//	  delete: Host.Delete
//	  → secret_delivery_result (signed proof) → capability report kicked
//
// The whole command runs inside DeliveryBudget. A frame for a command id that
// is still being processed is ignored; the same id arriving later runs again,
// so a redispatch works.
//
// # What never happens
//
// No log line, error text, result or frame built here contains a value, its
// length or a hash of it: logs carry command ids, attempt numbers, HTTP
// statuses and result codes only, and the payload is never logged. Only a
// secret_material_request frame carries key material, and that is the
// per-command X25519 PUBLIC key. The recipient private key lives only in the
// goroutine that asked for material; crypto/ecdh offers no way to zero it, so
// it is dropped, not wiped. The opened value is handed to Host.Apply, which
// zeroes it.

// WebSocket frame types of host secret delivery (contract §4.2).
const (
	FrameSecretDelivery        = "secret_delivery"
	FrameSecretMaterial        = "secret_material"
	FrameSecretMaterialRefused = "secret_material_refused"
	FrameMaterialRequest       = "secret_material_request"
	FrameDeliveryResult        = "secret_delivery_result"
	FrameDeliveryReport        = "secret_delivery_report"
)

// CapabilitySecretDeliver is the capability that must be granted locally
// before any secret_delivery frame runs (§5.1).
const CapabilitySecretDeliver = "secret:deliver"

const (
	// MaxConcurrentDeliveries bounds the commands that run at the same time
	// (§5.3). A command beyond it waits for a slot inside its budget.
	MaxConcurrentDeliveries = 4
	// DeliveryBudget is the overall budget of one command (§5.3), from the
	// moment its frame arrived to the moment its result is ready.
	DeliveryBudget = 90 * time.Second

	maxMaterialAttempts = 3
	resultSendAttempts  = 3
)

// DeliveryFrame is a decoded secret_delivery frame. Payload is passed on
// unparsed; the handler decodes it strictly.
type DeliveryFrame struct {
	CommandID   string
	CommandType string
	Payload     []byte
}

// MaterialAnswer is a decoded secret_material (Refused false) or
// secret_material_refused (Refused true) frame.
type MaterialAnswer struct {
	CommandID string
	Refused   bool
	// Status is the backend's HTTP status as relayed by the gateway, or 0
	// when the backend could not be reached (§4.2). Only for Refused.
	Status   int
	Material SealedMaterial
	// RecipientKeySHA256 is the hex SHA-256 of the recipient_public_key bytes the
	// signed secret_material envelope was issued for (args.rpk_sha256). Empty for a
	// legacy unsigned frame. When set, the material is opened only if it equals the
	// hash of the key THIS agent generated for the request, so a signed envelope
	// that was issued for another request cannot be played into this one.
	RecipientKeySHA256 string
}

// ErrRecipientKeyMismatch is the reason a signed secret_material is not used: it
// was issued for another recipient key.
var ErrRecipientKeyMismatch = errors.New("the sealed material was issued for a different recipient key")

// MaterialRequestFrame is the agent's secret_material_request (§4.2).
type MaterialRequestFrame struct {
	Type               string `json:"type"`
	CommandID          string `json:"command_id"`
	RecipientPublicKey string `json:"recipient_public_key"`
	ProofTS            int64  `json:"proof_ts"`
	ProofSig           string `json:"proof_sig"`
}

// ResultFrame is the agent's secret_delivery_result (§4.2).
type ResultFrame struct {
	Type      string `json:"type"`
	CommandID string `json:"command_id"`
	Status    string `json:"status"`
	Message   string `json:"message"`
	ProofTS   int64  `json:"proof_ts"`
	ProofSig  string `json:"proof_sig"`
}

// ReportFrame is the agent's secret_delivery_report (§4.2).
type ReportFrame struct {
	Type      string `json:"type"`
	ReportB64 string `json:"report_b64"`
	ProofTS   int64  `json:"proof_ts"`
	ProofSig  string `json:"proof_sig"`
}

// Deliverer is what the handler needs from the host. *Host implements it on
// every GOOS.
type Deliverer interface {
	ReportSource
	PrepareApply(snap PolicySnapshot, p HostApplyPayload) (Outcome, bool)
	Apply(ctx context.Context, snap PolicySnapshot, p HostApplyPayload, value []byte) Outcome
	Delete(ctx context.Context, snap PolicySnapshot, p HostDeletePayload) Outcome
	RevokeCleanup(ctx context.Context, snap PolicySnapshot) []CleanupResult
}

// PolicySource returns the host's policy as it is now. *PolicyLoader
// implements it.
type PolicySource interface {
	Current() PolicySnapshot
}

var (
	_ Deliverer    = (*Host)(nil)
	_ PolicySource = (*PolicyLoader)(nil)
)

// HandlerConfig wires a Handler to its agent. Host and Policy are required.
type HandlerConfig struct {
	// AgentID is this agent's document id (the CN of its mTLS certificate).
	AgentID string
	// AgentVersion is reported in the capability report.
	AgentVersion string
	Host         Deliverer
	Policy       PolicySource
	// Granted reports whether secret:deliver is in the agent's capability set
	// at the moment of the call. nil means never granted.
	Granted func() bool
	// Send writes one frame to the gateway over the current connection.
	Send func(frame any) error
	// Signer returns the proof signer (the agent's mTLS RSA key), or nil when
	// there is none. Without a signer nothing can be requested or reported.
	Signer func() crypto.Signer
	// Logf receives the handler's log lines. nil means log.Printf.
	Logf func(format string, args ...any)
}

// handlerTiming holds every duration the handler waits for, so tests can
// shrink them. Production uses defaultHandlerTiming.
type handlerTiming struct {
	budget          time.Duration
	materialWait    time.Duration
	materialBackoff []time.Duration
	resultRetryWait time.Duration
	revokeWait      time.Duration
	reportInitial   time.Duration
	reportInterval  time.Duration
	reportMinGap    time.Duration
}

// defaultHandlerTiming is the production timing. reportMinGap is 65 s, not
// the contract's 60 s (§5.3). agent-gateway drops a report that its read loop
// reaches less than 60 s after the previous one on the connection, and a
// synchronous send can hold that loop up. Reports written exactly 60 s apart
// could therefore be dropped, and the host's state would reach the platform
// up to 5 minutes late. 65 s still meets the contract's "at most one per 60 s".
func defaultHandlerTiming() handlerTiming {
	return handlerTiming{
		budget:          DeliveryBudget,
		materialWait:    20 * time.Second,                              // §5.4 step 6, per attempt
		materialBackoff: []time.Duration{time.Second, 2 * time.Second}, // before attempts 2 and 3
		resultRetryWait: 2 * time.Second,
		revokeWait:      10 * time.Second,
		reportInitial:   5 * time.Second,  // §5.3: once 5 s after each successful connect,
		reportInterval:  5 * time.Minute,  // then every 5 min,
		reportMinGap:    65 * time.Second, // and never more often than once per 65 s
	}
}

// Handler runs host secret delivery commands for one agent process. It is
// safe for concurrent use.
type Handler struct {
	agentID      string
	agentVersion string
	host         Deliverer
	policy       PolicySource
	granted      func() bool
	send         func(frame any) error
	signer       func() crypto.Signer
	logf         func(format string, args ...any)
	now          func() time.Time
	timing       handlerTiming

	// base is the parent of every command's context; Revoke cancels it.
	base context.Context
	stop context.CancelFunc

	slots      chan struct{}
	reportKick chan struct{}
	wg         sync.WaitGroup

	mu       sync.Mutex
	closing  bool
	inFlight map[string]bool
	waiters  map[string]chan MaterialAnswer
	keyLocks map[string]*serialLock
}

type serialLock struct {
	ch   chan struct{}
	refs int
}

var (
	errNoSigner     = errors.New("the agent's mTLS key cannot sign secret delivery proofs")
	errNotConnected = errors.New("no connection to the gateway")
)

// NewHandler returns a Handler for cfg.
func NewHandler(cfg HandlerConfig) *Handler {
	base, stop := context.WithCancel(context.Background())
	h := &Handler{
		agentID:      cfg.AgentID,
		agentVersion: cfg.AgentVersion,
		host:         cfg.Host,
		policy:       cfg.Policy,
		granted:      cfg.Granted,
		send:         cfg.Send,
		signer:       cfg.Signer,
		logf:         cfg.Logf,
		now:          time.Now,
		timing:       defaultHandlerTiming(),
		base:         base,
		stop:         stop,
		slots:        make(chan struct{}, MaxConcurrentDeliveries),
		reportKick:   make(chan struct{}, 1),
		inFlight:     map[string]bool{},
		waiters:      map[string]chan MaterialAnswer{},
		keyLocks:     map[string]*serialLock{},
	}
	if h.granted == nil {
		h.granted = func() bool { return false }
	}
	if h.send == nil {
		h.send = func(any) error { return errNotConnected }
	}
	if h.signer == nil {
		h.signer = func() crypto.Signer { return nil }
	}
	if h.logf == nil {
		h.logf = log.Printf
	}
	return h
}

// Handle starts one secret_delivery command in its own goroutine and returns
// at once, so the read loop is never blocked.
func (h *Handler) Handle(f DeliveryFrame) {
	if !ValidDocumentID(f.CommandID) {
		h.logf("secretdelivery: %s frame without a valid command id dropped", FrameSecretDelivery)
		return
	}
	if h.signer() == nil {
		// A result or a material request without a proof is refused by the
		// platform, so there is nothing useful to do; the command expires.
		h.logf("secretdelivery: command %s dropped: %s", f.CommandID, errNoSigner)
		return
	}
	h.mu.Lock()
	if h.closing {
		h.mu.Unlock()
		h.logf("secretdelivery: command %s dropped: the agent is being revoked", f.CommandID)
		return
	}
	if h.inFlight[f.CommandID] {
		h.mu.Unlock()
		h.logf("secretdelivery: command %s is already being processed; duplicate frame ignored", f.CommandID)
		return
	}
	h.inFlight[f.CommandID] = true
	h.wg.Add(1)
	h.mu.Unlock()
	go h.run(f)
}

func (h *Handler) run(f DeliveryFrame) {
	defer h.wg.Done()
	defer func() {
		h.mu.Lock()
		delete(h.inFlight, f.CommandID)
		h.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(h.base, h.timing.budget)
	out := h.executeSafely(ctx, f)
	cancel()
	h.logf("secretdelivery: command %s finished: %s", f.CommandID, out.Code)
	h.sendResult(f.CommandID, out)
	h.KickReport()
}

// executeSafely turns a panic anywhere below into a result. The panic value
// is never logged or reported: it could quote anything the code held.
func (h *Handler) executeSafely(ctx context.Context, f DeliveryFrame) (out Outcome) {
	defer func() {
		if r := recover(); r != nil {
			h.logf("secretdelivery: command %s: internal error in the agent (details suppressed)", f.CommandID)
			out = outcome(CodeFSError, "the agent hit an internal error while handling this command; the host may be partly changed, deliver again to repeat every step")
		}
	}()
	return h.execute(ctx, f)
}

func (h *Handler) execute(ctx context.Context, f DeliveryFrame) Outcome {
	if _, out, ok := h.gate(); !ok {
		return out
	}
	switch f.CommandType {
	case CommandTypeApply:
		p, err := DecodeHostApplyPayload(f.Payload)
		if err != nil {
			return outcome(CodeRefusedInvalidPayload, err.Error())
		}
		release, out, ok := h.acquire(ctx, p.Target())
		if !ok {
			return out
		}
		defer release()
		return h.apply(ctx, f.CommandID, p)
	case CommandTypeDelete:
		p, err := DecodeHostDeletePayload(f.Payload)
		if err != nil {
			return outcome(CodeRefusedInvalidPayload, err.Error())
		}
		release, out, ok := h.acquire(ctx, p.Target())
		if !ok {
			return out
		}
		defer release()
		snap, out, ok := h.gate()
		if !ok {
			return out
		}
		return h.host.Delete(ctx, snap, p)
	default:
		return outcome(CodeRefusedInvalidPayload, "command_type must be "+CommandTypeApply+" or "+CommandTypeDelete)
	}
}

// gate is §5.1: the capability AND a usable local policy, checked now.
func (h *Handler) gate() (PolicySnapshot, Outcome, bool) {
	if !h.granted() {
		return PolicySnapshot{}, outcome(CodeRefusedDisabled, "the "+CapabilitySecretDeliver+" capability is not granted to this agent"), false
	}
	snap := h.policy.Current()
	if !snap.Usable() {
		return snap, disabledOutcome(snap), false
	}
	return snap, Outcome{}, true
}

func (h *Handler) apply(ctx context.Context, commandID string, p HostApplyPayload) Outcome {
	// Checked again: waiting for the target lock or a slot can take long
	// enough for the capability or the policy to change.
	snap, out, ok := h.gate()
	if !ok {
		return out
	}
	if out, done := h.host.PrepareApply(snap, p); done {
		return out
	}
	value, out, ok := h.fetchMaterial(ctx, commandID, p)
	if !ok {
		return out
	}
	if !h.granted() {
		defer clear(value)
		return outcome(CodeRefusedDisabled, "the "+CapabilitySecretDeliver+" capability was withdrawn while the value was on its way; nothing was written", value)
	}
	// Apply repeats every local check with the policy as it is now and
	// zeroes value before it returns.
	return h.host.Apply(ctx, h.policy.Current(), p, value)
}

// acquire takes the per-target lock (serial key) and then a delivery slot,
// both inside ctx. The returned release gives both back.
func (h *Handler) acquire(ctx context.Context, t Target) (func(), Outcome, bool) {
	key, err := SerialKey(t)
	if err != nil {
		return nil, outcome(CodeRefusedInvalidPayload, err.Error()), false
	}
	unlock, ok := h.lockKey(ctx, key)
	if !ok {
		return nil, stoppedOutcome(ctx, "waiting for another command to the same target to finish"), false
	}
	select {
	case h.slots <- struct{}{}:
	case <-ctx.Done():
		unlock()
		return nil, stoppedOutcome(ctx, "waiting for a free delivery slot on this host"), false
	}
	return func() {
		<-h.slots
		unlock()
	}, Outcome{}, true
}

func (h *Handler) lockKey(ctx context.Context, key string) (func(), bool) {
	h.mu.Lock()
	l := h.keyLocks[key]
	if l == nil {
		l = &serialLock{ch: make(chan struct{}, 1)}
		h.keyLocks[key] = l
	}
	l.refs++
	h.mu.Unlock()

	drop := func() {
		h.mu.Lock()
		l.refs--
		if l.refs == 0 {
			delete(h.keyLocks, key)
		}
		h.mu.Unlock()
	}
	select {
	case l.ch <- struct{}{}:
		return func() {
			<-l.ch
			drop()
		}, true
	case <-ctx.Done():
		drop()
		return nil, false
	}
}

// stoppedOutcome is the result for a command whose context ended before it
// could change anything.
func stoppedOutcome(ctx context.Context, doing string) Outcome {
	if errors.Is(ctx.Err(), context.Canceled) {
		return outcome(CodeTimeout, "the delivery was stopped while "+doing+" because the agent is being revoked; nothing was changed")
	}
	return outcome(CodeTimeout, "the delivery ran out of time while "+doing+"; nothing was changed")
}

// retryableMaterialStatus is the §5.4 set a material request is retried on.
func retryableMaterialStatus(status int) bool {
	switch status {
	case 0, 429, 502, 503, 504:
		return true
	}
	return false
}

// fetchMaterial is §5.4 steps 4–7: one recipient key for the command, up to
// maxMaterialAttempts requests each with a fresh proof, the retry mapping,
// and opening the sealed value with an AAD rebuilt from this agent's own view
// of the command. On success the caller owns the returned value and must
// zero it.
func (h *Handler) fetchMaterial(ctx context.Context, commandID string, p HostApplyPayload) ([]byte, Outcome, bool) {
	recipient, err := NewRecipient()
	if err != nil {
		return nil, outcome(CodeMaterialError, "the agent could not generate a key for the material request"), false
	}
	rpk := EncodeRecipientPublicKey(recipient.PublicKey())
	binding := MaterialBinding{InjectionID: p.SecretInjectionID, Target: p.Target(), ValueVersion: p.ValueVersion, Generation: p.Generation}

	answers := make(chan MaterialAnswer, 1)
	h.mu.Lock()
	h.waiters[commandID] = answers
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.waiters, commandID)
		h.mu.Unlock()
	}()

	lastStatus, timedOut := 0, false
	for attempt := 1; attempt <= maxMaterialAttempts; attempt++ {
		if attempt > 1 {
			if !sleepCtx(ctx, h.timing.materialBackoff[attempt-2]) {
				return nil, stoppedOutcome(ctx, "waiting to repeat the material request"), false
			}
			// An answer that arrived after the previous attempt stopped
			// waiting belongs to that attempt. Sealed material is used: every
			// attempt uses the same recipient key, and asking again would only
			// meet the platform's one-release-per-dispatch fence (409, so
			// material_refused) although the value is already here. A late
			// refusal is dropped and the request repeated.
			select {
			case a := <-answers:
				if !a.Refused {
					h.logf("secretdelivery: command %s: sealed material for attempt %d arrived after that attempt stopped waiting; it is used instead of asking again", commandID, attempt-1)
					return h.openMaterial(recipient, commandID, binding, a)
				}
			default:
			}
		}

		ts := h.now().Unix()
		sig, err := SignProof(h.signer(), ProofPurposeMaterial, h.agentID, commandID, ts, []byte(rpk))
		if err != nil {
			return nil, outcome(CodeMaterialError, "the agent could not sign the material request"), false
		}
		req := MaterialRequestFrame{Type: FrameMaterialRequest, CommandID: commandID, RecipientPublicKey: rpk, ProofTS: ts, ProofSig: sig}
		if err := h.send(req); err != nil {
			// Not sent at all: treated like an unreachable backend (status 0).
			h.logf("secretdelivery: command %s: material request could not be sent (attempt %d of %d)", commandID, attempt, maxMaterialAttempts)
			lastStatus, timedOut = 0, false
			continue
		}

		wait := time.NewTimer(h.timing.materialWait)
		select {
		case <-ctx.Done():
			wait.Stop()
			return nil, stoppedOutcome(ctx, "waiting for the sealed value"), false
		case <-wait.C:
			h.logf("secretdelivery: command %s: no material answer within %s (attempt %d of %d)", commandID, h.timing.materialWait, attempt, maxMaterialAttempts)
			timedOut = true
			continue
		case a := <-answers:
			wait.Stop()
			if !a.Refused {
				return h.openMaterial(recipient, commandID, binding, a)
			}
			timedOut, lastStatus = false, a.Status
			switch {
			case retryableMaterialStatus(a.Status):
				h.logf("secretdelivery: command %s: material refused with status %d (attempt %d of %d)", commandID, a.Status, attempt, maxMaterialAttempts)
				continue
			case (a.Status >= 400 && a.Status <= 499) || a.Status == 501:
				h.logf("secretdelivery: command %s: material refused with status %d, not retried", commandID, a.Status)
				return nil, outcome(CodeMaterialRefused, fmt.Sprintf("material refused by the platform (status %d)", a.Status)), false
			default:
				h.logf("secretdelivery: command %s: material failed with status %d, not retried", commandID, a.Status)
				return nil, outcome(CodeMaterialError, fmt.Sprintf("material could not be fetched (status %d)", a.Status)), false
			}
		}
	}
	if timedOut {
		return nil, outcome(CodeMaterialError, "material request timed out"), false
	}
	return nil, outcome(CodeMaterialError, fmt.Sprintf("material could not be fetched (status %d)", lastStatus)), false
}

// openMaterial opens a sealed answer with the command's recipient key and an
// AAD rebuilt from this agent's own view of the command. Unusable material is
// material_error and is not retried. On success the caller owns the value and
// must zero it.
func (h *Handler) openMaterial(recipient *ecdh.PrivateKey, commandID string, binding MaterialBinding, a MaterialAnswer) ([]byte, Outcome, bool) {
	if a.RecipientKeySHA256 != "" {
		sum := sha256.Sum256([]byte(EncodeRecipientPublicKey(recipient.PublicKey())))
		if hex.EncodeToString(sum[:]) != a.RecipientKeySHA256 {
			h.logf("secretdelivery: command %s: signed sealed material is bound to another recipient key (rpk_mismatch), not used", commandID)
			return nil, outcome(CodeMaterialError, ErrRecipientKeyMismatch.Error()), false
		}
	}
	value, err := OpenHostMaterial(recipient, h.agentID, commandID, binding, a.Material)
	if err != nil {
		h.logf("secretdelivery: command %s: sealed material could not be used", commandID)
		return nil, outcome(CodeMaterialError, materialOpenText(err)), false
	}
	return value, Outcome{}, true
}

// materialOpenText maps an opening error to a result text. Every text is
// fixed; none names a field value.
func materialOpenText(err error) string {
	switch {
	case errors.Is(err, ErrMaterialAuthFailed),
		errors.Is(err, ErrMaterialAlgorithm),
		errors.Is(err, ErrMaterialValueVersion),
		errors.Is(err, ErrMaterialMalformed):
		return err.Error()
	}
	return "sealed material could not be bound to this command"
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// InFlight reports how many deliveries are running right now (the update drain
// waits for it to reach zero).
func (h *Handler) InFlight() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.inFlight)
}

// DeliverMaterial hands a secret_material or secret_material_refused frame to
// the command waiting for it. It never blocks; an answer nobody waits for is
// dropped and logged with its command id only.
func (h *Handler) DeliverMaterial(a MaterialAnswer) {
	frame := FrameSecretMaterial
	if a.Refused {
		frame = FrameSecretMaterialRefused
	}
	if !ValidDocumentID(a.CommandID) {
		h.logf("ws: %s without a valid command id, dropped", frame)
		return
	}
	h.mu.Lock()
	ch := h.waiters[a.CommandID]
	h.mu.Unlock()
	if ch == nil {
		h.logf("ws: %s for unknown command, dropped command_id=%s", frame, a.CommandID)
		return
	}
	select {
	case ch <- a:
	default:
		h.logf("ws: %s for command %s arrived before the previous answer was read, dropped", frame, a.CommandID)
	}
}

// sendResult signs and sends the result, trying again briefly when the frame
// cannot be written (a reconnect in progress). A result that never gets out
// is not lost for good: the platform offers a dispatched command again, and
// the manifest makes the repeat a no-op.
func (h *Handler) sendResult(commandID string, out Outcome) {
	status := out.Status()
	if status == "" {
		h.logf("secretdelivery: command %s produced a code the agent may not report; no result sent", commandID)
		return
	}
	for attempt := 1; attempt <= resultSendAttempts; attempt++ {
		ts := h.now().Unix()
		sig, err := SignProof(h.signer(), ProofPurposeResult, h.agentID, commandID, ts, ResultProofBody(status, out.Message))
		if err != nil {
			h.logf("secretdelivery: command %s: result could not be signed; no result sent", commandID)
			return
		}
		frame := ResultFrame{Type: FrameDeliveryResult, CommandID: commandID, Status: status, Message: out.Message, ProofTS: ts, ProofSig: sig}
		if h.send(frame) == nil {
			return
		}
		if attempt == resultSendAttempts {
			h.logf("secretdelivery: command %s: result could not be sent; the platform will offer the command again", commandID)
			return
		}
		h.logf("secretdelivery: command %s: result could not be sent (attempt %d of %d)", commandID, attempt, resultSendAttempts)
		time.Sleep(h.timing.resultRetryWait)
	}
}

// KickReport asks the report loop to send a capability report as soon as the
// report spacing (reportMinGap, 65 s) allows. Kicks within that spacing
// collapse into one report.
func (h *Handler) KickReport() {
	select {
	case h.reportKick <- struct{}{}:
	default:
	}
}

// SendReport builds, signs and sends one capability report now (§5.9). The
// policy file is looked at before the report is built (§5.2).
func (h *Handler) SendReport() error {
	signer := h.signer()
	if signer == nil {
		return errNoSigner
	}
	body, err := BuildReport(h.agentVersion, h.policy.Current(), h.host, h.granted())
	if err != nil {
		return err
	}
	ts := h.now().Unix()
	sig, err := SignProof(signer, ProofPurposeReport, h.agentID, ProofNoCommand, ts, body)
	if err != nil {
		return errors.New("the capability report could not be signed")
	}
	if err := h.send(ReportFrame{Type: FrameDeliveryReport, ReportB64: base64.RawURLEncoding.EncodeToString(body), ProofTS: ts, ProofSig: sig}); err != nil {
		return errNotConnected
	}
	return nil
}

// RunReportLoop sends capability reports for one connection until ctx ends:
// once reportInitial after the connection came up, then every reportInterval,
// and after every KickReport — never two within reportMinGap. That leaves a
// margin over the gateway's own limit of one report per 60 s per connection
// (§4.3). Run one per connection.
func (h *Handler) RunReportLoop(ctx context.Context) {
	var lastSent time.Time
	nextPeriodic := h.now().Add(h.timing.reportInitial)
	kicked := false
	for {
		now := h.now()
		wake := nextPeriodic
		if kicked && now.Before(wake) {
			wake = now
		}
		if !lastSent.IsZero() {
			if earliest := lastSent.Add(h.timing.reportMinGap); wake.Before(earliest) {
				wake = earliest
			}
		}
		timer := time.NewTimer(max(wake.Sub(now), 0))
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-h.reportKick:
			timer.Stop()
			kicked = true
			continue
		case <-timer.C:
		}
		if err := h.SendReport(); err != nil {
			h.logf("secretdelivery: capability report not sent: %s", reportErrorText(err))
		}
		lastSent = h.now()
		kicked = false
		nextPeriodic = lastSent.Add(h.timing.reportInterval)
	}
}

func reportErrorText(err error) string {
	switch {
	case errors.Is(err, errNoSigner), errors.Is(err, errNotConnected), errors.Is(err, errReportTooLarge):
		return err.Error()
	}
	return "the report could not be built"
}

// Revoke runs before a revoke wipes /etc/sencai-agent (§5.3, §5.10). It stops
// accepting frames, cancels the commands still running and waits for them (at
// most revokeWait), and then — only when secret:deliver is granted — runs
// Host.RevokeCleanup, which itself requires a usable policy with
// cleanup_on_revoke true and bounds itself to RevokeCleanupBudget.
func (h *Handler) Revoke(ctx context.Context) []CleanupResult {
	h.mu.Lock()
	h.closing = true
	h.mu.Unlock()
	h.stop()

	done := make(chan struct{})
	go func() {
		h.wg.Wait()
		close(done)
	}()
	t := time.NewTimer(h.timing.revokeWait)
	select {
	case <-done:
		t.Stop()
	case <-t.C:
		h.logf("secretdelivery: deliveries still running after %s; revoke cleanup starts anyway", h.timing.revokeWait)
	}

	if !h.granted() {
		h.logf("secretdelivery: revoke cleanup skipped: the %s capability is not granted", CapabilitySecretDeliver)
		return nil
	}
	return h.host.RevokeCleanup(ctx, h.policy.Current())
}
