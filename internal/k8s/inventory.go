package k8s

// The inventory runner (cluster-inventory contract §4.7, decisions D-03, D-04, D-26, D-37).
//
// It is OFF unless SENCAI_INVENTORY_ENABLED is true: with the feature off there is no goroutine and no request ever, and
// the heartbeat's capability report is the only trace ("I know this feature, it is off"). When on, it runs its own
// goroutine on its own ticker, separate from the 30 s heartbeat loop, so a multi-second inventory can never delay
// liveness. It never touches Health (D-26): a failing inventory must not restart a healthy heartbeat loop.
//
//	loop: wait for credentials -> sleep 30..90 s -> every interval +-10 %:
//	  cycle: collect all enabled sections -> project, sort, hash, chunk -> begin
//	         -> unchanged | already_committed: done   -> send: chunks, commit
//
// There is no spool (D-37): inventory is state, not events, and the next cycle sends fresh state.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math/big"
	"strings"
	"sync"
	"time"
)

// Tunables, package vars so tests can shorten them like RegisterInitialBackoff.
var (
	// inventoryCycleBudget bounds one whole cycle (collection and upload).
	inventoryCycleBudget = 5 * time.Minute
	// inventoryCredentialPoll is how often the runner looks for the credentials Run publishes after registration.
	inventoryCredentialPoll = 5 * time.Second
	// inventoryFirstRunDelay returns the delay before the first cycle: random 30..90 s, so a rollout does not make every
	// cluster collect at the same second.
	inventoryFirstRunDelay = func() time.Duration { return 30*time.Second + randDuration(60*time.Second) }

	tokenSuspectInitialWait = 60 * time.Second
	foreignInitialWait      = 2 * time.Second
	foreignMaxWait          = 60 * time.Second
	foreignGiveUpAfter      = 5
	foreignLongSleep        = 30 * time.Minute
	backendDisabledSleep    = 60 * time.Minute
	unsupportedProtoSleep   = 60 * time.Minute
	schemaUnavailableSleep  = 10 * time.Minute
	rateLimitedDefaultWait  = 60 * time.Second
	clientErrorInitialWait  = 60 * time.Second
)

func randDuration(max time.Duration) time.Duration {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)+1))
	if err != nil {
		return max / 2
	}
	return time.Duration(n.Int64())
}

// Runner states (§4.7). Held for observation only; nothing branches on them.
const (
	stateDisabled           = "disabled"
	stateWaitingCredentials = "waiting_credentials"
	stateIdle               = "idle"
	stateCollecting         = "collecting"
	stateSending            = "sending"
	stateBackoff            = "backoff"
	stateStopped            = "stopped"
)

// credentialHolder is the mutex-guarded (agentId, connectionToken) pair Run publishes after every registration,
// re-registration or reuse of a persisted identity. The runner reads it for EVERY request, so a rotated token is used
// at once; a 404 from the backend never makes the runner re-register (only the heartbeat decides that).
type credentialHolder struct {
	mu    sync.RWMutex
	id    string
	token string
}

// Set publishes the credentials.
func (h *credentialHolder) Set(agentID, connectionToken string) {
	h.mu.Lock()
	h.id, h.token = agentID, connectionToken
	h.mu.Unlock()
}

// Get returns the credentials and whether any have been published.
func (h *credentialHolder) Get() (agentID, connectionToken string, ok bool) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.id, h.token, h.id != "" && h.token != ""
}

// ---------------------------------------------------------------------------------------------------------------------
// Heartbeat capability report (§4.8)
// ---------------------------------------------------------------------------------------------------------------------

// InventoryReport is the optional `inventory` member of every heartbeat. An agent that knows the feature always sends
// it, also when the feature is off; an old agent omits it, which is how the platform tells "off" from "too old".
type InventoryReport struct {
	Protocol        int                    `json:"protocol"`
	Enabled         bool                   `json:"enabled"`
	IntervalSeconds int                    `json:"intervalSeconds"`
	Sections        InventorySectionStates `json:"sections"`
	NamespaceFilter InventoryFilterReport  `json:"namespaceFilter"`
	DryRun          string                 `json:"dryRun"`
	ConfigError     string                 `json:"configError"`
	Last            InventoryLast          `json:"last"`
}

// InventorySectionStates says per section whether it is collected ("enabled" | "disabled").
type InventorySectionStates struct {
	Nodes           string `json:"nodes"`
	Namespaces      string `json:"namespaces"`
	NetworkPolicies string `json:"networkPolicies"`
	Workloads       string `json:"workloads"`
	Ingresses       string `json:"ingresses"`
	RBAC            string `json:"rbac"`
	Argo            string `json:"argo"`
}

// InventoryFilterReport is the shape of the namespace scope; the names are never reported.
type InventoryFilterReport struct {
	Mode       string `json:"mode"`
	AllowCount int    `json:"allowCount"`
	DenyCount  int    `json:"denyCount"`
}

// InventoryLast is the outcome of the most recent cycle. Result is none | sent | unchanged | failed; Error is a short
// code (<= 100 characters, e.g. "forbidden:pods", "backend_503", "timeout").
type InventoryLast struct {
	Result     string `json:"result"`
	At         string `json:"at"`
	DurationMs int64  `json:"durationMs"`
	Records    int    `json:"records"`
	Bytes      int    `json:"bytes"`
	Chunks     int    `json:"chunks"`
	Error      string `json:"error"`
}

// ---------------------------------------------------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------------------------------------------------

// inventoryDeps is what a runner needs; Run builds it from Deps and tests build it directly.
type inventoryDeps struct {
	Config       InventoryConfig
	APIURL       string
	AgentVersion string
	Creds        *credentialHolder
	// Kube is nil when the clientset has no REST transport (client-go's fake): the runner then reports a failure instead
	// of pretending to collect.
	Kube        kubeReader
	KubeVersion func(ctx context.Context) string
	Logger      *log.Logger
}

type inventoryRunner struct {
	cfg          InventoryConfig
	agentVersion string
	creds        *credentialHolder
	kr           kubeReader
	kubeVersion  func(ctx context.Context) string
	client       *invClient
	logger       *log.Logger
	limiter      *logLimiter
	collectors   []sectionCollector
	now          func() time.Time

	mu    sync.Mutex
	last  InventoryLast
	state string
	done  chan struct{}

	// Loop-owned reaction state (touched only from the cycle goroutine).
	tokenWait           time.Duration
	foreignN            int
	clientWait          time.Duration
	onceKey             string
	consecutiveFailures int
	startedOnce         sync.Once
}

func newInventoryRunner(d inventoryDeps) *inventoryRunner {
	logger := d.Logger
	if logger == nil {
		logger = log.New(discardWriter{}, "", 0)
	}
	cfg := d.Config
	if cfg.Interval <= 0 {
		cfg.Interval = defaultInventoryInterval
	}
	if cfg.DryRun == "" {
		cfg.DryRun = dryRunOff
	}
	creds := d.Creds
	if creds == nil {
		creds = &credentialHolder{}
	}
	kv := d.KubeVersion
	if kv == nil {
		kv = func(context.Context) string { return "" }
	}
	r := &inventoryRunner{
		cfg: cfg, agentVersion: d.AgentVersion, creds: creds, kr: d.Kube, kubeVersion: kv,
		client:     newInvClient(d.APIURL, d.AgentVersion),
		logger:     logger,
		limiter:    newLogLimiter(FailureLogInterval),
		collectors: inventoryCollectors(),
		now:        time.Now,
		last:       InventoryLast{Result: "none"},
		state:      stateDisabled,
		done:       make(chan struct{}),
	}
	return r
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

func (r *inventoryRunner) setState(s string) {
	r.mu.Lock()
	r.state = s
	r.mu.Unlock()
}

// State returns the current runner state (for tests and diagnostics).
func (r *inventoryRunner) State() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state
}

// Done is closed when the runner has stopped, or at once when it never started (feature off).
func (r *inventoryRunner) Done() <-chan struct{} { return r.done }

// Report builds the heartbeat capability report. It is cheap and safe to call from the heartbeat goroutine.
func (r *inventoryRunner) Report() *InventoryReport {
	r.mu.Lock()
	last := r.last
	r.mu.Unlock()
	state := func(name string) string {
		if r.cfg.sectionEnabled(name) {
			return "enabled"
		}
		return "disabled"
	}
	return &InventoryReport{
		Protocol:        inventoryProtocol,
		Enabled:         r.cfg.Enabled,
		IntervalSeconds: int(r.cfg.Interval / time.Second),
		Sections: InventorySectionStates{
			Nodes: state(secNodes), Namespaces: state(secNamespaces), NetworkPolicies: state(secNetworkPolicies),
			Workloads: state(secWorkloads), Ingresses: state(secIngresses), RBAC: state(secRBAC), Argo: state(secArgo),
		},
		NamespaceFilter: InventoryFilterReport{Mode: r.cfg.Filter.Mode(), AllowCount: len(r.cfg.Filter.Allow), DenyCount: len(r.cfg.Filter.Deny)},
		DryRun:          r.cfg.DryRun,
		ConfigError:     truncateText(r.cfg.ConfigError, maxConfigErrorLen),
		Last:            last,
	}
}

// Start begins the loop when the feature is on. With the feature off it starts nothing: no goroutine, no request ever.
func (r *inventoryRunner) Start(ctx context.Context) {
	r.startedOnce.Do(func() {
		if !r.cfg.Enabled {
			if r.cfg.ConfigError != "" {
				r.logger.Printf("inventory: disabled by a configuration error (monitoring continues): %s", r.cfg.ConfigError)
			}
			close(r.done)
			return
		}
		if r.kr == nil {
			r.logger.Printf("inventory: ERROR: the Kubernetes client has no REST transport, inventory cannot run (monitoring continues)")
			r.recordLast(cycleOutcome{Result: "failed", Err: "no_kube_client"}, r.now(), r.now())
			close(r.done)
			return
		}
		r.logger.Printf("inventory: enabled interval=%s sections=%s namespaceFilter=%s allow=%d deny=%d dryRun=%s",
			r.cfg.Interval, strings.Join(r.cfg.Sections, ","), r.cfg.Filter.Mode(), len(r.cfg.Filter.Allow), len(r.cfg.Filter.Deny), r.cfg.DryRun)
		if r.cfg.DryRun != dryRunOff {
			r.logger.Printf("inventory: DRY RUN (%s): the payload is logged and nothing is sent", r.cfg.DryRun)
		}
		r.setState(stateWaitingCredentials)
		go func() {
			defer close(r.done)
			defer r.setState(stateStopped)
			defer func() {
				if rec := recover(); rec != nil {
					r.logger.Printf("inventory: recovered panic") // never the panic value: it may quote object content
				}
			}()
			r.loop(ctx)
		}()
	})
}

// sleep waits d or until ctx ends; it reports whether the full wait elapsed.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// intervalJitter spreads the interval by +-10 %.
func intervalJitter(d time.Duration) time.Duration {
	spread := int64(d) / 5
	if spread <= 0 {
		return d
	}
	return d - time.Duration(spread/2) + randDuration(time.Duration(spread))
}

func (r *inventoryRunner) loop(ctx context.Context) {
	for {
		if _, _, ok := r.creds.Get(); ok {
			break
		}
		if !sleepCtx(ctx, inventoryCredentialPoll) {
			return
		}
	}
	if !sleepCtx(ctx, inventoryFirstRunDelay()) {
		return
	}
	for {
		r.setState(stateIdle)
		out := r.runCycle(ctx)
		wait := out.Wait
		if wait <= 0 {
			wait = intervalJitter(r.cfg.Interval)
		} else {
			r.setState(stateBackoff)
		}
		if !sleepCtx(ctx, wait) {
			return
		}
	}
}

// cycleOutcome is what one cycle produced and how long to wait before the next (0 = the regular interval).
type cycleOutcome struct {
	Result     string // sent | unchanged | failed | none (dry run)
	Err        string
	Wait       time.Duration
	Records    int
	Bytes      int
	Chunks     int
	SnapshotID string
	Sections   string // "nodes:ok,workloads:partial" for the log line
}

// runCycle runs one cycle with panic containment, records the outcome for the heartbeat report and logs one line.
func (r *inventoryRunner) runCycle(ctx context.Context) (out cycleOutcome) {
	started := r.now()
	defer func() {
		if rec := recover(); rec != nil {
			r.logger.Printf("inventory: recovered panic") // no payload, never the panic value
			out = cycleOutcome{Result: "failed", Err: "panic"}
		}
		r.recordLast(out, started, r.now())
		r.logCycle(out, r.now().Sub(started))
	}()
	return r.cycle(ctx)
}

func (r *inventoryRunner) recordLast(out cycleOutcome, started, ended time.Time) {
	r.mu.Lock()
	r.last = InventoryLast{
		Result: out.Result, At: ended.UTC().Format(time.RFC3339), DurationMs: ended.Sub(started).Milliseconds(),
		Records: out.Records, Bytes: out.Bytes, Chunks: out.Chunks, Error: capBytes(out.Err, 100),
	}
	r.mu.Unlock()
}

func (r *inventoryRunner) logCycle(out cycleOutcome, took time.Duration) {
	id := out.SnapshotID
	if len(id) > 8 {
		id = id[:8]
	}
	line := fmt.Sprintf("inventory: snapshot %s result=%s sections=%s records=%d bytes=%d chunks=%d took=%s",
		id, out.Result, out.Sections, out.Records, out.Bytes, out.Chunks, took.Round(time.Millisecond))
	if out.Err != "" {
		line += " error=" + out.Err
	}
	if out.Result == "failed" {
		r.consecutiveFailures++
		r.limiter.Failure(r.logger, "cycle:"+out.Err, "%s", line)
		return
	}
	if r.consecutiveFailures > 0 {
		r.logger.Printf("inventory: recovered after %d consecutive failed cycles", r.consecutiveFailures)
		r.consecutiveFailures = 0
	}
	r.logger.Print(line)
}

// newSnapshotID is 32 lowercase hex characters, random per cycle (the idempotency key of the upload).
func newSnapshotID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// safeCollect runs one collector; a panic inside it is that section's failure, not the cycle's.
func (r *inventoryRunner) safeCollect(ctx context.Context, c sectionCollector, f nsFilter, cf *cycleFacts) (res sectionResult) {
	defer func() {
		if rec := recover(); rec != nil {
			r.logger.Printf("inventory: recovered panic in section %s", c.Name())
			res = sectionResult{Status: invError, Reason: "internal_error"}
		}
	}()
	return c.Collect(ctx, r.kr, f, cf, r.logger)
}

// sectionSummary is "nodes:ok,workloads:forbidden" over the sections that are switched on.
func sectionSummary(snap *snapshot) string {
	var parts []string
	for _, name := range inventorySectionOrder {
		if r := snap.Results[name]; r != nil && r.Status != invDisabled {
			parts = append(parts, name+":"+r.Status)
		}
	}
	return strings.Join(parts, ",")
}

// firstSectionProblem is the short code of the first section that is neither complete nor switched off.
func firstSectionProblem(snap *snapshot) string {
	for _, name := range inventorySectionOrder {
		r := snap.Results[name]
		if r == nil || r.Status == invOK || r.Status == invDisabled || r.Status == invNotInstalled {
			continue
		}
		reason := r.Reason
		if reason == "" {
			reason = r.Status
		}
		return capBytes(name+":"+reason, 100)
	}
	return ""
}

// cycle is one collect-and-upload pass. It never returns an error: every failure is an outcome the loop reacts to.
func (r *inventoryRunner) cycle(ctx context.Context) cycleOutcome {
	cctx, cancel := context.WithTimeout(ctx, inventoryCycleBudget)
	defer cancel()
	r.setState(stateCollecting)

	facts := &cycleFacts{NodePlatform: map[string]string{}}
	if r.cfg.sectionEnabled(secWorkloads) {
		facts.NodePlatform = readNodePlatforms(cctx, r.kr)
	}
	uid := readClusterUID(cctx, r.kr)
	version := r.kubeVersion(cctx)

	results := map[string]*sectionResult{}
	for _, c := range r.collectors {
		name := c.Name()
		if !r.cfg.sectionEnabled(name) {
			results[name] = &sectionResult{Status: invDisabled}
			continue
		}
		res := r.safeCollect(cctx, c, r.cfg.Filter, facts)
		results[name] = &res
	}

	snap, err := buildSnapshot(results)
	if err != nil {
		return cycleOutcome{Result: "failed", Err: "encode_failed"}
	}
	id, err := newSnapshotID()
	if err != nil {
		return cycleOutcome{Result: "failed", Err: "snapshot_id"}
	}
	out := cycleOutcome{SnapshotID: id, Records: snap.Records(), Sections: sectionSummary(snap)}
	hash, err := computeContentHash(snap.Results)
	if err != nil {
		out.Result, out.Err = "failed", "encode_failed"
		return out
	}
	chunks, err := buildChunks(id, snap, chunkBudgetBytes)
	if err != nil {
		out.Result = "failed"
		if errors.Is(err, errTooManyChunks) {
			out.Err = "too_many_chunks"
		} else {
			out.Err = "chunk_failed"
		}
		return out
	}
	begin, err := buildBegin(id, r.now().UTC().Format(time.RFC3339), uid, version, r.agentVersion, r.cfg.Filter, snap, len(chunks), hash)
	if err != nil {
		out.Result, out.Err = "failed", "begin_failed"
		return out
	}
	commit, err := buildCommit(id)
	if err != nil {
		out.Result, out.Err = "failed", "commit_failed"
		return out
	}
	out.Chunks = len(chunks)
	for _, c := range chunks {
		out.Bytes += len(c)
	}

	if r.cfg.DryRun != dryRunOff {
		r.logDryRun(snap, begin, chunks, commit)
		out.Result, out.Err = "none", firstSectionProblem(snap)
		return out
	}

	// ---- upload ----
	r.setState(stateSending)
	creds := r.creds.Get
	sent := len(begin)
	resp, err := r.client.postWithRetry(cctx, creds, begin)
	if err != nil {
		return r.react(out, err)
	}
	switch resp.Action {
	case "unchanged", "already_committed":
		r.resetReactions()
		out.Result, out.Err, out.Bytes, out.Chunks = "unchanged", firstSectionProblem(snap), sent, 0
		return out
	case "send":
	default:
		return r.react(out, &invReqError{Kind: invErrBadResponse, Status: 200})
	}

	rejected := 0
	for _, body := range chunks {
		resp, err = r.client.postWithRetry(cctx, creds, body)
		if err != nil {
			return r.react(out, err)
		}
		sent += len(body)
		rejected += resp.Rejected
		if resp.Action == "already_committed" {
			// A late retry hit a snapshot that is already committed: nothing more to send.
			r.resetReactions()
			out.Result, out.Err, out.Bytes = "sent", firstSectionProblem(snap), sent
			return out
		}
	}
	resp, err = r.client.postWithRetry(cctx, creds, commit)
	if err != nil {
		return r.react(out, err)
	}
	sent += len(commit)
	if resp.Action != "committed" && resp.Action != "already_committed" {
		return r.react(out, &invReqError{Kind: invErrBadResponse, Status: 200})
	}
	r.resetReactions()
	out.Result, out.Bytes = "sent", sent
	out.Err = firstSectionProblem(snap)
	if out.Err == "" && rejected > 0 {
		out.Err = fmt.Sprintf("rejected_records:%d", rejected)
	}
	return out
}

func (r *inventoryRunner) resetReactions() {
	r.tokenWait, r.foreignN, r.clientWait, r.onceKey = 0, 0, 0, ""
}

// logOnce logs a message once per distinct key until something else happens ("log once per change", §4.7).
func (r *inventoryRunner) logOnce(key, format string, args ...any) {
	if r.onceKey == key {
		return
	}
	r.onceKey = key
	r.logger.Printf(format, args...)
}

// react is the reaction table of §4.7: it turns a classified failure into the cycle's outcome and the wait before the
// next attempt. Nothing here re-registers the agent.
func (r *inventoryRunner) react(out cycleOutcome, err error) cycleOutcome {
	out.Result = "failed"
	var ie *invReqError
	if !errors.As(err, &ie) {
		out.Err = "error"
		return out
	}
	out.Err = ie.shortCode()
	if ie.Kind != invErrForeign {
		r.foreignN = 0
	}
	switch ie.Kind {
	case invErrTokenSuspect:
		// The token may be dead; only the heartbeat decides that. Skip this cycle, retry after 60 s, doubling to the interval.
		switch {
		case r.tokenWait <= 0:
			r.tokenWait = tokenSuspectInitialWait
		default:
			r.tokenWait *= 2
		}
		if r.tokenWait > r.cfg.Interval {
			r.tokenWait = r.cfg.Interval
		}
		out.Wait = r.tokenWait
	case invErrForeign:
		// Not sencai-backend's answer: the route is not up yet, or the backend is too old. Transient.
		r.foreignN++
		if r.foreignN >= foreignGiveUpAfter {
			out.Wait = foreignLongSleep
			r.logOnce("foreign-long", "inventory: the Sencai API has not answered the inventory route as expected %d times in a row; sleeping %s", r.foreignN, foreignLongSleep)
		} else {
			wait := foreignInitialWait
			for i := 1; i < r.foreignN && wait < foreignMaxWait; i++ {
				wait *= 2
			}
			if wait > foreignMaxWait {
				wait = foreignMaxWait
			}
			out.Wait = jittered(wait)
		}
	case invErrDisabled:
		out.Wait = backendDisabledSleep
		r.logOnce("backend-disabled", "inventory: the backend has inventory switched off (501 inventory_disabled); sleeping %s", backendDisabledSleep)
	case invErrUnsupported:
		out.Wait = unsupportedProtoSleep
		r.logOnce("unsupported-protocol", "inventory: the backend does not support inventory protocol %d; inventory is idle for %s", inventoryProtocol, unsupportedProtoSleep)
	case invErrRateLimited:
		out.Wait = ie.RetryAfter
		if out.Wait <= 0 {
			out.Wait = rateLimitedDefaultWait
		}
	case invErrConflict:
		// Another request of this agent holds the lock, or this snapshot was superseded: abort, next tick.
	case invErrSchema:
		out.Wait = schemaUnavailableSleep
		r.logOnce("schema-unavailable", "inventory: the backend's inventory tables are not applied yet (503 schema_unavailable); sleeping %s", schemaUnavailableSleep)
	case invErrClient:
		// 413 / 422 / other 4xx: abort, back off up to the interval.
		switch {
		case r.clientWait <= 0:
			r.clientWait = clientErrorInitialWait
		default:
			r.clientWait *= 2
		}
		if r.clientWait > r.cfg.Interval {
			r.clientWait = r.cfg.Interval
		}
		out.Wait = r.clientWait
		r.limiter.Failure(r.logger, "client-error", "inventory: the backend refused a request (HTTP %d %s); next attempt in about %s", ie.Status, ie.Title, out.Wait)
	case invErrServer, invErrBadResponse:
		// Retries are exhausted: the cycle is aborted and the next tick sends fresh state.
	}
	return out
}

// logDryRun writes what WOULD have been sent. `summary` logs counts; `print` additionally logs begin, every chunk and
// commit exactly as they would be sent, one log line each, no truncation.
func (r *inventoryRunner) logDryRun(snap *snapshot, begin []byte, chunks [][]byte, commit []byte) {
	total := 0
	for _, name := range inventorySectionOrder {
		res := snap.Results[name]
		total += len(snap.Encoded[name])
		r.logger.Printf("inventory: dry-run section=%s status=%s records=%d bytes=%d", name, res.Status, res.Records, sumLen(snap.Encoded[name]))
	}
	size := 0
	for _, c := range chunks {
		size += len(c)
	}
	r.logger.Printf("inventory: dry-run total records=%d chunks=%d chunkBytes=%d (nothing was sent)", total, len(chunks), size)
	if r.cfg.DryRun != dryRunPrint {
		return
	}
	r.logger.Printf("inventory: dry-run begin: %s", begin)
	for i, c := range chunks {
		r.logger.Printf("inventory: dry-run chunk %d/%d: %s", i+1, len(chunks), c)
	}
	r.logger.Printf("inventory: dry-run commit: %s", commit)
}
