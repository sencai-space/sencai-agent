// Package ws implements a WebSocket-over-TLS client with an mTLS client
// certificate against agent-gateway.
//
// Lifecycle: connect → concurrent heartbeat (30s) + read-loop for
// server-push messages → on outage, reconnect with exponential backoff.
package ws

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sencai/sencai-agent/internal/cis"
	"github.com/sencai/sencai-agent/internal/config"
	"github.com/sencai/sencai-agent/internal/fleetsig"
	"github.com/sencai/sencai-agent/internal/inventory"
	"github.com/sencai/sencai-agent/internal/metrics"
	"github.com/sencai/sencai-agent/internal/netproxy"
	"github.com/sencai/sencai-agent/internal/outcap"
	"github.com/sencai/sencai-agent/internal/patch"
	"github.com/sencai/sencai-agent/internal/probe"
	"github.com/sencai/sencai-agent/internal/pushgateway"
	"github.com/sencai/sencai-agent/internal/quarantine"
	"github.com/sencai/sencai-agent/internal/runbook"
	"github.com/sencai/sencai-agent/internal/secretdelivery"
	"github.com/sencai/sencai-agent/internal/spool"
	"github.com/sencai/sencai-agent/internal/update"
	"github.com/sencai/sencai-agent/internal/whitelist"
)

const (
	heartbeatInterval = 30 * time.Second
	writeTimeout      = 10 * time.Second
	handshakeTimeout  = 15 * time.Second
	backoffInitial    = 1 * time.Second
	backoffMax        = 60 * time.Second
	// stableThreshold is how long a connection must hold up before the
	// backoff resets to its default value.
	stableThreshold = 30 * time.Second

	// maxServerMessageBytes bounds ONE server-push message the agent will read.
	// Gateway-to-agent frames are small (capabilities, probe definitions, a
	// runbook, an exec command, sealed secret material: a few KiB at most), so
	// 4 MiB is generous. Without a limit gorilla/websocket buffers a frame of
	// any size in memory, and whoever controls the gateway side of the channel
	// — a compromised gateway, a hijacked connection — could exhaust the memory
	// of every agent on the fleet with one message.
	maxServerMessageBytes = 4 << 20

	// maxExecStreamBytes bounds the stdout and, separately, the stderr kept from
	// an `exec` command. The result travels back as ONE frame that
	// agent-gateway limits to 4 MiB by default (and drops the connection when
	// exceeded): 256 KiB per stream, even fully JSON-escaped, stays below that.
	maxExecStreamBytes = 256 << 10
)

// errRevoked is a sentinel signalling that the agent has been revoked and should shut down cleanly.
var errRevoked = errors.New("agent revoked")

// errUpdateApplied is a sentinel signalling that the self-update successfully
// replaced the binary on disk and the process should shut down cleanly, so
// systemd's Restart=always (systemd/sencai-agent.service) restarts it into the new
// binary. The same pattern as errRevoked above — internal/ws never calls
// os.Exit directly (see Client.Run's doc comment / README Gotchas); it just returns a
// sentinel error, which cmd/start.go handles as a clean shutdown (exit 0).
var errUpdateApplied = errors.New("agent applied self-update, restarting")

// Client is the agent's WebSocket client.
type Client struct {
	cfg      *config.Config
	pgClient *pushgateway.Client // nil if SENCAI_PUSHGATEWAY_URL is not set

	// agentVersion is the version of the RUNNING binary (cmd.AgentVersion, injected
	// via New() — internal/ws does not know the version on its own). Used as the
	// "from" value for update.New()/update_result messages in
	// handleUpdateAvailable; never edited at runtime (a self-update
	// restarts the whole process instead of hot-swapping the version in memory).
	agentVersion string

	mu   sync.Mutex // protects writes to conn (heartbeat vs. control)
	conn *websocket.Conn

	// configPath is the path cfg is persisted to after a
	// capabilities_update/probes_update (config.DefaultConfigPath in
	// production; overridable in tests so they don't write to the real
	// /etc/sencai-agent). An empty value falls back to
	// config.DefaultConfigPath — see persistConfig.
	configPath string

	// probesMu protects cfg.Probes and probeLastRun against concurrent access
	// between the WS read-loop goroutine (handleProbesUpdate writes cfg.Probes)
	// and cmd/start.go's independent probe-scheduler goroutine, which
	// calls RunDueProbes on its own ticker — unlike Capabilities (where
	// all read sites live in the same "family" of goroutines spawned from
	// readLoop), this is a genuinely new cross-goroutine access pattern
	// that deserves an explicit lock.
	probesMu     sync.Mutex
	probeLastRun map[string]time.Time

	// restartRequested signals runOnce's main select that
	// handleUpdateAvailable's goroutine successfully applied a self-update and
	// the process should terminate (see errUpdateApplied above). Buffered to 1 —
	// a non-blocking send, only once per process run.
	restartRequested chan struct{}

	// capsMu guards cfg.Capabilities between handleCapabilitiesUpdate (the
	// read loop replaces the slice) and host secret delivery goroutines, which
	// check secret:deliver while a command runs and when a report is built.
	capsMu sync.RWMutex

	// secretDelivery runs host secret delivery commands and capability
	// reports (internal/secretdelivery, contract §5). nil only in tests that
	// build a Client directly; every use is nil-safe.
	secretDelivery *secretdelivery.Handler

	// signer is the RSA key of the agent's mTLS certificate, kept by Run after
	// buildTLSConfig loaded it; host secret delivery signs its proofs with it.
	signerMu sync.Mutex
	signer   crypto.Signer

	// removeDataDir and stopService are handleRevoke's two destructive steps.
	// nil means the real ones (os.RemoveAll, `systemctl stop sencai-agent`);
	// tests replace them so a revoke test never touches /etc/sencai-agent or
	// the host's systemd.
	removeDataDir func(path string) error
	stopService   func()

	// fleet verifies signed commands (internal/fleetsig). It is nil only in tests
	// that build a Client literal: readLoop then refuses every privileged frame.
	fleet      *fleetsig.Verifier
	fleetStore *fleetsig.FileStore

	// workN counts running privileged work (exec, runbook, patches); an update
	// drains until it is zero. drainUntil (unix nanos, 0 = not draining) makes the
	// verifier refuse new privileged work with agent_updating.
	workN      atomic.Int64
	drainUntil atomic.Int64

	// rootCtx is the agent process context handed to Run (signal based). The patch v2 and gate
	// handlers run on it, never on the per-connection context: a reconnect must not cancel an
	// apply (fix-design 8.1). Read it through rootContext().
	rootMu  sync.RWMutex
	rootCtx context.Context

	// statusKick asks runStatusLoop for a command_status report soon.
	statusKick chan struct{}

	// warnedCaps remembers which non-whitelisted capability names were already logged.
	warnedCaps sync.Map

	// spool keeps the newest inventory / patch-scan / CIS result on disk while
	// there is no connection (deliver.go). nil only in tests that build a Client
	// literal: results are then dropped when offline, as before the spool existed.
	spool *spool.Spool
	// deliverMu serialises "send or spool a result" with the flush that follows a
	// connect, so results of one kind go out in the order they were produced and
	// none goes out twice. Lock order: deliverMu, then mu.
	deliverMu sync.Mutex

	// connUp is closed on the FIRST successful connection to the gateway and never
	// reopened; the scan schedule (internal/scanrun.Periodic) counts its first-scan
	// delays from it. Created lazily so a Client built as a literal (tests) works.
	connUp     chan struct{}
	connUpInit sync.Once
	connUpMark sync.Once

	// scans holds the runners of the on-demand scans (scan.go, VM-204).
	scans scanRunners
}

// FirstConnected returns a channel that is closed when the agent's connection to the
// gateway first comes up (and stays closed across reconnects). Always the same
// channel.
func (c *Client) FirstConnected() <-chan struct{} {
	c.connUpInit.Do(func() { c.connUp = make(chan struct{}) })
	return c.connUp
}

func (c *Client) markConnected() {
	c.FirstConnected()
	c.connUpMark.Do(func() { close(c.connUp) })
}

// New creates a client over the given configuration and the version of the
// RUNNING binary (cmd.AgentVersion — the sole source of truth for "which version"
// a self-update starts from, see the agentVersion field above).
// If the SENCAI_PUSHGATEWAY_URL env var is set, it also initializes a
// Pushgateway client to push host metrics.
func New(cfg *config.Config, agentVersion string) *Client {
	return NewAt(cfg, agentVersion, config.DefaultConfigPath)
}

// NewAt is New for a config file at configPath: the persisted command state and the
// signing latch live in the same directory.
func NewAt(cfg *config.Config, agentVersion, configPath string) *Client {
	c := &Client{
		cfg:              cfg,
		agentVersion:     agentVersion,
		configPath:       configPath,
		restartRequested: make(chan struct{}, 1),
		statusKick:       make(chan struct{}, 1),
	}
	c.initFleet()
	// The spool lives in the state directory next to config.yaml, so revoke (which
	// removes that directory) removes it too.
	c.spool = spool.New(spoolPath(c.persistPath()), log.Printf)
	// Host secret delivery is inert until the host's own policy file enables
	// it AND secret:deliver is granted; constructing it touches nothing.
	c.secretDelivery = c.newSecretDeliveryHandler(secretdelivery.NewHost(), secretdelivery.NewPolicyLoader())
	if url := pushgateway.URL(); url != "" {
		c.pgClient = pushgateway.New(url, cfg.AgentID)
		log.Printf("pushgateway: enabled (url=%s, agent=%s)", url, cfg.AgentID)
	}
	return c
}

// persistConfig writes c.cfg to c.configPath, falling back to
// config.DefaultConfigPath when configPath was left unset (e.g. a Client
// built directly rather than via New — the pre-existing test helper in
// client_test.go does this).
func (c *Client) persistConfig() error {
	path := c.configPath
	if path == "" {
		path = config.DefaultConfigPath
	}
	return config.Save(path, c.cfg)
}

// heartbeatMsg is the exact shape of the heartbeat message sent to the gateway.
type heartbeatMsg struct {
	Type            string  `json:"type"`
	AgentID         string  `json:"agent_id"`
	Timestamp       int64   `json:"timestamp"`
	CPUPercent      float64 `json:"cpu_percent"`
	MemoryUsedBytes uint64  `json:"memory_used_bytes"`
	DiskUsedBytes   uint64  `json:"disk_used_bytes"`
}

// serverMsg is the envelope for server-push messages; fields are decoded based on Type.
type serverMsg struct {
	Type         string   `json:"type"`
	Capabilities []string `json:"capabilities,omitempty"`
	Reason       string   `json:"reason,omitempty"`
	// Fields for execute_runbook (F2.AGT.07)
	ExecutionID string           `json:"execution_id,omitempty"`
	Actions     []runbook.Action `json:"actions,omitempty"`
	DryRun      bool             `json:"dry_run,omitempty"`
	// Fields for exec (F2.FLEET.07) — the exact shape sent by
	// agent-gateway's POST /dispatch-exec handler (handleDispatchExec,
	// internal/server/server.go): {"type":"exec","command":...,
	// "result_id":...,"timeout_seconds":...}.
	Command        string `json:"command,omitempty"`
	ResultID       string `json:"result_id,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
	// Fields for probes_update (Module B, FLEET.B.05) — wire shape matches
	// probe.ProbeDefinition's own json tags exactly (id/name/binary/args/
	// timeout_seconds/interval_minutes), so no separate decode type is
	// needed.
	Probes []probe.ProbeDefinition `json:"probes,omitempty"`
	// Fields for update_available (F6.FLEET.01, self-update) — the exact shape
	// sent by agent-gateway's POST /bulk-action's force_update action
	// ({"type":"update_available","version":...,"ring":...},
	// internal/server/server.go's handleBulkAction). Ring is purely
	// informational/for audit, see handleUpdateAvailable's doc comment.
	Version string `json:"version,omitempty"`
	Ring    int    `json:"ring,omitempty"`
	// Fields for apply_patches (F2.AGT.04 patch apply) — the exact shape
	// sent by agent-gateway's POST /dispatch-patch-apply handler
	// (handleDispatchPatchApply, internal/server/server.go):
	// {"type":"apply_patches","result_id":...,"maintenance_windows":[...]}.
	// The ResultID field above is shared with "exec".
	MaintenanceWindows []string `json:"maintenance_windows,omitempty"`
	// Fields for host secret delivery (contract §4.2), the exact shapes
	// agent-gateway sends:
	//   secret_delivery         {"type","command_id","command_type","payload"}
	//   secret_material         {"type","command_id","alg","epk","nonce","ct","value_version"}
	//   secret_material_refused {"type","command_id","status"}
	// Payload stays raw here; internal/secretdelivery decodes it strictly.
	CommandID    string          `json:"command_id,omitempty"`
	CommandType  string          `json:"command_type,omitempty"`
	Payload      json.RawMessage `json:"payload,omitempty"`
	Alg          string          `json:"alg,omitempty"`
	Epk          string          `json:"epk,omitempty"`
	Nonce        string          `json:"nonce,omitempty"`
	Ct           string          `json:"ct,omitempty"`
	ValueVersion uint32          `json:"value_version,omitempty"`
	Status       int             `json:"status,omitempty"`
}

// runbookResultMsg is the message sent back to the gateway after a runbook completes.
type runbookResultMsg struct {
	Type        string           `json:"type"`
	ExecutionID string           `json:"execution_id"`
	Results     []runbook.Result `json:"results"`
	Success     bool             `json:"success"`
}

// execResultMsg is the message sent back to the gateway after a remote
// execution completes (F2.FLEET.07). The shape must exactly match agent-gateway's
// execResultMessage (internal/server/server.go), which the gateway forwards on
// to sencai-backend without changing the fields (PostExecResultCallback).
type execResultMsg struct {
	Type       string `json:"type"`
	ResultID   string `json:"result_id"`
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	DurationMs int    `json:"duration_ms"`
	Status     string `json:"status"` // completed | failed | blocked
}

// quarantineAckMsg is the acknowledgment sent back to the gateway after processing a
// quarantine/quarantine_release server-push message (F2.FLEET.08). Type is
// always the same as the received message ("quarantine" or "quarantine_release") —
// matches the "echo" pattern that agent-gateway's bridge() read-loop already
// expects today (see its "Quarantine echo" comment), extended with Success/Error
// so an operator can never mistake actual host isolation for
// mere message delivery — see this file's handleQuarantine/
// handleQuarantineRelease.
type quarantineAckMsg struct {
	Type    string `json:"type"`
	Success bool   `json:"success"`
	Error   string `json:"error,omitempty"`
}

// patchScanResultMsg reports a completed patch-scan cycle (F2.AGT.04,
// internal/patch.Scan) back to the gateway over the existing WS control
// channel (F6.FLEET.01 B15). Wire contract: {"type":"patch_scan_result",
// "agent_id":..., "scanned_at":..., "packages":[...], "package_mgr":...,
// "error":...} — the embedded patch.ScanResult's own json tags are what
// flatten scanned_at/packages/package_mgr/error onto this message; keep
// the two in sync if either changes. Gateway is expected to relay this to
// sencai-backend's already-implemented, currently-unreached
// POST /patch-runs/report-scan (accessServiceSecret, AGENT_GATEWAY_SECRET)
// — see internal/patch's own former TODO comment this replaces.
type patchScanResultMsg struct {
	Type    string `json:"type"`
	AgentID string `json:"agent_id"`
	patch.ScanResult
}

// inventoryResultMsg reports a completed software-inventory collection
// cycle (F2.AGT.05, internal/inventory.Collect) back to the gateway
// (F6.FLEET.01 B15). Wire contract: {"type":"inventory_result",
// "agent_id":..., "format_version":2, "collected_at":..., "host":{...},
// "packages":[...], "eol_findings":[...], "docker":{...},
// "kubernetes_version":..., "error":...} — the embedded
// inventory.ScanResult's own json tags flatten those fields onto this
// message (contract inventory-v2; golden fixture testdata/inventory-v2.golden.json,
// built by EncodeInventoryResult). Gateway is expected to relay this to sencai-backend's
// already-implemented, currently-unreached
// POST /software-inventories/report (accessServiceSecret,
// AGENT_GATEWAY_SECRET).
type inventoryResultMsg struct {
	Type    string `json:"type"`
	AgentID string `json:"agent_id"`
	inventory.ScanResult
}

// cisScanResultMsg reports a completed Lynis CIS hardening scan (F2.AGT.06,
// internal/cis.Run) back to the gateway (F6.FLEET.01 B15). Wire contract:
// {"type":"cis_scan_result", "agent_id":..., "hardening_score":...,
// "total_tests":..., "warning_count":..., "suggestion_count":...,
// "warnings":[...], "suggestions":[...], "error":...} — the embedded
// cis.ScanResult's own json tags flatten those fields onto this message.
// Gateway is expected to relay this to sencai-backend's already-
// implemented, currently-unreached POST /cis-scans/report
// (accessServiceSecret, AGENT_GATEWAY_SECRET).
type cisScanResultMsg struct {
	Type    string `json:"type"`
	AgentID string `json:"agent_id"`
	cis.ScanResult
}

// Run starts the client's main loop and runs until the context is cancelled or
// the agent is revoked.
//
// Returns nil on a clean shutdown (ctx cancel or revoke), otherwise an error.
func (c *Client) Run(ctx context.Context) error {
	c.setRootContext(ctx)
	wsURL, err := deriveWSURL(c.cfg.GatewayURL)
	if err != nil {
		return err
	}

	tlsCfg, err := c.buildTLSConfig()
	if err != nil {
		return fmt.Errorf("build TLS config: %w", err)
	}
	// The mTLS private key is also the host secret delivery proof signer
	// (contract §5.3, §5.6).
	c.loadProofSigner(tlsCfg.Certificates[0].PrivateKey)
	dialer := newDialer(tlsCfg)
	if note := proxyNote(wsURL); note != "" {
		log.Printf("ws: %s", note)
	}

	backoff := backoffInitial
	for {
		// Respect cancellation even before attempting a connection.
		if err := ctx.Err(); err != nil {
			return cleanCtxErr(err)
		}

		connectedAt := time.Now()
		err := c.runOnce(ctx, dialer, wsURL)

		switch {
		case err == nil:
			// runOnce returns nil only when the context is cancelled.
			return nil
		case errors.Is(err, errRevoked):
			log.Println("ws: agent revoked, shutting down")
			return nil
		case errors.Is(err, errUpdateApplied):
			log.Println("ws: self-update applied, shutting down for systemd to restart into the new binary")
			return nil
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			return cleanCtxErr(err)
		}

		// If it was cancelled in the meantime, don't retry.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return cleanCtxErr(ctxErr)
		}

		// If the connection held long enough, reset the backoff.
		if time.Since(connectedAt) >= stableThreshold {
			backoff = backoffInitial
		}

		// Scrub: the error may come from a connection through a proxy whose URL
		// carries credentials; they must not reach the log.
		log.Printf("ws: connection error: %s — reconnecting in %s", netproxy.Scrub(err.Error()), backoff)
		select {
		case <-ctx.Done():
			return cleanCtxErr(ctx.Err())
		case <-time.After(backoff):
		}

		backoff *= 2
		if backoff > backoffMax {
			backoff = backoffMax
		}
	}
}

// runOnce establishes a single connection and serves it until the first error / cancellation / revoke.
func (c *Client) runOnce(ctx context.Context, dialer *websocket.Dialer, wsURL string) error {
	log.Printf("ws: connecting to %s", wsURL)
	conn, resp, err := dialer.DialContext(ctx, wsURL, nil)
	if err != nil {
		if resp != nil {
			return fmt.Errorf("dial %s: %w (status %s)", wsURL, err, resp.Status)
		}
		return fmt.Errorf("dial %s: %w", wsURL, err)
	}
	log.Println("ws: connected")
	c.markConnected()

	c.mu.Lock()
	c.conn = conn
	c.mu.Unlock()

	// Local context for this session — terminates the goroutines on outage.
	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	defer func() {
		c.mu.Lock()
		_ = c.conn.Close()
		c.conn = nil
		c.mu.Unlock()
	}()

	errCh := make(chan error, 2)

	// runOnce must not return while a goroutine of this session still runs: a read
	// loop of the previous connection that lingers beside the next one would be a
	// second reader of the command state. The deferred cleanup below closes the
	// connection, cancels the session and waits for all of them.
	var sessWG sync.WaitGroup
	defer func() {
		// Deferred last, so it runs first: end the session (close the connection to
		// unblock the read, cancel the context), then wait for every goroutine.
		cancel()
		c.mu.Lock()
		if c.conn != nil {
			_ = c.conn.Close()
		}
		c.mu.Unlock()
		sessWG.Wait()
	}()

	// Heartbeat goroutine.
	sessWG.Add(1)
	go func() {
		defer sessWG.Done()
		errCh <- c.heartbeatLoop(sessCtx, conn)
	}()

	// Read goroutine.
	sessWG.Add(1)
	go func() {
		defer sessWG.Done()
		errCh <- c.readLoop(sessCtx, conn)
	}()

	// Host secret delivery capability reports for this connection (contract
	// §5.3): 5 s after connecting, every 5 min, and after each delivery. Its
	// failures never end the session, so it is not part of errCh.
	if c.secretDelivery != nil {
		sessWG.Add(1)
		go func() {
			defer sessWG.Done()
			c.secretDelivery.RunReportLoop(sessCtx)
		}()
	}

	// command_status: tells the backend what this agent verified and refused.
	sessWG.Add(1)
	go func() {
		defer sessWG.Done()
		c.runStatusLoop(sessCtx)
	}()

	// Scan results produced while there was no connection (or left over from before
	// a restart) go out now. In its own goroutine so the read loop keeps running; a
	// write failure just ends it, the session ends on its own error.
	sessWG.Add(1)
	go func() {
		defer sessWG.Done()
		c.flushSpool(sessCtx)
	}()

	select {
	case <-ctx.Done():
		return cleanCtxErr(ctx.Err())
	case err := <-errCh:
		// The first error ends the session; cancel stops the other goroutine.
		return err
	case <-c.restartRequested:
		// handleUpdateAvailable's goroutine successfully replaced the binary on
		// disk (F6.FLEET.01, self-update) — end the session cleanly with the same
		// sentinel-return pattern as revoke, see errUpdateApplied.
		return errUpdateApplied
	}
}

// heartbeatLoop periodically sends heartbeat messages.
func (c *Client) heartbeatLoop(ctx context.Context, conn *websocket.Conn) error {
	ticker := time.NewTicker(heartbeatInterval)
	defer ticker.Stop()

	// Send the first heartbeat immediately after connecting.
	if err := c.sendHeartbeat(conn); err != nil {
		return err
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := c.sendHeartbeat(conn); err != nil {
				return err
			}
		}
	}
}

// sendHeartbeat gathers metrics and sends a heartbeat message.
func (c *Client) sendHeartbeat(conn *websocket.Conn) error {
	sample, err := metrics.Collect()
	if err != nil {
		// Metrics collection wasn't fully successful — send the heartbeat with what we have.
		log.Printf("ws: metrics collection degraded: %v", err)
	}

	msg := heartbeatMsg{
		Type:            "heartbeat",
		AgentID:         c.cfg.AgentID,
		Timestamp:       time.Now().Unix(),
		CPUPercent:      sample.CPUPercent,
		MemoryUsedBytes: sample.MemoryUsedBytes,
		DiskUsedBytes:   sample.DiskUsedBytes,
	}

	// Sending to Pushgateway happens asynchronously so it doesn't delay the heartbeat.
	if c.pgClient != nil {
		go c.pgClient.Push(sample)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if err := conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return fmt.Errorf("set write deadline: %w", err)
	}
	if err := conn.WriteJSON(msg); err != nil {
		return fmt.Errorf("write heartbeat: %w", err)
	}
	return nil
}

// readLoop reads server-push messages and handles them.
func (c *Client) readLoop(ctx context.Context, conn *websocket.Conn) error {
	// Bound a single message; an oversized one ends the read loop with
	// websocket.ErrReadLimit and the session reconnects.
	conn.SetReadLimit(maxServerMessageBytes)
	for {
		// If the context was cancelled, terminate (otherwise the read would hang).
		if err := ctx.Err(); err != nil {
			return err
		}

		_, data, err := conn.ReadMessage()
		if err != nil {
			return fmt.Errorf("read message: %w", err)
		}

		// Only the type is read from an unverified frame. A signed_command goes to the
		// verifier, which decodes it with its own strict decoder; nothing else about
		// it is trusted before the signature checked out.
		var probeType struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(data, &probeType); err != nil {
			if sensitiveFrame(data) {
				// A JSON error can quote part of the input, and a secret
				// delivery frame's input is sealed material or a payload.
				log.Printf("ws: ignoring malformed host secret delivery frame")
			} else {
				log.Printf("ws: ignoring malformed server message: %v", err)
			}
			continue
		}
		if probeType.Type == "signed_command" {
			if err := c.handleSignedFrame(ctx, data); err != nil {
				return err
			}
			continue
		}

		var msg serverMsg
		if err := json.Unmarshal(data, &msg); err != nil {
			if sensitiveFrame(data) {
				log.Printf("ws: ignoring malformed host secret delivery frame")
			} else {
				log.Printf("ws: ignoring malformed server message: %v", err)
			}
			continue
		}

		// Unsigned frames: a privileged type is refused once the agent enforces signed
		// commands (and always when there is no verifier). Never the type's content is logged.
		if c.gateLegacy(msg.Type) == fleetsig.GateRefuse {
			log.Printf("fleetsig rejected reason=%s type=%q", fleetsig.UnsignedRefused, trimLog(msg.Type))
			c.kickStatus()
			continue
		}

		switch msg.Type {
		case "capabilities_update":
			c.handleCapabilitiesUpdate(msg.Capabilities)
		case secretdelivery.FrameSecretDelivery:
			c.handleSecretDelivery(msg)
		case secretdelivery.FrameSecretMaterial, secretdelivery.FrameSecretMaterialRefused:
			c.handleSecretMaterial(msg)
		case "probes_update":
			c.handleProbesUpdate(msg.Probes)
		case "revoke":
			c.handleRevoke(msg.Reason)
			return errRevoked
		case "execute_runbook":
			c.handleExecuteRunbook(ctx, msg)
		case "exec":
			c.handleExec(ctx, msg)
		case "quarantine":
			c.handleQuarantine(msg.Reason)
		case "quarantine_release":
			c.handleQuarantineRelease(msg.Reason)
		case "update_available":
			c.handleUpdateAvailable(msg)
		case "apply_patches":
			c.handleApplyPatches(ctx, msg)
		default:
			log.Printf("ws: ignoring unknown message type %q", msg.Type)
		}
	}
}

// handleCapabilitiesUpdate updates and persists the capability set.
// Every capability is validated against the whitelist before being stored — disallowed
// capabilities are dropped and logged as a warning.
func (c *Client) handleCapabilitiesUpdate(caps []string) {
	var allowed []string
	for _, cap := range caps {
		if err := whitelist.CheckCapability(cap); err != nil {
			log.Printf("ws: capability rejected by whitelist: %s", cap)
			continue
		}
		allowed = append(allowed, cap)
	}
	wasGranted := c.capabilityGranted(secretdelivery.CapabilitySecretDeliver)
	c.capsMu.Lock()
	c.cfg.Capabilities = allowed
	c.capsMu.Unlock()
	// The capability report carries capability_granted_locally, and the
	// platform refuses deliveries while it is false, so a change is reported
	// as soon as the report spacing allows (contract §4.3, §5.9).
	if c.secretDelivery != nil && wasGranted != hasCapability(allowed, secretdelivery.CapabilitySecretDeliver) {
		c.secretDelivery.KickReport()
	}
	if err := c.persistConfig(); err != nil {
		log.Printf("ws: failed to persist updated capabilities: %v", err)
		return
	}
	log.Printf("ws: capabilities updated: %v", allowed)
}

// handleProbesUpdate handles the server-push probes_update message (Module B,
// FLEET.B.05) — mirrors handleCapabilitiesUpdate above, just for custom probe
// definitions. Every Binary is re-validated against internal/probe.
// AllowedBinaries BEFORE being written to cfg.Probes (fail-closed: an unknown
// binary is silently dropped from the list and logged as a warning — the rest
// of the list is processed normally, exactly as handleCapabilitiesUpdate does
// for disallowed capabilities).
func (c *Client) handleProbesUpdate(items []probe.ProbeDefinition) {
	var allowed []probe.ProbeDefinition
	for _, def := range items {
		if err := probe.ValidateDefinition(def); err != nil {
			log.Printf("ws: probe definition rejected by allowlist: id=%s binary=%q: %v", def.ID, def.Binary, err)
			continue
		}
		allowed = append(allowed, def)
	}

	c.probesMu.Lock()
	c.cfg.Probes = allowed
	c.probesMu.Unlock()

	if err := c.persistConfig(); err != nil {
		log.Printf("ws: failed to persist updated probes: %v", err)
		return
	}
	log.Printf("ws: probes updated: %d probe(s)", len(allowed))
}

// handleRevoke performs the revocation: deletes local data and (best-effort) stops
// the systemd service. The actual process termination is handled by the caller
// (cmd/start) via the errRevoked return.
func (c *Client) handleRevoke(reason string) {
	log.Printf("ws: revoke received (reason=%q) — removing local state", reason)

	// Host secret delivery first (contract §5.3, §5.10): stop running
	// deliveries and, when secret:deliver is granted and the host's policy is
	// usable with cleanup_on_revoke true, remove every delivered file and
	// variable (budget 30 s). It must run BEFORE the wipe below, which deletes
	// the manifest that proves what this agent delivered.
	if c.secretDelivery != nil {
		c.secretDelivery.Revoke(context.Background())
	}

	removeAll := c.removeDataDir
	if removeAll == nil {
		removeAll = os.RemoveAll
	}
	if err := removeAll(config.DataDir()); err != nil {
		log.Printf("ws: failed to remove data dir %q: %v", config.DataDir(), err)
	}

	if c.stopService != nil {
		c.stopService()
		return
	}
	// Best-effort stop of the systemd service. If systemctl is missing
	// (e.g. running in a container), we ignore the error — the process will terminate anyway.
	if path, err := exec.LookPath("systemctl"); err == nil {
		if out, err := exec.Command(path, "stop", "sencai-agent").CombinedOutput(); err != nil {
			log.Printf("ws: systemctl stop sencai-agent failed (ignored): %v: %s", err, strings.TrimSpace(string(out)))
		}
	}
}

// handleExecuteRunbook handles the server-push execute_runbook message (F2.AGT.07).
//
// For every action:
//  1. Checks the AllowedActions whitelist — rejects disallowed actions.
//  2. Calls runbook.Execute(action, dryRun).
//
// After all actions have run, it sends a runbook_result message back to the gateway.
// Processing happens in a goroutine so it doesn't block the read-loop; ctx is the session
// context (sessCtx from runOnce) — so cancellation on disconnect/connection outage
// also stops actions still in progress, instead of leaving the goroutine hanging
// forever (runbook.Execute additionally bounds every subprocess with its own
// actionTimeout, see internal/runbook/executor.go).
func (c *Client) handleExecuteRunbook(ctx context.Context, msg serverMsg) {
	if msg.ExecutionID == "" {
		log.Printf("ws: execute_runbook: missing execution_id, ignoring")
		return
	}

	// SEC-192: deny-by-default — the agent must not execute any runbook action
	// unless it has a locally persisted, granted "runbook:execute" capability
	// (set by handleCapabilitiesUpdate after validation against the
	// whitelist). This also protects against the case where the gateway channel is
	// compromised and sends the agent an execute_runbook without the
	// corresponding grant.
	if !hasCapability(c.effectiveCaps(), "runbook:execute") {
		log.Printf("ws: execute_runbook: execution_id=%s denied — agent lacks runbook:execute capability",
			msg.ExecutionID)
		c.sendRunbookDenied(msg.ExecutionID, msg.Actions, msg.DryRun)
		return
	}

	done := c.workStart()
	go func() {
		defer done()
		log.Printf("ws: execute_runbook: execution_id=%s actions=%d dry_run=%v",
			msg.ExecutionID, len(msg.Actions), msg.DryRun)

		results := make([]runbook.Result, 0, len(msg.Actions))
		allSuccess := true

		for _, action := range msg.Actions {
			if !runbook.AllowedActions[action.Type] {
				r := runbook.Result{
					ActionType: action.Type,
					Success:    false,
					Error:      fmt.Sprintf("action type %q rejected by AllowedActions whitelist", action.Type),
					DryRun:     msg.DryRun,
				}
				log.Printf("ws: execute_runbook: action %q denied by whitelist", action.Type)
				results = append(results, r)
				allSuccess = false
				continue
			}

			r := runbook.Execute(ctx, action, msg.DryRun)
			results = append(results, r)
			if !r.Success {
				allSuccess = false
			}
			log.Printf("ws: execute_runbook: action=%s success=%v dry_run=%v", action.Type, r.Success, msg.DryRun)
		}

		reply := runbookResultMsg{
			Type:        "runbook_result",
			ExecutionID: msg.ExecutionID,
			Results:     results,
			Success:     allSuccess,
		}

		c.mu.Lock()
		defer c.mu.Unlock()
		if c.conn == nil {
			log.Printf("ws: execute_runbook: connection closed before result could be sent")
			return
		}
		if err := c.conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
			log.Printf("ws: execute_runbook: set write deadline: %v", err)
			return
		}
		if err := c.conn.WriteJSON(reply); err != nil {
			log.Printf("ws: execute_runbook: send runbook_result failed: %v", err)
		}
	}()
}

// Bounds for the timeout_seconds field of an "exec" server-push message.
// defaultExecTimeout matches agent-gateway's own default (handleDispatchExec
// falls back to 30s when timeout_seconds <= 0); maxExecTimeout is an agent-
// side hard cap so a buggy/malicious caller cannot pin a subprocess (and the
// goroutine that owns it) open indefinitely.
const (
	defaultExecTimeout = 30 * time.Second
	maxExecTimeout     = 15 * time.Minute
)

// handleExec handles the server-push exec message (F2.FLEET.07) — remote
// execution of a single command, dispatched from agent-gateway's POST
// /dispatch-exec.
//
// Defense in depth (SEC-193 on the gateway side, mirrored here): the agent
// never performs an exec unless it has a locally persisted, granted
// "exec" capability (set by handleCapabilitiesUpdate after validation against the
// whitelist) — this also protects against the case where the gateway channel is
// compromised.
//
// The command is NEVER run through a shell — it is split purely on whitespace
// (no support for shell quoting/escaping) and run directly as argv via
// exec.CommandContext. A deliberate limitation: an argument containing a space
// (e.g. a quoted string) comes out split into multiple argv elements, quote
// characters and all — safe (no shell metacharacter interpretation ever
// happens), but functionally it cannot do what a shell would do with a quoted
// string. Extending this to a full non-shell tokenizer is out of scope for
// this change.
func (c *Client) handleExec(ctx context.Context, msg serverMsg) {
	if msg.ResultID == "" {
		log.Printf("ws: exec: missing result_id, ignoring")
		return
	}

	if !hasCapability(c.effectiveCaps(), "exec") {
		log.Printf("ws: exec: result_id=%s denied — agent lacks exec capability", msg.ResultID)
		c.sendExecResult(msg.ResultID, -1, "", "denied: agent lacks exec capability grant", 0, "blocked")
		return
	}

	fields := strings.Fields(msg.Command)
	if len(fields) == 0 {
		log.Printf("ws: exec: result_id=%s empty command, ignoring", msg.ResultID)
		c.sendExecResult(msg.ResultID, -1, "", "command must not be empty", 0, "failed")
		return
	}

	timeout := time.Duration(msg.TimeoutSeconds) * time.Second
	if msg.TimeoutSeconds <= 0 {
		timeout = defaultExecTimeout
	} else if timeout > maxExecTimeout {
		timeout = maxExecTimeout
	}

	done := c.workStart()
	go func() {
		defer done()
		log.Printf("ws: exec: result_id=%s command=%q timeout=%s", msg.ResultID, msg.Command, timeout)

		execCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		start := time.Now()
		// Capped: see maxExecStreamBytes.
		stdout := &outcap.Buffer{Limit: maxExecStreamBytes}
		stderr := &outcap.Buffer{Limit: maxExecStreamBytes}
		// #nosec G204 -- argv comes from a capability-gated remote-exec
		// dispatch (F2.FLEET.07); never shell-interpreted, see handleExec doc.
		cmd := exec.CommandContext(execCtx, fields[0], fields[1:]...)
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		runErr := cmd.Run()
		duration := time.Since(start)

		exitCode := 0
		status := "completed"
		stderrOut := stderr.String()
		if runErr != nil {
			var exitErr *exec.ExitError
			if errors.As(runErr, &exitErr) {
				// Process started and ran to completion, just with a
				// non-zero exit — that's a normal "completed" result from
				// the agent's point of view, not an agent-side failure.
				exitCode = exitErr.ExitCode()
			} else if execCtx.Err() != nil && errors.Is(execCtx.Err(), context.DeadlineExceeded) {
				exitCode = -1
				status = "failed"
				stderrOut = fmt.Sprintf("command timed out after %s", timeout)
			} else {
				// Failed to even start (binary not found, permission denied, ...).
				exitCode = -1
				status = "failed"
				stderrOut = runErr.Error()
			}
		}

		log.Printf("ws: exec: result_id=%s exit_code=%d status=%s duration=%s",
			msg.ResultID, exitCode, status, duration)
		c.sendExecResult(msg.ResultID, exitCode, stdout.String(), stderrOut, int(duration.Milliseconds()), status)
	}()
}

// sendExecResult sends the exec_result message back to the gateway (mutex-guarded
// the same way as runbook_result / capabilities writes).
func (c *Client) sendExecResult(resultID string, exitCode int, stdout, stderr string, durationMs int, status string) {
	reply := execResultMsg{
		Type:       "exec_result",
		ResultID:   resultID,
		ExitCode:   exitCode,
		Stdout:     stdout,
		Stderr:     stderr,
		DurationMs: durationMs,
		Status:     status,
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		log.Printf("ws: exec: connection closed before result_id=%s could be sent", resultID)
		return
	}
	if err := c.conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		log.Printf("ws: exec: set write deadline: %v", err)
		return
	}
	if err := c.conn.WriteJSON(reply); err != nil {
		log.Printf("ws: exec: send exec_result failed: %v", err)
	}
}

// handleQuarantine handles the server-push quarantine message (F2.FLEET.08) —
// network isolation of THIS host (not the gateway host, see
// internal/quarantine's package doc). Requires the locally granted capability
// "quarantine:isolate" (defense in depth, the same pattern as runbook:execute
// and exec above).
func (c *Client) handleQuarantine(reason string) {
	log.Printf("ws: quarantine requested (reason=%q)", reason)

	if !hasCapability(c.effectiveCaps(), "quarantine:isolate") {
		log.Printf("ws: quarantine: denied — agent lacks quarantine:isolate capability")
		c.sendQuarantineAck("quarantine", false, "denied: agent lacks quarantine:isolate capability grant")
		return
	}

	go func() {
		if err := quarantine.SetQuarantine(c.cfg.AgentID, c.cfg.GatewayURL); err != nil {
			log.Printf("ws: quarantine: SetQuarantine failed: %v", err)
			c.sendQuarantineAck("quarantine", false, err.Error())
			return
		}
		log.Printf("ws: quarantine: host isolated (agent_id=%s)", c.cfg.AgentID)
		c.sendQuarantineAck("quarantine", true, "")
	}()
}

// handleQuarantineRelease handles the server-push quarantine_release message
// (F2.FLEET.08) — lifts network isolation of this host. Requires the
// locally granted capability "quarantine:release", independent of
// "quarantine:isolate" — lifting isolation is its own sensitive action, not the
// automatic opposite of isolation.
func (c *Client) handleQuarantineRelease(reason string) {
	log.Printf("ws: quarantine_release requested (reason=%q)", reason)

	if !hasCapability(c.effectiveCaps(), "quarantine:release") {
		log.Printf("ws: quarantine_release: denied — agent lacks quarantine:release capability")
		c.sendQuarantineAck("quarantine_release", false, "denied: agent lacks quarantine:release capability grant")
		return
	}

	go func() {
		if err := quarantine.ReleaseQuarantine(c.cfg.AgentID); err != nil {
			log.Printf("ws: quarantine_release: ReleaseQuarantine failed: %v", err)
			c.sendQuarantineAck("quarantine_release", false, err.Error())
			return
		}
		log.Printf("ws: quarantine_release: host released (agent_id=%s)", c.cfg.AgentID)
		c.sendQuarantineAck("quarantine_release", true, "")
	}()
}

// sendQuarantineAck sends the acknowledgment back to the gateway. msgType is either
// "quarantine" or "quarantine_release" — matches the gateway's existing
// echo-listener (bridge()'s read-loop), which today doesn't look at Success/Error
// (it just logs an audit event based on Type), but the fields are sent anyway
// as forward-compatible information for a future tightening of the gateway side.
func (c *Client) sendQuarantineAck(msgType string, success bool, errMsg string) {
	reply := quarantineAckMsg{
		Type:    msgType,
		Success: success,
		Error:   errMsg,
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		log.Printf("ws: %s: connection closed before ack could be sent", msgType)
		return
	}
	if err := c.conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		log.Printf("ws: %s: set write deadline: %v", msgType, err)
		return
	}
	if err := c.conn.WriteJSON(reply); err != nil {
		log.Printf("ws: %s: send ack failed: %v", msgType, err)
	}
}

// updateResultMsg reports the outcome of a self-update attempt back to the
// gateway (F6.FLEET.01). status is one of "applied" (binary replaced,
// process about to restart), "failed" (download/verify/replace/healthcheck
// error — see Error), "skipped" (already at the requested version — not an
// error), or "blocked" (agent lacks the agent:update capability grant).
type updateResultMsg struct {
	Type        string `json:"type"`
	AgentID     string `json:"agent_id"`
	Status      string `json:"status"`
	FromVersion string `json:"from_version,omitempty"`
	ToVersion   string `json:"to_version,omitempty"`
	Error       string `json:"error,omitempty"`
}

// sendUpdateResult sends the update_result message back to the gateway
// (fire-and-forget, the same pattern as the patch/inventory/cis scan reports —
// sendResult already handles the mutex-guarded write and the "connection closed" case).
func (c *Client) sendUpdateResult(status, fromVersion, toVersion, errMsg string) {
	c.sendResult("update_result", updateResultMsg{
		Type:        "update_result",
		AgentID:     c.cfg.AgentID,
		Status:      status,
		FromVersion: fromVersion,
		ToVersion:   toVersion,
		Error:       errMsg,
	})
}

// handleUpdateAvailable handles the server-push update_available message
// (F6.FLEET.01, self-update) — sent from agent-gateway's POST
// /bulk-action's force_update action
// ({"type":"update_available","version":...,"ring":...}, see
// agent-gateway/internal/server/server.go's handleBulkAction).
//
// Requires the locally granted capability "agent:update" (SEC-192 defense
// in depth — the same discipline as runbook:execute/exec/quarantine:* above;
// this also protects against the case where the gateway channel is
// compromised and sends update_available without the corresponding grant).
//
// msg.Ring is purely informational/for audit, not a second gate — the gateway sent
// this message DIRECTLY to this specific connection (bulk-action's dispatch already
// chose which agent_ids get the message; ring there only serves to build the
// operator-facing "cohorts" response), so re-enforcing the ring here would just
// duplicate a decision the fleet control plane (the operator via the admin UI)
// already made, and could actively block a legitimate override (e.g. a hotfix
// outside the normal ring order). See update.CheckAndApply's doc comment for
// the same reasoning on the other side of the call.
//
// Downloading/verifying/replacing the binary runs in a goroutine (can take tens of
// seconds) — must not block readLoop from processing further messages (the heartbeat
// runs on its own goroutine, but exec/runbook would have to wait). After a successful
// apply, it signals a restart via c.restartRequested (see errUpdateApplied
// / runOnce) — the process shuts down cleanly, and systemd's Restart=always brings it
// back up already running the new binary on disk.
func (c *Client) handleUpdateAvailable(msg serverMsg) {
	if msg.Version == "" {
		log.Printf("ws: update_available: missing version, ignoring")
		return
	}

	if !hasCapability(c.effectiveCaps(), "agent:update") {
		log.Printf("ws: update_available: version=%s denied — agent lacks agent:update capability", msg.Version)
		c.sendUpdateResult("blocked", c.agentVersion, msg.Version, "denied: agent lacks agent:update capability grant")
		return
	}

	go func() {
		log.Printf("ws: update_available: version=%s ring=%d%%", msg.Version, msg.Ring)

		updater := update.New(c.agentVersion, c.cfg.AgentID)
		// context.Background(), not readLoop's session ctx: downloading/verifying
		// has its own internal timeouts (internal/update's downloadTimeout/
		// healthcheckTimeout) and must not be cancelled by a mere WS
		// disconnect/reconnect in the middle — AtomicReplace also only runs
		// AFTER a verified checksum+healthcheck, so there is no dangerous
		// partial state that would need protecting by cancelling ctx.
		updated, newVersion, err := updater.CheckAndApply(context.Background(), msg.Version, msg.Ring)
		if err != nil {
			log.Printf("ws: update_available: version=%s failed: %v", msg.Version, err)
			c.sendUpdateResult("failed", c.agentVersion, msg.Version, err.Error())
			return
		}
		if !updated {
			log.Printf("ws: update_available: version=%s no-op (already at %s)", msg.Version, newVersion)
			c.sendUpdateResult("skipped", c.agentVersion, newVersion, "")
			return
		}

		log.Printf("ws: update_available: applied %s -> %s", c.agentVersion, newVersion)
		c.sendUpdateResult("applied", c.agentVersion, newVersion, "")

		select {
		case c.restartRequested <- struct{}{}:
		default:
			// Already set (shouldn't happen, one occurrence per process run) —
			// nothing else to do, runOnce will terminate anyway.
		}
	}()
}

// patchApplyResultMsg reports the outcome of a server-triggered
// "apply_patches" command (F2.AGT.04) back to the gateway. status is one of
// "completed" (patch.Apply ran, AppliedCount/Error reflect its outcome —
// note a package-manager error surfaces as status "failed", not a
// "completed" with a non-empty Error, to keep this consistent with
// exec_result's own completed/failed distinction), "blocked" (agent lacks
// patch_management:apply), or "skipped" (capability granted, but the
// current time is outside every window in maintenance_windows — not an
// error, just not the right moment).
type patchApplyResultMsg struct {
	Type         string `json:"type"`
	ResultID     string `json:"result_id"`
	AppliedCount int    `json:"applied_count"`
	PackageMgr   string `json:"package_mgr,omitempty"`
	Error        string `json:"error,omitempty"`
	Status       string `json:"status"`
}

// sendPatchApplyResult sends the patch_apply_result message back to the gateway
// (fire-and-forget, sendResult already handles the mutex-guarded write).
func (c *Client) sendPatchApplyResult(resultID, status string, appliedCount int, pkgMgr, errMsg string) {
	c.sendResult("patch_apply_result", patchApplyResultMsg{
		Type:         "patch_apply_result",
		ResultID:     resultID,
		AppliedCount: appliedCount,
		PackageMgr:   pkgMgr,
		Error:        errMsg,
		Status:       status,
	})
}

// handleApplyPatches handles the server-push apply_patches message (F2.AGT.04,
// patch management — sent from agent-gateway's POST
// /dispatch-patch-apply). Unlike patch.Scan (cmd/start.go's 24h
// goroutine, always runs), patch.Apply is a destructive/disruptive operation, gated
// TWICE:
//  1. a locally granted "patch_management:apply" capability (SEC-192
//     defense in depth, the same pattern as runbook:execute/exec/
//     quarantine:*/agent:update above — the gateway itself also checks the
//     capability before dispatching; this is a second, independent gate).
//  2. `patch.InMaintenanceWindow(msg.MaintenanceWindows)` — MUST be true.
//     `InMaintenanceWindow` returns `false` for an EMPTY window list (no
//     window configured = never apply, not "any time") — the caller
//     (gateway/operator) must explicitly send at least one window that the
//     current time falls within, otherwise apply always refuses with
//     "skipped", even with the capability granted.
//
// The package manager is determined with a fresh `patch.Scan` right before `patch.Apply`
// (not from the result of the earlier 24h scan goroutine) — simpler and more reliable
// than sharing state across independent goroutines just for one field.
func (c *Client) handleApplyPatches(ctx context.Context, msg serverMsg) {
	if msg.ResultID == "" {
		log.Printf("ws: apply_patches: missing result_id, ignoring")
		return
	}

	if !hasCapability(c.effectiveCaps(), "patch_management:apply") {
		log.Printf("ws: apply_patches: result_id=%s denied — agent lacks patch_management:apply capability", msg.ResultID)
		c.sendPatchApplyResult(msg.ResultID, "blocked", 0, "", "denied: agent lacks patch_management:apply capability grant")
		return
	}

	if !patch.InMaintenanceWindow(msg.MaintenanceWindows) {
		log.Printf("ws: apply_patches: result_id=%s skipped — outside all configured maintenance windows", msg.ResultID)
		c.sendPatchApplyResult(msg.ResultID, "skipped", 0, "", "current time is outside every configured maintenance window")
		return
	}

	done := c.workStart()
	go func() {
		defer done()
		log.Printf("ws: apply_patches: result_id=%s starting (maintenance_windows=%v)", msg.ResultID, msg.MaintenanceWindows)

		scanResult := patch.Scan(ctx)
		if scanResult.Error != "" {
			log.Printf("ws: apply_patches: result_id=%s package manager detection failed: %s", msg.ResultID, scanResult.Error)
			c.sendPatchApplyResult(msg.ResultID, "failed", 0, "", scanResult.Error)
			return
		}

		count, errStr := patch.Apply(ctx, scanResult.PackageMgr)
		if errStr != "" {
			log.Printf("ws: apply_patches: result_id=%s apply failed: %s", msg.ResultID, errStr)
			c.sendPatchApplyResult(msg.ResultID, "failed", count, scanResult.PackageMgr, errStr)
			return
		}

		log.Printf("ws: apply_patches: result_id=%s completed (package_mgr=%s)", msg.ResultID, scanResult.PackageMgr)
		c.sendPatchApplyResult(msg.ResultID, "completed", count, scanResult.PackageMgr, "")
	}()
}

// ReportResult is what a Send*Result call did with a scan result.
type ReportResult int

const (
	// ReportSettled: nothing more to do. The result was written to the gateway
	// connection, or kept in the spool for the next connection, or dropped for a reason
	// waiting does not cure (it could not be encoded, it is over the frame limit, the
	// spool could not take it); the log says which.
	ReportSettled ReportResult = iota
	// ReportCapabilityMissing: the result was neither sent nor kept because the agent
	// does not hold the capability that gates its upload. The capability lease is
	// pushed after the connection comes up, so it may arrive a moment later and the
	// same result can then be offered again.
	ReportCapabilityMissing
)

func (r ReportResult) String() string {
	if r == ReportCapabilityMissing {
		return "ReportCapabilityMissing"
	}
	return "ReportSettled"
}

// SendPatchScanResult reports a completed patch-scan cycle to the gateway
// over the current WS connection (F2.AGT.04, F6.FLEET.01 B15). The local
// scan (internal/patch.Scan, called from cmd/start.go on its own 24h
// ticker) always runs regardless of capability grant — only this
// reporting step is gated, by the same "patch_management:scan" capability
// exec/runbook dispatch already check locally (SEC-192 deny-by-default
// discipline: an agent with no grant scans locally but never uploads
// results anywhere).
//
// A result that cannot be written (no connection, write error) is kept in the
// on-disk spool and sent after the next successful connect; see deliver.go for
// what "delivered" does and does not mean.
//
// The return value (the same for the inventory and CIS variants below) says whether
// the caller should offer the result again: ReportCapabilityMissing when nothing was
// sent or kept only because the capability is not held (yet; the lease is pushed
// after the connection, see internal/scanrun/report.go), ReportSettled otherwise.
func (c *Client) SendPatchScanResult(result patch.ScanResult) ReportResult {
	if !hasCapability(c.effectiveCaps(), "patch_management:scan") {
		log.Printf("ws: patch scan result not sent — agent lacks patch_management:scan capability")
		return ReportCapabilityMissing
	}
	c.deliverResult(spool.KindPatchScan, patchScanResultMsg{
		Type:       "patch_scan_result",
		AgentID:    c.cfg.AgentID,
		ScanResult: result,
	})
	return ReportSettled
}

// SendInventoryResult reports a completed software-inventory collection
// cycle to the gateway over the current WS connection (F2.AGT.05,
// F6.FLEET.01 B15). Gated by the "inventory:scan" capability — same
// deny-by-default discipline as SendPatchScanResult above, and spooled the same
// way when it cannot be written.
func (c *Client) SendInventoryResult(result inventory.ScanResult) ReportResult {
	if !hasCapability(c.effectiveCaps(), "inventory:scan") {
		log.Printf("ws: inventory result not sent — agent lacks inventory:scan capability")
		return ReportCapabilityMissing
	}
	frame, err := EncodeInventoryResult(c.cfg.AgentID, result)
	if err != nil {
		log.Printf("ws: inventory result not sent — %v", err)
		return ReportSettled // dropped; waiting does not make it encodable
	}
	c.deliverResult(spool.KindInventory, json.RawMessage(frame))
	return ReportSettled
}

// SendCISScanResult reports a completed Lynis CIS hardening scan to the
// gateway over the current WS connection (F2.AGT.06, F6.FLEET.01 B15).
// Gated by the "cis:scan" capability (internal/whitelist) — same
// deny-by-default discipline as SendPatchScanResult/SendInventoryResult
// above, and spooled the same way when it cannot be written.
func (c *Client) SendCISScanResult(result cis.ScanResult) ReportResult {
	if !hasCapability(c.effectiveCaps(), "cis:scan") {
		log.Printf("ws: cis scan result not sent — agent lacks cis:scan capability")
		return ReportCapabilityMissing
	}
	c.deliverResult(spool.KindCISScan, cisScanResultMsg{
		Type:       "cis_scan_result",
		AgentID:    c.cfg.AgentID,
		ScanResult: result,
	})
	return ReportSettled
}

// probeResultMsg reports a single custom-probe execution to the gateway
// (Module B, FLEET.B.07). Wire contract: {"type":"probe_result",
// "agent_id":...,"probe_definition_id":...,"output":...,"exit_code":...,
// "truncated":...,"error":...,"collected_at":...} — gateway is expected to
// relay this to sencai-backend's POST /probe-results/report
// (accessServiceSecret) once that backend route exists; out of scope for
// this repo/change (agent-side collection only).
type probeResultMsg struct {
	Type              string `json:"type"`
	AgentID           string `json:"agent_id"`
	ProbeDefinitionID string `json:"probe_definition_id"`
	Output            string `json:"output"`
	ExitCode          int    `json:"exit_code"`
	Truncated         bool   `json:"truncated"`
	Error             string `json:"error,omitempty"`
	CollectedAt       string `json:"collected_at"`
}

// sendProbeResult sends the probe_result message back to the gateway. Unlike
// SendPatchScanResult/SendInventoryResult/SendCISScanResult above, this is NOT
// separately capability-gated — the gating for probes happens earlier, in
// RunDueProbes, BEFORE calling probe.Execute (see its doc comment: unlike
// the scan reporting above, here the sensitive thing is the SPAWNING itself, not
// just sending the result), so the caller passes in here only the results of
// probes that actually ran.
func (c *Client) sendProbeResult(def probe.ProbeDefinition, result probe.Result) {
	msg := probeResultMsg{
		Type:              "probe_result",
		AgentID:           c.cfg.AgentID,
		ProbeDefinitionID: def.ID,
		Output:            result.Output,
		ExitCode:          result.ExitCode,
		Truncated:         result.Truncated,
		Error:             result.Error,
		CollectedAt:       time.Now().UTC().Format(time.RFC3339),
	}
	c.sendResult("probe_result", msg)
}

// selectDueProbes is the pure scheduling decision RunDueProbes drives: it
// returns the subset of defs that are both currently permitted (capability
// "probe" granted) and due (never run, or interval elapsed since lastRun).
// Kept side-effect-free and independent of *Client/network state
// specifically so it can be exercised directly by table-driven tests
// without needing a live WS connection.
func selectDueProbes(caps []string, defs []probe.ProbeDefinition, lastRun map[string]time.Time, now time.Time) []probe.ProbeDefinition {
	if !hasCapability(caps, "probe") {
		return nil
	}
	var due []probe.ProbeDefinition
	for _, def := range defs {
		interval := time.Duration(def.IntervalMinutes) * time.Minute
		if interval <= 0 {
			interval = time.Hour
		}
		if last, ok := lastRun[def.ID]; ok && now.Sub(last) < interval {
			continue
		}
		due = append(due, def)
	}
	return due
}

// RunDueProbes executes any custom probe (Module B, FLEET.B.06) whose
// interval has elapsed since its last run, and reports each result back to
// the gateway. Called periodically from cmd/start.go's own ticker — mirrors
// the patch/inventory/CIS scan goroutine pattern in shape, but NOT in
// gating semantics.
//
// Unlike patch/inventory/CIS scans — where the local scan always runs
// locally and only the *report* is capability-gated — a probe *executes* an
// operator-supplied binary (even though allowlisted), so the "probe"
// capability gates execution itself: without the grant, RunDueProbes never
// calls probe.Execute for any definition at all, no matter how many probes
// are configured (SEC deny-by-default, mirrors handleExec/
// handleExecuteRunbook above — those gate the sensitive action itself, not
// just its reporting).
func (c *Client) RunDueProbes(ctx context.Context) {
	c.probesMu.Lock()
	defs := c.effectiveProbes()
	caps := c.effectiveCaps()
	if c.probeLastRun == nil {
		c.probeLastRun = make(map[string]time.Time)
	}
	now := time.Now()
	due := selectDueProbes(caps, defs, c.probeLastRun, now)
	for _, def := range due {
		c.probeLastRun[def.ID] = now
	}
	c.probesMu.Unlock()

	if len(due) == 0 {
		if len(defs) > 0 && !hasCapability(caps, "probe") {
			log.Printf("ws: %d probe(s) configured but not run — agent lacks probe capability", len(defs))
		}
		return
	}

	for _, def := range due {
		result, err := probe.Execute(ctx, def)
		if err != nil {
			// Refused before ever spawning a subprocess (allowlist
			// rejection or rate limit) — nothing ran, so there is no
			// result to report.
			log.Printf("ws: probe %s (%s) not executed: %v", def.ID, def.Name, err)
			continue
		}
		log.Printf("ws: probe %s (%s) exit_code=%d truncated=%v", def.ID, def.Name, result.ExitCode, result.Truncated)
		c.sendProbeResult(def, result)
	}
}

// sendResult marshals and writes a result-shaped message to the gateway
// over the current connection, mutex-guarded the same way every other
// outbound write in this file already is (c.mu around conn.WriteJSON, via
// writeFrame — which host secret delivery uses directly, because it must
// not log a write error next to its frames).
// Used only by the capability-gated Send*Result methods above —
// deliberately not merged with sendExecResult/sendRunbookDenied above
// (both predate this addition and are not part of this change's scope) to
// avoid touching their own already-tested call paths.
func (c *Client) sendResult(logLabel string, msg interface{}) {
	err := c.writeFrame(msg)
	switch {
	case err == nil:
	case errors.Is(err, errNotConnected):
		log.Printf("ws: %s: connection closed, result dropped", logLabel)
	default:
		log.Printf("ws: %s: send failed: %v", logLabel, err)
	}
}

// hasCapability returns true if caps contains item (exact match).
// Used for the deny-by-default check of a granted capability (SEC-192)
// before performing a sensitive server-push action.
func hasCapability(caps []string, item string) bool {
	for _, c := range caps {
		if c == item {
			return true
		}
	}
	return false
}

// sendRunbookDenied sends a runbook_result with an error for every action when
// the agent lacks the granted runbook:execute capability (SEC-192). Ensures that
// the gateway/Strapi gets an explicit denial instead of a silent drop.
func (c *Client) sendRunbookDenied(executionID string, actions []runbook.Action, dryRun bool) {
	results := make([]runbook.Result, 0, len(actions))
	for _, action := range actions {
		results = append(results, runbook.Result{
			ActionType: action.Type,
			Success:    false,
			Error:      "denied: agent lacks runbook:execute capability grant",
			DryRun:     dryRun,
		})
	}
	reply := runbookResultMsg{
		Type:        "runbook_result",
		ExecutionID: executionID,
		Results:     results,
		Success:     false,
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return
	}
	if err := c.conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		log.Printf("ws: sendRunbookDenied: set write deadline: %v", err)
		return
	}
	if err := c.conn.WriteJSON(reply); err != nil {
		log.Printf("ws: sendRunbookDenied: send runbook_result failed: %v", err)
	}
}

// buildTLSConfig builds the TLS configuration with the mTLS client certificate.
//
// After enrollment, the agent MUST NOT use InsecureSkipVerify — it trusts the CA
// from CACertPath. If loading or parsing the CA or the client
// certificate/key fails, the configuration is NOT CREATED (fail-closed, SEC-193/SEC-194)
// — the previous fallback to InsecureSkipVerify=true allowed an MITM on the root
// command channel, and the previous fallback for a missing client certificate
// allowed establishing a connection without mTLS authentication at all.
func (c *Client) buildTLSConfig() (*tls.Config, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}

	cert, err := tls.LoadX509KeyPair(c.cfg.CertPath, c.cfg.KeyPath)
	if err != nil {
		return nil, fmt.Errorf("load client cert/key: %w", err)
	}
	tlsCfg.Certificates = []tls.Certificate{cert}

	caPEM, err := os.ReadFile(c.cfg.CACertPath)
	if err != nil {
		return nil, fmt.Errorf("read CA cert %q: %w", c.cfg.CACertPath, err)
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("CA cert %q contained no valid certificates", c.cfg.CACertPath)
	}
	tlsCfg.RootCAs = pool
	return tlsCfg, nil
}

// deriveWSURL converts the gateway's HTTP(S) URL to ws(s):// and appends /ws.
func deriveWSURL(gateway string) (string, error) {
	if gateway == "" {
		return "", errors.New("empty gateway URL")
	}
	u, err := url.Parse(gateway)
	if err != nil {
		return "", fmt.Errorf("parse gateway URL %q: %w", gateway, err)
	}
	switch u.Scheme {
	case "https":
		u.Scheme = "wss"
	case "http":
		u.Scheme = "ws"
	case "wss", "ws":
		// already a WebSocket scheme
	default:
		return "", fmt.Errorf("unsupported gateway scheme %q", u.Scheme)
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/ws"
	return u.String(), nil
}

// cleanCtxErr converts context.Canceled to nil (a clean shutdown), and
// propagates other context errors.
func cleanCtxErr(err error) error {
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}

func (c *Client) setRootContext(ctx context.Context) {
	c.rootMu.Lock()
	c.rootCtx = ctx
	c.rootMu.Unlock()
}

// rootContext returns the process context Run was started with, or context.Background()
// while Run has not started (tests that build a Client directly).
func (c *Client) rootContext() context.Context {
	c.rootMu.RLock()
	defer c.rootMu.RUnlock()
	if c.rootCtx == nil {
		return context.Background()
	}
	return c.rootCtx
}
