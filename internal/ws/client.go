// Package ws implementuje WebSocket klienta nad TLS s mTLS klientským
// certifikátem proti agent-gateway.
//
// Životní cyklus: connect → souběžný heartbeat (30s) + read-loop pro
// server-push zprávy → při výpadku reconnect s exponenciálním backoffem.
package ws

import (
	"bytes"
	"context"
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
	"time"

	"github.com/gorilla/websocket"

	"github.com/sencai/sencai-agent/internal/cis"
	"github.com/sencai/sencai-agent/internal/config"
	"github.com/sencai/sencai-agent/internal/inventory"
	"github.com/sencai/sencai-agent/internal/metrics"
	"github.com/sencai/sencai-agent/internal/patch"
	"github.com/sencai/sencai-agent/internal/probe"
	"github.com/sencai/sencai-agent/internal/pushgateway"
	"github.com/sencai/sencai-agent/internal/quarantine"
	"github.com/sencai/sencai-agent/internal/runbook"
	"github.com/sencai/sencai-agent/internal/update"
	"github.com/sencai/sencai-agent/internal/whitelist"
)

const (
	heartbeatInterval = 30 * time.Second
	writeTimeout      = 10 * time.Second
	handshakeTimeout  = 15 * time.Second
	backoffInitial    = 1 * time.Second
	backoffMax        = 60 * time.Second
	// stableThreshold je doba, po kterou musí spojení vydržet, aby se
	// backoff resetoval na výchozí hodnotu.
	stableThreshold = 30 * time.Second
)

// errRevoked je sentinel signalizující, že agent byl odvolán a má čistě skončit.
var errRevoked = errors.New("agent revoked")

// errUpdateApplied je sentinel signalizující, že self-update úspěšně
// vyměnil binárku na disku a proces se má čistě ukončit, aby ho systemd's
// Restart=always (systemd/sencai-agent.service) restartoval do nové
// binárky. Stejný vzor jako errRevoked výše — internal/ws nikdy nevolá
// os.Exit přímo (viz Client.Run's doc comment / README Gotchas); jen vrátí
// sentinel chybu, kterou cmd/start.go zpracuje jako čisté ukončení (exit 0).
var errUpdateApplied = errors.New("agent applied self-update, restarting")

// Client je WebSocket klient agenta.
type Client struct {
	cfg      *config.Config
	pgClient *pushgateway.Client // nil pokud SENCAI_PUSHGATEWAY_URL není nastavena

	// agentVersion je verze BĚŽÍCÍ binárky (cmd.AgentVersion, injektovaná
	// přes New() — internal/ws samo o sobě verzi nezná). Používá se jako
	// "from" hodnota pro update.New()/update_result zprávy v
	// handleUpdateAvailable; nikdy se needituje za běhu (self-update
	// restartuje celý proces místo hot-swapu verze v paměti).
	agentVersion string

	mu   sync.Mutex // chrání zápisy do conn (heartbeat vs. control)
	conn *websocket.Conn

	// configPath je cesta, na kterou se cfg persistuje po
	// capabilities_update/probes_update (config.DefaultConfigPath v
	// produkci; přepsatelné v testech, aby nezapisovaly do reálného
	// /etc/sencai-agent). Prázdná hodnota padá zpět na
	// config.DefaultConfigPath — viz persistConfig.
	configPath string

	// probesMu chrání cfg.Probes a probeLastRun proti souběžnému přístupu
	// mezi WS read-loop goroutinou (handleProbesUpdate zapisuje cfg.Probes)
	// a cmd/start.go's nezávislou probe-scheduler goroutinou, která
	// RunDueProbes volá na vlastním tikeru — na rozdíl od Capabilities (kde
	// všechny čtecí místa žijí v téže "rodině" goroutin spouštěných z
	// readLoop) jde tady o genuinely nový cross-goroutine přístupový vzor,
	// který si zaslouží explicitní zámek.
	probesMu     sync.Mutex
	probeLastRun map[string]time.Time

	// restartRequested signalizuje runOnce's hlavní select, že
	// handleUpdateAvailable's goroutina úspěšně aplikovala self-update a
	// proces se má ukončit (viz errUpdateApplied výše). Bufferováno na 1 —
	// non-blocking send, jen jednou za běh procesu.
	restartRequested chan struct{}
}

// New vytvoří klienta nad danou konfigurací a verzí BĚŽÍCÍ binárky
// (cmd.AgentVersion — jediný zdroj pravdy pro "od jaké verze" self-update
// vychází, viz agentVersion pole výše).
// Pokud je nastavena ENV SENCAI_PUSHGATEWAY_URL, inicializuje také
// Pushgateway klienta pro push hostitelských metrik.
func New(cfg *config.Config, agentVersion string) *Client {
	c := &Client{
		cfg:              cfg,
		agentVersion:     agentVersion,
		configPath:       config.DefaultConfigPath,
		restartRequested: make(chan struct{}, 1),
	}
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

// heartbeatMsg je přesný tvar heartbeat zprávy odesílané na gateway.
type heartbeatMsg struct {
	Type            string  `json:"type"`
	AgentID         string  `json:"agent_id"`
	Timestamp       int64   `json:"timestamp"`
	CPUPercent      float64 `json:"cpu_percent"`
	MemoryUsedBytes uint64  `json:"memory_used_bytes"`
	DiskUsedBytes   uint64  `json:"disk_used_bytes"`
}

// serverMsg je obálka pro server-push zprávy; pole se dekódují podle Type.
type serverMsg struct {
	Type         string   `json:"type"`
	Capabilities []string `json:"capabilities,omitempty"`
	Reason       string   `json:"reason,omitempty"`
	// Pole pro execute_runbook (F2.AGT.07)
	ExecutionID string           `json:"execution_id,omitempty"`
	Actions     []runbook.Action `json:"actions,omitempty"`
	DryRun      bool             `json:"dry_run,omitempty"`
	// Pole pro exec (F2.FLEET.07) — přesný tvar, jaký odesílá
	// agent-gateway's POST /dispatch-exec handler (handleDispatchExec,
	// internal/server/server.go): {"type":"exec","command":...,
	// "result_id":...,"timeout_seconds":...}.
	Command        string `json:"command,omitempty"`
	ResultID       string `json:"result_id,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
	// Pole pro probes_update (Modul B, FLEET.B.05) — wire shape matches
	// probe.ProbeDefinition's own json tags exactly (id/name/binary/args/
	// timeout_seconds/interval_minutes), so no separate decode type is
	// needed.
	Probes []probe.ProbeDefinition `json:"probes,omitempty"`
	// Pole pro update_available (F6.FLEET.01, self-update) — přesný tvar,
	// jaký odesílá agent-gateway's POST /bulk-action's force_update akce
	// ({"type":"update_available","version":...,"ring":...},
	// internal/server/server.go's handleBulkAction). Ring je jen
	// informativní/auditní, viz handleUpdateAvailable's doc comment.
	Version string `json:"version,omitempty"`
	Ring    int    `json:"ring,omitempty"`
	// Pole pro apply_patches (F2.AGT.04 patch apply) — přesný tvar, jaký
	// odesílá agent-gateway's POST /dispatch-patch-apply handler
	// (handleDispatchPatchApply, internal/server/server.go):
	// {"type":"apply_patches","result_id":...,"maintenance_windows":[...]}.
	// ResultID pole výše se sdílí s "exec".
	MaintenanceWindows []string `json:"maintenance_windows,omitempty"`
}

// runbookResultMsg je zpráva odesílaná zpět na gateway po dokončení runbooku.
type runbookResultMsg struct {
	Type        string           `json:"type"`
	ExecutionID string           `json:"execution_id"`
	Results     []runbook.Result `json:"results"`
	Success     bool             `json:"success"`
}

// execResultMsg je zpráva odesílaná zpět na gateway po dokončení vzdálené
// exekuce (F2.FLEET.07). Tvar musí přesně odpovídat agent-gateway's
// execResultMessage (internal/server/server.go), které gateway dál
// přeposílá do sencai-backend beze změny pole (PostExecResultCallback).
type execResultMsg struct {
	Type       string `json:"type"`
	ResultID   string `json:"result_id"`
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	DurationMs int    `json:"duration_ms"`
	Status     string `json:"status"` // completed | failed | blocked
}

// quarantineAckMsg je potvrzení odeslané zpět na gateway po zpracování
// quarantine/quarantine_release server-push zprávy (F2.FLEET.08). Type je
// vždy stejný jako přijatá zpráva ("quarantine" nebo "quarantine_release") —
// odpovídá "echo" vzoru, který agent-gateway's bridge() read-loop už dnes
// očekává (viz jeho komentář „Quarantine echo"), rozšířenému o Success/Error
// tak, aby operátor nikdy nemohl zaměnit skutečnou izolaci hostitele za
// pouhé doručení zprávy — viz tohoto souboru handleQuarantine/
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
// "agent_id":..., "collected_at":..., "packages":[...],
// "eol_findings":[...], "error":...} — the embedded inventory.ScanResult's
// own json tags flatten collected_at/packages/eol_findings/error onto this
// message. Gateway is expected to relay this to sencai-backend's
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

// Run spustí hlavní smyčku klienta a běží, dokud není zrušen kontext nebo
// dokud nedojde k odvolání agenta.
//
// Vrací nil při čistém ukončení (ctx cancel nebo revoke), jinak chybu.
func (c *Client) Run(ctx context.Context) error {
	wsURL, err := deriveWSURL(c.cfg.GatewayURL)
	if err != nil {
		return err
	}

	tlsCfg, err := c.buildTLSConfig()
	if err != nil {
		return fmt.Errorf("build TLS config: %w", err)
	}
	dialer := &websocket.Dialer{
		TLSClientConfig:  tlsCfg,
		HandshakeTimeout: handshakeTimeout,
	}

	backoff := backoffInitial
	for {
		// Respektuj zrušení ještě před pokusem o spojení.
		if err := ctx.Err(); err != nil {
			return cleanCtxErr(err)
		}

		connectedAt := time.Now()
		err := c.runOnce(ctx, dialer, wsURL)

		switch {
		case err == nil:
			// runOnce vrací nil pouze při zrušení kontextu.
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

		// Pokud bylo mezitím zrušeno, neretryuj.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return cleanCtxErr(ctxErr)
		}

		// Drželo-li spojení dost dlouho, resetuj backoff.
		if time.Since(connectedAt) >= stableThreshold {
			backoff = backoffInitial
		}

		log.Printf("ws: connection error: %v — reconnecting in %s", err, backoff)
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

// runOnce naváže jedno spojení a obsluhuje ho do první chyby / zrušení / revoke.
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

	c.mu.Lock()
	c.conn = conn
	c.mu.Unlock()

	// Lokální kontext pro tuto relaci — ukončí goroutiny při výpadku.
	sessCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	defer func() {
		c.mu.Lock()
		_ = c.conn.Close()
		c.conn = nil
		c.mu.Unlock()
	}()

	errCh := make(chan error, 2)

	// Heartbeat goroutina.
	go func() {
		errCh <- c.heartbeatLoop(sessCtx, conn)
	}()

	// Read goroutina.
	go func() {
		errCh <- c.readLoop(sessCtx, conn)
	}()

	select {
	case <-ctx.Done():
		return cleanCtxErr(ctx.Err())
	case err := <-errCh:
		// První chyba ukončí relaci; cancel zastaví druhou goroutinu.
		return err
	case <-c.restartRequested:
		// handleUpdateAvailable's goroutina úspěšně vyměnila binárku na
		// disku (F6.FLEET.01, self-update) — ukonči relaci čistě stejným
		// sentinel-návratovým vzorem jako revoke, viz errUpdateApplied.
		return errUpdateApplied
	}
}

// heartbeatLoop periodicky odesílá heartbeat zprávy.
func (c *Client) heartbeatLoop(ctx context.Context, conn *websocket.Conn) error {
	ticker := time.NewTicker(heartbeatInterval)
	defer ticker.Stop()

	// Odešli první heartbeat ihned po připojení.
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

// sendHeartbeat sebere metriky a odešle heartbeat zprávu.
func (c *Client) sendHeartbeat(conn *websocket.Conn) error {
	sample, err := metrics.Collect()
	if err != nil {
		// Metriky se nepovedly úplně — pošli heartbeat s tím, co máme.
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

	// Odeslání do Pushgateway probíhá asynchronně, aby nezpozdilo heartbeat.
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

// readLoop čte server-push zprávy a obsluhuje je.
func (c *Client) readLoop(ctx context.Context, conn *websocket.Conn) error {
	for {
		// Pokud byl kontext zrušen, ukonči (čtení by jinak viselo).
		if err := ctx.Err(); err != nil {
			return err
		}

		_, data, err := conn.ReadMessage()
		if err != nil {
			return fmt.Errorf("read message: %w", err)
		}

		var msg serverMsg
		if err := json.Unmarshal(data, &msg); err != nil {
			log.Printf("ws: ignoring malformed server message: %v", err)
			continue
		}

		switch msg.Type {
		case "capabilities_update":
			c.handleCapabilitiesUpdate(msg.Capabilities)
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

// handleCapabilitiesUpdate aktualizuje a perzistuje sadu schopností.
// Každá schopnost je ověřena proti whitelist před uložením — nepovolené
// schopnosti jsou zahozeny a zalogují se jako varování.
func (c *Client) handleCapabilitiesUpdate(caps []string) {
	var allowed []string
	for _, cap := range caps {
		if err := whitelist.CheckCapability(cap); err != nil {
			log.Printf("ws: capability rejected by whitelist: %s", cap)
			continue
		}
		allowed = append(allowed, cap)
	}
	c.cfg.Capabilities = allowed
	if err := c.persistConfig(); err != nil {
		log.Printf("ws: failed to persist updated capabilities: %v", err)
		return
	}
	log.Printf("ws: capabilities updated: %v", allowed)
}

// handleProbesUpdate zpracuje server-push zprávu probes_update (Modul B,
// FLEET.B.05) — mirror handleCapabilitiesUpdate výše, jen pro custom probe
// definice. Každá Binary je znovu ověřena proti internal/probe.
// AllowedBinaries PŘED zapsáním do cfg.Probes (fail-closed: neznámá binárka
// se v tichosti zahodí ze seznamu a zaloguje jako varování — zbytek
// seznamu se zpracuje normálně, přesně jako handleCapabilitiesUpdate dělá
// pro nepovolené capabilities).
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

// handleRevoke provede odvolání: smaže lokální data a (best-effort) zastaví
// systemd službu. Skutečné ukončení procesu řeší volající (cmd/start) přes
// návrat errRevoked.
func (c *Client) handleRevoke(reason string) {
	log.Printf("ws: revoke received (reason=%q) — removing local state", reason)

	if err := os.RemoveAll(config.DataDir()); err != nil {
		log.Printf("ws: failed to remove data dir %q: %v", config.DataDir(), err)
	}

	// Best-effort zastavení systemd služby. Pokud systemctl chybí
	// (např. běh v kontejneru), chybu ignorujeme — proces stejně skončí.
	if path, err := exec.LookPath("systemctl"); err == nil {
		if out, err := exec.Command(path, "stop", "sencai-agent").CombinedOutput(); err != nil {
			log.Printf("ws: systemctl stop sencai-agent failed (ignored): %v: %s", err, strings.TrimSpace(string(out)))
		}
	}
}

// handleExecuteRunbook zpracuje server-push zprávu execute_runbook (F2.AGT.07).
//
// Pro každou akci:
//  1. Zkontroluje AllowedActions whitelist — odmítne nepovolené akce.
//  2. Zavolá runbook.Execute(action, dryRun).
//
// Po provedení všech akcí odešle runbook_result zprávu zpět na gateway.
// Zpracování probíhá v goroutině, aby neblokoval read-loop; ctx je relační
// kontext (sessCtx z runOnce) — zrušení při odpojení/výpadku spojení tedy
// zastaví i rozpracované akce namísto toho, aby goroutina zůstala viset
// navěky (runbook.Execute navíc ohraničí každý subprocess vlastním
// actionTimeout, viz internal/runbook/executor.go).
func (c *Client) handleExecuteRunbook(ctx context.Context, msg serverMsg) {
	if msg.ExecutionID == "" {
		log.Printf("ws: execute_runbook: missing execution_id, ignoring")
		return
	}

	// SEC-192: deny-by-default — agent nesmí provést žádnou runbook akci,
	// pokud nemá lokálně persistovanou grantovanou capability
	// "runbook:execute" (nastavuje ji handleCapabilitiesUpdate po ověření
	// proti whitelistu). Chrání i případ, kdy by gateway kanál byl
	// kompromitován a poslal execute_runbook agentovi bez odpovídajícího
	// grantu.
	if !hasCapability(c.cfg.Capabilities, "runbook:execute") {
		log.Printf("ws: execute_runbook: execution_id=%s denied — agent lacks runbook:execute capability",
			msg.ExecutionID)
		c.sendRunbookDenied(msg.ExecutionID, msg.Actions, msg.DryRun)
		return
	}

	go func() {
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

// handleExec zpracuje server-push zprávu exec (F2.FLEET.07) — vzdálené
// spuštění jednoho příkazu, dispatchované z agent-gateway's POST
// /dispatch-exec.
//
// Defense in depth (SEC-193 na gateway straně, zrcadleno tady): agent
// nikdy neprovede exec, pokud nemá lokálně persistovanou grantovanou
// capability "exec" (nastavuje ji handleCapabilitiesUpdate po ověření proti
// whitelist) — chrání i případ, kdy by gateway kanál byl kompromitován.
//
// Command se NIKDY nespouští přes shell — rozdělí se čistě na whitespace
// (bez podpory shell citací/escapování) a spustí přímo jako argv přes
// exec.CommandContext. Vědomé omezení: argument obsahující mezeru (např.
// citovaný řetězec) projde rozdělený na víc argv prvků včetně uvozovek
// samotných — bezpečné (žádná shell metaznaková interpretace nikdy
// neproběhne), ale funkčně to neumí to, co by shell udělal s uvozeným
// řetězcem. Rozšíření na plnohodnotný non-shell tokenizer je mimo rozsah
// téhle změny.
func (c *Client) handleExec(ctx context.Context, msg serverMsg) {
	if msg.ResultID == "" {
		log.Printf("ws: exec: missing result_id, ignoring")
		return
	}

	if !hasCapability(c.cfg.Capabilities, "exec") {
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

	go func() {
		log.Printf("ws: exec: result_id=%s command=%q timeout=%s", msg.ResultID, msg.Command, timeout)

		execCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()

		start := time.Now()
		var stdout, stderr bytes.Buffer
		// #nosec G204 -- argv comes from a capability-gated remote-exec
		// dispatch (F2.FLEET.07); never shell-interpreted, see handleExec doc.
		cmd := exec.CommandContext(execCtx, fields[0], fields[1:]...)
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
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

// sendExecResult odešle exec_result zprávu zpět na gateway (mutex-guarded
// stejně jako runbook_result / capabilities zápisy).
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

// handleQuarantine zpracuje server-push zprávu quarantine (F2.FLEET.08) —
// síťová izolace TOHOTO hostitele (ne gateway hostitele, viz
// internal/quarantine package doc). Vyžaduje lokálně grantovanou capability
// "quarantine:isolate" (defense in depth, stejný vzor jako runbook:execute
// a exec výše).
func (c *Client) handleQuarantine(reason string) {
	log.Printf("ws: quarantine requested (reason=%q)", reason)

	if !hasCapability(c.cfg.Capabilities, "quarantine:isolate") {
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

// handleQuarantineRelease zpracuje server-push zprávu quarantine_release
// (F2.FLEET.08) — zrušení síťové izolace tohoto hostitele. Vyžaduje
// lokálně grantovanou capability "quarantine:release", nezávislou na
// "quarantine:isolate" — zrušení izolace je vlastní citlivá akce, ne
// automatický opak izolace.
func (c *Client) handleQuarantineRelease(reason string) {
	log.Printf("ws: quarantine_release requested (reason=%q)", reason)

	if !hasCapability(c.cfg.Capabilities, "quarantine:release") {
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

// sendQuarantineAck odešle potvrzení zpět na gateway. msgType je buď
// "quarantine" nebo "quarantine_release" — matchuje gateway's existující
// echo-listener (bridge()'s read-loop), který dnes na Success/Error
// nehledí (jen loguje audit event podle Type), ale pole se posílají navíc
// jako forward-kompatibilní informace pro budoucí zpřísnění gateway strany.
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

// sendUpdateResult odešle update_result zprávu zpět na gateway
// (fire-and-forget, stejný vzor jako patch/inventory/cis scan reporty —
// sendResult už řeší mutex-guarded zápis a "connection closed" případ).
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

// handleUpdateAvailable zpracuje server-push zprávu update_available
// (F6.FLEET.01, self-update) — poslanou z agent-gateway's POST
// /bulk-action's force_update akce
// ({"type":"update_available","version":...,"ring":...}, viz
// agent-gateway/internal/server/server.go's handleBulkAction).
//
// Vyžaduje lokálně grantovanou capability "agent:update" (SEC-192 defense
// in depth — stejná disciplína jako runbook:execute/exec/quarantine:* výše;
// chrání i případ, kdy by gateway kanál byl kompromitován a poslal
// update_available bez odpovídajícího grantu).
//
// msg.Ring je jen informativní/auditní, ne druhá brána — gateway zprávu
// poslala PŘÍMO tomuto konkrétnímu spojení (bulk-action's dispatch už
// vybral, které agent_id message dostanou, ring tam slouží jen k sestavení
// "cohorts" odpovědi operátorovi), takže tady by re-enforcement ringu jen
// duplikoval rozhodnutí, které fleet control plane (operátor přes admin UI)
// už udělal, a mohl by aktivně bránit legitimnímu override (např. hotfix
// mimo běžné pořadí ringů). Viz update.CheckAndApply's doc comment pro
// stejné zdůvodnění na druhé straně volání.
//
// Stahování/ověření/výměna binárky běží v goroutině (může trvat desítky
// sekund) — nesmí blokovat readLoop od zpracování dalších zpráv (heartbeat
// jde samostatnou goroutinou, ale exec/runbook by čekaly). Po úspěšné
// aplikaci signalizuje restart přes c.restartRequested (viz errUpdateApplied
// / runOnce) — proces se ukončí čistě, systemd's Restart=always ho vrátí
// zpátky už s novou binárkou na disku.
func (c *Client) handleUpdateAvailable(msg serverMsg) {
	if msg.Version == "" {
		log.Printf("ws: update_available: missing version, ignoring")
		return
	}

	if !hasCapability(c.cfg.Capabilities, "agent:update") {
		log.Printf("ws: update_available: version=%s denied — agent lacks agent:update capability", msg.Version)
		c.sendUpdateResult("blocked", c.agentVersion, msg.Version, "denied: agent lacks agent:update capability grant")
		return
	}

	go func() {
		log.Printf("ws: update_available: version=%s ring=%d%%", msg.Version, msg.Ring)

		updater := update.New(c.agentVersion, c.cfg.AgentID)
		// context.Background(), ne readLoop's relační ctx: stahování/ověření
		// má vlastní vnitřní timeouty (internal/update's downloadTimeout/
		// healthcheckTimeout) a nesmí být zrušeno pouhým WS
		// odpojením/reconnectem uprostřed — AtomicReplace se navíc spustí
		// teprve PO ověřeném checksum+healthcheck, takže není žádný nebezpečný
		// částečný stav, který by bylo potřeba zrušením ctx chránit.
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
			// Už je nastavené (nemělo by nastat, jedno spuštění na proces) —
			// nic dalšího udělat netřeba, runOnce se stejně ukončí.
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

// sendPatchApplyResult odešle patch_apply_result zprávu zpět na gateway
// (fire-and-forget, sendResult už řeší mutex-guarded zápis).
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

// handleApplyPatches zpracuje server-push zprávu apply_patches (F2.AGT.04,
// patch management — poslanou z agent-gateway's POST
// /dispatch-patch-apply). Na rozdíl od patch.Scan (cmd/start.go's 24h
// goroutina, běží vždy) je patch.Apply destruktivní/rušivá operace, gated
// DVOJITĚ:
//  1. lokálně grantovaná capability "patch_management:apply" (SEC-192
//     defense in depth, stejný vzor jako runbook:execute/exec/
//     quarantine:*/agent:update výše — gateway sama capability taky
//     kontroluje před dispatchem, tohle je druhá, nezávislá brána).
//  2. `patch.InMaintenanceWindow(msg.MaintenanceWindows)` — MUSÍ být true.
//     `InMaintenanceWindow` vrací `false` pro PRÁZDNÝ seznam oken (žádné
//     okno nakonfigurováno = nikdy neaplikovat, ne "kdykoliv") — volající
//     (gateway/operátor) musí explicitně poslat aspoň jedno okno, ve
//     kterém se aplikace právě nachází, jinak se apply vždy odmítne jako
//     "skipped", i s grantovanou capability.
//
// Package manager se zjišťuje čerstvým `patch.Scan` těsně před `patch.Apply`
// (ne z výsledku předchozí 24h scan goroutiny) — jednodušší a spolehlivější
// než sdílet stav napříč nezávislými goroutinami jen kvůli jednomu poli.
func (c *Client) handleApplyPatches(ctx context.Context, msg serverMsg) {
	if msg.ResultID == "" {
		log.Printf("ws: apply_patches: missing result_id, ignoring")
		return
	}

	if !hasCapability(c.cfg.Capabilities, "patch_management:apply") {
		log.Printf("ws: apply_patches: result_id=%s denied — agent lacks patch_management:apply capability", msg.ResultID)
		c.sendPatchApplyResult(msg.ResultID, "blocked", 0, "", "denied: agent lacks patch_management:apply capability grant")
		return
	}

	if !patch.InMaintenanceWindow(msg.MaintenanceWindows) {
		log.Printf("ws: apply_patches: result_id=%s skipped — outside all configured maintenance windows", msg.ResultID)
		c.sendPatchApplyResult(msg.ResultID, "skipped", 0, "", "current time is outside every configured maintenance window")
		return
	}

	go func() {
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

// SendPatchScanResult reports a completed patch-scan cycle to the gateway
// over the current WS connection (F2.AGT.04, F6.FLEET.01 B15). The local
// scan (internal/patch.Scan, called from cmd/start.go on its own 24h
// ticker) always runs regardless of capability grant — only this
// reporting step is gated, by the same "patch_management:scan" capability
// exec/runbook dispatch already check locally (SEC-192 deny-by-default
// discipline: an agent with no grant scans locally but never uploads
// results anywhere).
func (c *Client) SendPatchScanResult(result patch.ScanResult) {
	if !hasCapability(c.cfg.Capabilities, "patch_management:scan") {
		log.Printf("ws: patch scan result not sent — agent lacks patch_management:scan capability")
		return
	}
	c.sendResult("patch_scan_result", patchScanResultMsg{
		Type:       "patch_scan_result",
		AgentID:    c.cfg.AgentID,
		ScanResult: result,
	})
}

// SendInventoryResult reports a completed software-inventory collection
// cycle to the gateway over the current WS connection (F2.AGT.05,
// F6.FLEET.01 B15). Gated by the "inventory:scan" capability — same
// deny-by-default discipline as SendPatchScanResult above.
func (c *Client) SendInventoryResult(result inventory.ScanResult) {
	if !hasCapability(c.cfg.Capabilities, "inventory:scan") {
		log.Printf("ws: inventory result not sent — agent lacks inventory:scan capability")
		return
	}
	c.sendResult("inventory_result", inventoryResultMsg{
		Type:       "inventory_result",
		AgentID:    c.cfg.AgentID,
		ScanResult: result,
	})
}

// SendCISScanResult reports a completed Lynis CIS hardening scan to the
// gateway over the current WS connection (F2.AGT.06, F6.FLEET.01 B15).
// Gated by the "cis:scan" capability (internal/whitelist) — same
// deny-by-default discipline as SendPatchScanResult/SendInventoryResult
// above.
func (c *Client) SendCISScanResult(result cis.ScanResult) {
	if !hasCapability(c.cfg.Capabilities, "cis:scan") {
		log.Printf("ws: cis scan result not sent — agent lacks cis:scan capability")
		return
	}
	c.sendResult("cis_scan_result", cisScanResultMsg{
		Type:       "cis_scan_result",
		AgentID:    c.cfg.AgentID,
		ScanResult: result,
	})
}

// probeResultMsg reports a single custom-probe execution to the gateway
// (Modul B, FLEET.B.07). Wire contract: {"type":"probe_result",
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

// sendProbeResult odešle probe_result zprávu zpět na gateway. Na rozdíl od
// SendPatchScanResult/SendInventoryResult/SendCISScanResult výše NENÍ tohle
// samostatně capability-gated — gating pro probe se odehrává dřív, v
// RunDueProbes, PŘED voláním probe.Execute (viz jeho doc comment: na
// rozdíl od scan reportingu výše je tady citlivá věc samotné SPUŠTĚNÍ, ne
// jen odeslání výsledku), takže volající sem předává už jen výsledky
// probe, které skutečně proběhly.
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

// RunDueProbes executes any custom probe (Modul B, FLEET.B.06) whose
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
	defs := append([]probe.ProbeDefinition(nil), c.cfg.Probes...)
	caps := append([]string(nil), c.cfg.Capabilities...)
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
// outbound write in this file already is (c.mu around conn.WriteJSON).
// Used only by the three capability-gated Send*Result methods above —
// deliberately not merged with sendExecResult/sendRunbookDenied above
// (both predate this addition and are not part of this change's scope) to
// avoid touching their own already-tested call paths.
func (c *Client) sendResult(logLabel string, msg interface{}) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		log.Printf("ws: %s: connection closed, result dropped", logLabel)
		return
	}
	if err := c.conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		log.Printf("ws: %s: set write deadline: %v", logLabel, err)
		return
	}
	if err := c.conn.WriteJSON(msg); err != nil {
		log.Printf("ws: %s: send failed: %v", logLabel, err)
	}
}

// hasCapability vrátí true, pokud caps obsahuje item (přesná shoda).
// Používá se pro deny-by-default ověření grantované capability (SEC-192)
// před provedením citlivé server-push akce.
func hasCapability(caps []string, item string) bool {
	for _, c := range caps {
		if c == item {
			return true
		}
	}
	return false
}

// sendRunbookDenied odešle runbook_result s chybou pro všechny akce, když
// agent nemá grantovanou capability runbook:execute (SEC-192). Zajišťuje,
// že gateway/Strapi dostane explicitní zamítnutí místo tichého zahození.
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

// buildTLSConfig sestaví TLS konfiguraci s mTLS klientským certifikátem.
//
// Po enrollmentu agent NESMÍ používat InsecureSkipVerify — důvěřuje CA
// z CACertPath. Selže-li načtení nebo parsování CA nebo klientského
// certifikátu/klíče, konfigurace se NEVYTVOŘÍ (fail-closed, SEC-193/SEC-194)
// — dřívější fallback na InsecureSkipVerify=true umožňoval MITM na root
// command kanálu a dřívější fallback na chybějící klientský certifikát
// umožňoval navázat spojení bez mTLS autentizace vůbec.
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

// deriveWSURL převede gateway HTTP(S) URL na ws(s):// a připojí /ws.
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
		// už je WebSocket schéma
	default:
		return "", fmt.Errorf("unsupported gateway scheme %q", u.Scheme)
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/ws"
	return u.String(), nil
}

// cleanCtxErr převádí context.Canceled na nil (čisté ukončení), ostatní
// kontextové chyby propaguje.
func cleanCtxErr(err error) error {
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}
