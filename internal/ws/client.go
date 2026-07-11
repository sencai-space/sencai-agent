// Package ws implementuje WebSocket klienta nad TLS s mTLS klientským
// certifikátem proti agent-gateway.
//
// Životní cyklus: connect → souběžný heartbeat (30s) + read-loop pro
// server-push zprávy → při výpadku reconnect s exponenciálním backoffem.
package ws

import (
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

	"github.com/sencai/sencai-agent/internal/config"
	"github.com/sencai/sencai-agent/internal/metrics"
	"github.com/sencai/sencai-agent/internal/pushgateway"
	"github.com/sencai/sencai-agent/internal/runbook"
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

// Client je WebSocket klient agenta.
type Client struct {
	cfg      *config.Config
	pgClient *pushgateway.Client // nil pokud SENCAI_PUSHGATEWAY_URL není nastavena

	mu   sync.Mutex // chrání zápisy do conn (heartbeat vs. control)
	conn *websocket.Conn
}

// New vytvoří klienta nad danou konfigurací.
// Pokud je nastavena ENV SENCAI_PUSHGATEWAY_URL, inicializuje také
// Pushgateway klienta pro push hostitelských metrik.
func New(cfg *config.Config) *Client {
	c := &Client{cfg: cfg}
	if url := pushgateway.URL(); url != "" {
		c.pgClient = pushgateway.New(url, cfg.AgentID)
		log.Printf("pushgateway: enabled (url=%s, agent=%s)", url, cfg.AgentID)
	}
	return c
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
	Type         string           `json:"type"`
	Capabilities []string         `json:"capabilities,omitempty"`
	Reason       string           `json:"reason,omitempty"`
	// Pole pro execute_runbook (F2.AGT.07)
	ExecutionID  string           `json:"execution_id,omitempty"`
	Actions      []runbook.Action `json:"actions,omitempty"`
	DryRun       bool             `json:"dry_run,omitempty"`
}

// runbookResultMsg je zpráva odesílaná zpět na gateway po dokončení runbooku.
type runbookResultMsg struct {
	Type        string           `json:"type"`
	ExecutionID string           `json:"execution_id"`
	Results     []runbook.Result `json:"results"`
	Success     bool             `json:"success"`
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
		case "revoke":
			c.handleRevoke(msg.Reason)
			return errRevoked
		case "execute_runbook":
			c.handleExecuteRunbook(ctx, msg)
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
	if err := config.Save(config.DefaultConfigPath, c.cfg); err != nil {
		log.Printf("ws: failed to persist updated capabilities: %v", err)
		return
	}
	log.Printf("ws: capabilities updated: %v", allowed)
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
