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
	Type         string   `json:"type"`
	Capabilities []string `json:"capabilities,omitempty"`
	Reason       string   `json:"reason,omitempty"`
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

	tlsCfg := c.buildTLSConfig()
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

// buildTLSConfig sestaví TLS konfiguraci s mTLS klientským certifikátem.
//
// Po enrollmentu agent NESMÍ používat InsecureSkipVerify — důvěřuje CA
// z CACertPath. Selže-li ovšem načtení CA, spadne zpět na InsecureSkipVerify
// s varováním (aby fungoval dev), viz CLAUDE.md.
func (c *Client) buildTLSConfig() *tls.Config {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}

	cert, err := tls.LoadX509KeyPair(c.cfg.CertPath, c.cfg.KeyPath)
	if err != nil {
		log.Printf("ws: WARNING failed to load client cert/key (%v) — proceeding without mTLS", err)
	} else {
		tlsCfg.Certificates = []tls.Certificate{cert}
	}

	caPEM, err := os.ReadFile(c.cfg.CACertPath)
	if err != nil {
		log.Printf("ws: WARNING failed to read CA cert (%v) — falling back to InsecureSkipVerify", err)
		tlsCfg.InsecureSkipVerify = true
		return tlsCfg
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		log.Printf("ws: WARNING CA cert %q contained no valid certificates — falling back to InsecureSkipVerify", c.cfg.CACertPath)
		tlsCfg.InsecureSkipVerify = true
		return tlsCfg
	}
	tlsCfg.RootCAs = pool
	return tlsCfg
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
