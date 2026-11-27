package ws

// Renewal of the agent's own client certificate (VULN-59).
//
// The gateway issues the client certificate at enrolment and it expires after a year (the gateway issues it, the agent could not
// renew it). The agent now renews it itself, long before:
//
//  1. When two thirds of the certificate's life are over (spread per agent between 60 and 67 %, so a fleet does not call at once) it
//     generates a NEW RSA key on this host and sends a certificate request to POST {gateway}/renew over mTLS with the CURRENT
//     certificate. No enrolment token is involved; the certificate is the credential.
//  2. It checks what comes back (our new key, our agent id, chained to the CA we already trust, valid now) and installs the new pair
//     (internal/credstore): the old pair stays as .prev, nothing is ever left without a usable pair.
//  3. It reloads the TLS configuration and the secret delivery proof signer and ends the session without a backoff, so the next
//     connection presents the new certificate. The gateway promotes the new certificate on that first connection and retires the old
//     one at that moment.
//  4. After that first successful connection the old pair is deleted (confirm). If instead the gateway answers 403 to the new
//     certificate (the renewal was never activated, for example the host was off for longer than the platform keeps a pending
//     renewal), the agent goes back to the old pair, which the platform still accepts, and renews again later.
//
// What it never does: renew with an expired certificate (TLS refuses it first; the agent has to enrol again), renew while an earlier
// renewal is still unconfirmed, or keep trying at full speed (failures back off; a refusal that will not change, such as
// REENROLL_REQUIRED, is retried only every few hours).

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sencai/sencai-agent/internal/credstore"
	"github.com/sencai/sencai-agent/internal/netproxy"
)

const (
	// renewDueFractionMin/Span: renewal is due after fraction of the certificate's life, between 60 % and 67 %, fixed per agent.
	renewDueFractionMin  = 0.60
	renewDueFractionSpan = 0.07
	// renewMaxSleep bounds one sleep of the loop, so a changed certificate file is noticed.
	renewMaxSleep = time.Hour
	// renewRequestTimeout bounds one /renew request.
	renewRequestTimeout = 45 * time.Second
	// renewRollbackPause is how long after a rollback the agent does not try again.
	renewRollbackPause = 10 * time.Minute
	// renewPermanentRetry is the pause after a refusal that will not change by itself.
	renewPermanentRetry = 6 * time.Hour
	// renewUnsupportedRetry is the pause when the gateway does not know /renew (an older gateway): it may be updated any day.
	renewUnsupportedRetry = 24 * time.Hour
)

// errCertRenewed ends a session after a renewal so the next connection presents the new certificate. Not an error condition.
var errCertRenewed = errors.New("agent client certificate renewed, reconnecting")

// dialError is a failed WebSocket handshake with the HTTP status the gateway answered. The text is what the error always said.
type dialError struct {
	wsURL      string
	err        error
	status     int
	statusText string
}

func (e *dialError) Error() string {
	return fmt.Sprintf("dial %s: %v (status %s)", e.wsURL, e.err, e.statusText)
}
func (e *dialError) Unwrap() error { return e.err }

// renewState is what the loop and Run share.
type renewState struct {
	mu            sync.Mutex
	unconfirmed   bool      // the pair in use was installed by a renewal and has not connected yet
	blockedUntil  time.Time // after a rollback
	lastExpiryLog time.Time
}

func (s *renewState) isUnconfirmed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.unconfirmed
}

func (s *renewState) setUnconfirmed(v bool) {
	s.mu.Lock()
	s.unconfirmed = v
	s.mu.Unlock()
}

func (s *renewState) blocked(now time.Time) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.blockedUntil.Sub(now)
}

// renewDueAt is when the certificate should be renewed: a fraction of its life that depends only on the agent id.
func renewDueAt(leaf *x509.Certificate, agentID string) time.Time {
	h := fnv.New32a()
	_, _ = h.Write([]byte(agentID))
	u := float64(h.Sum32()%10000) / 10000.0
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	return leaf.NotBefore.Add(time.Duration(float64(life) * (renewDueFractionMin + renewDueFractionSpan*u)))
}

// renewRetryDelay is the pause after the n-th failure in a row (n >= 1), scaled to the certificate's life so that a 15 minute test
// certificate retries in seconds and a one year certificate in minutes to hours.
func renewRetryDelay(life time.Duration, n int) time.Duration {
	base := clampDuration(life/200, 10*time.Second, 5*time.Minute)
	max := clampDuration(life/20, time.Minute, 2*time.Hour)
	d := base
	for i := 1; i < n && d < max; i++ {
		d *= 2
	}
	if d > max {
		d = max
	}
	return d
}

func clampDuration(d, lo, hi time.Duration) time.Duration {
	if d < lo {
		return lo
	}
	if d > hi {
		return hi
	}
	return d
}

func (c *Client) credPaths() credstore.Paths {
	return credstore.Paths{Cert: c.cfg.CertPath, Key: c.cfg.KeyPath}
}

// prepareCredentials repairs an interrupted renewal at start and notes whether one is waiting for its first connection.
func (c *Client) prepareCredentials() {
	p := c.credPaths()
	if changed, err := credstore.Recover(p, time.Now()); err != nil {
		log.Printf("ws: client certificate: %v", err)
	} else if changed {
		log.Printf("ws: client certificate: finished an interrupted renewal")
	}
	if credstore.HasPrev(p) {
		c.renew.setUnconfirmed(true)
	}
}

// reloadCredentials rebuilds everything that holds the key or the certificate: the TLS configuration of the dialer and the
// secret delivery proof signer.
func (c *Client) reloadCredentials() error {
	tlsCfg, err := c.buildTLSConfig()
	if err != nil {
		return err
	}
	c.loadProofSigner(tlsCfg.Certificates[0].PrivateKey)
	c.setDialer(newDialer(tlsCfg))
	return nil
}

func (c *Client) setDialer(d *websocket.Dialer) {
	c.dialerMu.Lock()
	c.dialer = d
	c.dialerMu.Unlock()
}

func (c *Client) currentDialer() *websocket.Dialer {
	c.dialerMu.RLock()
	defer c.dialerMu.RUnlock()
	return c.dialer
}

// signalRenewed asks the running session to end so the next connection uses the new certificate.
func (c *Client) signalRenewed() {
	select {
	case c.certRenewed <- struct{}{}:
	default:
	}
}

// confirmRenewedCert runs after a successful connection: a renewed certificate that has connected is the agent's now, and the old
// private key is deleted.
func (c *Client) confirmRenewedCert() {
	if !c.renew.isUnconfirmed() {
		return
	}
	credstore.Confirm(c.credPaths())
	c.renew.setUnconfirmed(false)
	log.Printf("ws: the renewed client certificate is active; the previous one was deleted")
}

// rollbackRenewedCert goes back to the previous pair after the gateway refused the renewed certificate. It returns whether it did.
func (c *Client) rollbackRenewedCert() bool {
	if !c.renew.isUnconfirmed() {
		return false
	}
	if err := credstore.Rollback(c.credPaths(), time.Now()); err != nil {
		log.Printf("ws: the renewed client certificate was refused and there is no previous one to go back to: %v", err)
		c.renew.setUnconfirmed(false)
		return false
	}
	c.renew.setUnconfirmed(false)
	c.renew.mu.Lock()
	c.renew.blockedUntil = time.Now().Add(renewRollbackPause)
	c.renew.mu.Unlock()
	if err := c.reloadCredentials(); err != nil {
		log.Printf("ws: went back to the previous client certificate but could not load it: %v", err)
		return false
	}
	log.Printf("ws: the gateway refused the renewed client certificate (it was probably never activated); went back to the previous one, will renew again later")
	return true
}

// certRenewalLoop renews the certificate when it is due. It runs for the life of the process.
func (c *Client) certRenewalLoop(ctx context.Context) {
	failures := 0
	for {
		wait := c.renewalWait(time.Now())
		if wait > 0 {
			if !sleepCtx(ctx, clampDuration(wait, 100*time.Millisecond, renewMaxSleep)) {
				return
			}
			continue
		}
		res := c.renewCertOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		var pause time.Duration
		switch res.kind {
		case renewDone:
			failures = 0
			continue
		case renewPermanent:
			failures = 0
			pause = res.retry
			log.Printf("ws: client certificate renewal: %s; trying again in %s", res.msg, pause.Round(time.Minute))
		default:
			failures++
			life := time.Hour
			if leaf, err := c.currentLeaf(); err == nil {
				life = leaf.NotAfter.Sub(leaf.NotBefore)
			}
			pause = renewRetryDelay(life, failures)
			log.Printf("ws: client certificate renewal failed (%s); trying again in %s", res.msg, pause.Round(time.Second))
		}
		if !sleepCtx(ctx, pause) {
			return
		}
		c.renew.mu.Lock()
		c.renew.blockedUntil = time.Time{}
		c.renew.mu.Unlock()
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (c *Client) currentLeaf() (*x509.Certificate, error) {
	pair, err := credstore.Load(c.credPaths(), time.Now())
	if err != nil {
		return nil, err
	}
	return pair.Leaf, nil
}

// renewalWait is how long until the next renewal attempt is allowed (zero or less = now). Pure apart from reading the certificate.
func (c *Client) renewalWait(now time.Time) time.Duration {
	if c.renew.isUnconfirmed() {
		return 15 * time.Second // wait for the first connection with the renewed certificate
	}
	if w := c.renew.blocked(now); w > 0 {
		return w
	}
	leaf, err := c.currentLeaf()
	if err != nil {
		c.renew.mu.Lock()
		quiet := now.Sub(c.renew.lastExpiryLog) < time.Hour
		if !quiet {
			c.renew.lastExpiryLog = now
		}
		c.renew.mu.Unlock()
		if !quiet {
			log.Printf("ws: client certificate renewal cannot run: %v", err)
		}
		return time.Minute
	}
	return renewDueAt(leaf, c.cfg.AgentID).Sub(now)
}

type renewKind int

const (
	renewDone renewKind = iota
	renewTransient
	renewPermanent
)

type renewResult struct {
	kind  renewKind
	msg   string
	retry time.Duration
}

type renewResponse struct {
	Cert       string `json:"cert"`
	NotAfter   string `json:"not_after"`
	Generation int    `json:"generation"`
	Error      string `json:"error"`
	Code       string `json:"code"`
}

// renewEndpoint is POST {gateway}/renew for the gateway URL of the config (https, or the ws scheme the config may carry).
func renewEndpoint(gateway string) string {
	g := strings.TrimRight(gateway, "/")
	switch {
	case strings.HasPrefix(g, "wss://"):
		g = "https://" + strings.TrimPrefix(g, "wss://")
	case strings.HasPrefix(g, "ws://"):
		g = "http://" + strings.TrimPrefix(g, "ws://")
	}
	return g + "/renew"
}

func (c *Client) renewHTTPClient(tlsCfg *tls.Config) *http.Client {
	return &http.Client{
		Timeout: renewRequestTimeout,
		Transport: &http.Transport{
			Proxy:             netproxy.ForRequest,
			TLSClientConfig:   tlsCfg,
			DisableKeepAlives: true, // the connection of a renewal must not outlive the certificate it used
		},
	}
}

// renewCertOnce does one renewal. It never returns an error: the outcome says whether to try again and when.
func (c *Client) renewCertOnce(ctx context.Context) renewResult {
	tlsCfg, err := c.buildTLSConfig()
	if err != nil {
		return renewResult{kind: renewTransient, msg: err.Error()}
	}
	key, err := credstore.NewKey()
	if err != nil {
		return renewResult{kind: renewTransient, msg: err.Error()}
	}
	host, _ := os.Hostname()
	csr, err := credstore.NewCSR(key, host)
	if err != nil {
		return renewResult{kind: renewTransient, msg: err.Error()}
	}
	body, _ := json.Marshal(map[string]string{"csr": csr, "hostname": host, "os": runtime.GOOS, "arch": runtime.GOARCH, "version": c.agentVersion})

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, renewEndpoint(c.cfg.GatewayURL), bytes.NewReader(body))
	if err != nil {
		return renewResult{kind: renewTransient, msg: err.Error()}
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.renewHTTPClient(tlsCfg).Do(req)
	if err != nil {
		return renewResult{kind: renewTransient, msg: netproxy.Scrub(err.Error())}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var out renewResponse
	_ = json.Unmarshal(raw, &out)

	if resp.StatusCode != http.StatusOK {
		return classifyRenewRefusal(resp.StatusCode, out)
	}
	if out.Cert == "" {
		return renewResult{kind: renewTransient, msg: "the gateway answered without a certificate"}
	}
	if _, err := credstore.Verify(out.Cert, key, c.cfg.AgentID, tlsCfg.RootCAs, time.Now()); err != nil {
		return renewResult{kind: renewTransient, msg: err.Error()}
	}
	if err := c.installRenewed(out.Cert, key); err != nil {
		return renewResult{kind: renewTransient, msg: err.Error()}
	}
	log.Printf("ws: renewed the client certificate (generation %d, valid until %s); reconnecting with it", out.Generation, out.NotAfter)
	c.signalRenewed()
	return renewResult{kind: renewDone}
}

// installRenewed puts the new pair in use and reloads everything that holds the old one. A reload that fails goes back at once.
func (c *Client) installRenewed(certPEM string, key *rsa.PrivateKey) error {
	keyPEM, err := credstore.EncodeKeyPEM(key)
	if err != nil {
		return err
	}
	if err := credstore.Install(c.credPaths(), certPEM, keyPEM); err != nil {
		return err
	}
	c.renew.setUnconfirmed(true)
	if err := c.reloadCredentials(); err != nil {
		_ = credstore.Rollback(c.credPaths(), time.Now())
		c.renew.setUnconfirmed(false)
		_ = c.reloadCredentials()
		return fmt.Errorf("the renewed certificate could not be loaded: %w", err)
	}
	return nil
}

// classifyRenewRefusal maps what the gateway answered to what the agent should do next.
func classifyRenewRefusal(status int, out renewResponse) renewResult {
	msg := fmt.Sprintf("the gateway answered %d", status)
	if out.Code != "" {
		msg += " " + out.Code
	}
	switch out.Code {
	case "REENROLL_REQUIRED":
		return renewResult{kind: renewPermanent, retry: renewPermanentRetry,
			msg: "this agent's identity is older than the renewal limit; enrol the agent again with a new token (sencai-agent enroll)"}
	case "AGENT_NOT_ACTIVE", "RENEWAL_DISABLED", "RENEWAL_UNSUPPORTED":
		return renewResult{kind: renewPermanent, retry: renewPermanentRetry, msg: msg}
	case "TOO_EARLY":
		return renewResult{kind: renewTransient, msg: msg + " (the gateway wants the certificate to be older)"}
	case "NOT_CURRENT", "CERT_SUPERSEDED":
		return renewResult{kind: renewPermanent, retry: time.Hour, msg: msg + " (another copy of this agent's certificate renewed first)"}
	}
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
		// A gateway that does not know /renew yet.
		return renewResult{kind: renewPermanent, retry: renewUnsupportedRetry, msg: "this gateway does not support certificate renewal yet"}
	}
	return renewResult{kind: renewTransient, msg: msg}
}
