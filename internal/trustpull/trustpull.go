// Package trustpull lets an agent fetch the trust update of the fleet (the frame fleet-trust builds,
// signed by the offline trust roots) from a place that is NOT the gateway, once an hour.
//
// Why: the gateway is the one party that delivers every signed command, so a compromised gateway could simply
// never deliver a rotation or a revocation of a command key. The frame is signed by the roots, so where it comes
// from decides nothing about its trustworthiness (the same verifier as for a frame from the gateway checks it);
// what the second channel buys is that withholding it takes more than the gateway. The default source is the
// release mirror the updater already uses, <mirror>/trust/trust-update.json.
//
// Limits that keep a compromised mirror from being more than a withholding party:
//   - only a frame whose payload says kind=trust_update is handed to the verifier: a signed COMMAND found there
//     is never processed (it would burn its replay slot without being executed);
//   - https only, no redirect to anything else, a hard size cap, a timeout;
//   - the verifier's own rules stay in force (two roots, epoch only goes up, stale or repeated frames refused).
package trustpull

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

const (
	// DefaultInterval is how often the agent asks.
	DefaultInterval = time.Hour
	// MaxBody is the largest answer read; the verifier refuses a frame above 192 KiB anyway.
	MaxBody = 192 * 1024
	// DefaultPath is where the frame lives under the release mirror.
	DefaultPath = "/trust/trust-update.json"
	// DefaultGatewayCAPath is where the gateway_ca frame (VULN-61) lives under the release mirror.
	DefaultGatewayCAPath = "/trust/gateway-ca.json"
	// Off in the configuration switches the pull off.
	Off = "off"
)

// Puller fetches and applies. Process is the verifier (fleetsig.Verifier.Process); OnAccepted is called after a
// frame was accepted and committed (to report the new state).
type Puller struct {
	// Kind is the payload kind this puller accepts (default trust_update); a frame of another kind found at the address is never
	// handed to the verifier. Name is how the log lines call it.
	Kind       string
	Name       string
	URL        string
	Interval   time.Duration
	Client     *http.Client
	Process    func(raw []byte) fleetsig.Result
	OnAccepted func(fleetsig.Result)
	Logf       func(format string, args ...any)

	lastSum  [32]byte
	haveLast bool
	failures int
}

// URLFor returns the URL to pull from: the configured one, the default under mirrorBase when none is configured,
// or "" when the pull is switched off or the address is not an https URL (reason says why).
func URLFor(configured, mirrorBase string) (u, reason string) {
	return URLForPath(configured, mirrorBase, DefaultPath)
}

// URLForPath is URLFor for a frame that lives at path under the release mirror.
func URLForPath(configured, mirrorBase, path string) (u, reason string) {
	c := strings.TrimSpace(configured)
	if strings.EqualFold(c, Off) {
		return "", "switched off in the configuration"
	}
	if c == "" {
		c = strings.TrimRight(mirrorBase, "/") + path
	}
	p, err := url.Parse(c)
	if err != nil || p.Scheme != "https" || p.Host == "" || p.User != nil {
		return "", "the address is not an https URL"
	}
	return c, ""
}

func (p *Puller) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
		return
	}
	log.Printf(format, args...)
}

func (p *Puller) client() *http.Client {
	if p.Client != nil {
		return p.Client
	}
	return &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: checkRedirect,
	}
}

// checkRedirect follows at most three redirects and only to https.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if req.URL.Scheme != "https" || len(via) > 3 {
		return errors.New("redirect refused")
	}
	return nil
}

// Run pulls until ctx ends: first after a random delay of up to a tenth of the interval (a fleet that restarts
// together does not ask together), then every interval with up to 10 % jitter. A failure is logged (the first, then
// every sixth) and never ends the loop.
func (p *Puller) Run(ctx context.Context) {
	iv := p.Interval
	if iv <= 0 {
		iv = DefaultInterval
	}
	wait := time.Duration(rand.Int63n(int64(iv/10) + 1))
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		p.Once(ctx)
		wait = iv + time.Duration(rand.Int63n(int64(iv/10)+1))
	}
}

// Once makes one attempt.
func (p *Puller) Once(ctx context.Context) {
	body, status, err := p.fetch(ctx)
	switch {
	case err != nil:
		p.fail("fetch failed: %v", err)
		return
	case status == http.StatusNotFound:
		p.recovered()
		return // nothing published: normal
	case status != http.StatusOK:
		p.fail("the source answered HTTP %d", status)
		return
	}
	p.recovered()
	sum := sha256.Sum256(body)
	if p.haveLast && sum == p.lastSum {
		return // the very frame we already looked at
	}
	if err := requireKind(body, p.kind()); err != nil {
		p.fail("the file is not a %s: %v", p.kind(), err)
		return
	}
	res := p.Process(body)
	p.lastSum, p.haveLast = sum, true
	if res.Accepted {
		p.logf("trustpull: accepted a %s from the independent source (applied=%v)", p.kind(), res.Applied)
		if p.OnAccepted != nil {
			p.OnAccepted(res)
		}
		return
	}
	// The verifier has logged why (a repeated or stale epoch is the common, harmless case).
	p.logf("trustpull: the verifier did not accept the file: %s", res.String())
}

func (p *Puller) fetch(ctx context.Context) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-cache")
	resp, err := p.client().Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, resp.StatusCode, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return nil, 0, err
	}
	if len(body) > MaxBody {
		return nil, 0, fmt.Errorf("the answer is larger than %d bytes", MaxBody)
	}
	return body, resp.StatusCode, nil
}

func (p *Puller) fail(format string, args ...any) {
	p.failures++
	if p.failures == 1 || p.failures%6 == 0 {
		p.logf("trustpull: "+format+" (failure %d; the gateway channel is unaffected)", append(args, p.failures)...)
	}
}

func (p *Puller) recovered() {
	if p.failures > 0 {
		p.logf("trustpull: the independent source answers again after %d failure(s)", p.failures)
		p.failures = 0
	}
}

// requireTrustUpdate checks, before the verifier sees the file, that the signed payload is a trust update. The
// verifier would also accept a signed command; this channel must never carry one.
func requireTrustUpdate(raw []byte) error { return requireKind(raw, fleetsig.KindTrustUpdate) }

func (p *Puller) kind() string {
	if p.Kind != "" {
		return p.Kind
	}
	return fleetsig.KindTrustUpdate
}

// requireKind is requireTrustUpdate for any single accepted kind.
func requireKind(raw []byte, want string) error {
	var frame struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(raw, &frame); err != nil || frame.Payload == "" {
		return errors.New("not a signed frame")
	}
	payload, err := base64.RawURLEncoding.DecodeString(frame.Payload)
	if err != nil {
		return errors.New("the payload is not base64url")
	}
	var head struct {
		Kind string `json:"kind"`
	}
	if err := json.Unmarshal(payload, &head); err != nil {
		return errors.New("the payload is not JSON")
	}
	if head.Kind != want {
		return fmt.Errorf("kind %q", head.Kind)
	}
	return nil
}
