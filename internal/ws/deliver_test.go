package ws

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	stdlog "log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sencai/sencai-agent/internal/cis"
	"github.com/sencai/sencai-agent/internal/config"
	"github.com/sencai/sencai-agent/internal/inventory"
	"github.com/sencai/sencai-agent/internal/patch"
	"github.com/sencai/sencai-agent/internal/spool"
)

// gateway is a plain (no TLS) fake agent-gateway that records every frame it reads.
type gateway struct {
	srv *httptest.Server

	mu     sync.Mutex
	frames []map[string]any
	conns  map[*websocket.Conn]struct{}
	opened int
	peers  []string // common name of the client certificate of each connection (TLS only)
}

func newGateway(t *testing.T) *gateway { return startGateway(t, nil) }

// startGateway runs the fake gateway; with a tls.Config it serves TLS (and, if the
// config asks for client certificates, records who connected).
func startGateway(t *testing.T, tlsCfg *tls.Config) *gateway {
	t.Helper()
	g := &gateway{conns: map[*websocket.Conn]struct{}{}}
	up := websocket.Upgrader{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		g.mu.Lock()
		g.conns[conn] = struct{}{}
		g.opened++
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			g.peers = append(g.peers, r.TLS.PeerCertificates[0].Subject.CommonName)
		}
		g.mu.Unlock()
		defer func() {
			g.mu.Lock()
			delete(g.conns, conn)
			g.mu.Unlock()
			_ = conn.Close()
		}()
		for {
			_, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			var m map[string]any
			if json.Unmarshal(data, &m) != nil {
				continue
			}
			g.mu.Lock()
			g.frames = append(g.frames, m)
			g.mu.Unlock()
		}
	}))
	srv.Config.ErrorLog = stdlog.New(io.Discard, "", 0) // handshake failures are expected in some tests
	if tlsCfg != nil {
		srv.TLS = tlsCfg
		srv.StartTLS()
	} else {
		srv.Start()
	}
	g.srv = srv
	t.Cleanup(g.srv.Close)
	return g
}

func (g *gateway) wsURL() string { return "ws" + strings.TrimPrefix(g.srv.URL, "http") }

// kick closes every connection from the server side.
func (g *gateway) kick() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for c := range g.conns {
		_ = c.Close()
	}
}

func (g *gateway) peerNames() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.peers...)
}

func (g *gateway) connections() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.opened
}

// results returns the "error" marker of every frame of the given type, in arrival order.
func (g *gateway) results(typ string) []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []string
	for _, f := range g.frames {
		if f["type"] == typ {
			s, _ := f["error"].(string)
			out = append(out, s)
		}
	}
	return out
}

// order returns the types of the scan-result frames in arrival order.
func (g *gateway) order() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []string
	for _, f := range g.frames {
		switch f["type"] {
		case "inventory_result", "patch_scan_result", "cis_scan_result":
			out = append(out, f["type"].(string))
		}
	}
	return out
}

func (g *gateway) waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

const allScanCaps = "inventory:scan,patch_management:scan,cis:scan"

// newSpoolClient is a Client with a real spool in a private temporary directory, no
// connection yet, and the three scan capabilities.
func newSpoolClient(t *testing.T, caps ...string) *Client {
	t.Helper()
	if len(caps) == 0 {
		caps = strings.Split(allScanCaps, ",")
	}
	base := t.TempDir()
	if err := os.Chmod(base, 0o700); err != nil {
		t.Fatal(err)
	}
	return &Client{
		cfg:              &config.Config{AgentID: "agent-1", Capabilities: caps},
		spool:            spool.New(filepath.Join(base, spool.DirName), nil),
		restartRequested: make(chan struct{}, 1),
		statusKick:       make(chan struct{}, 1),
	}
}

// session runs c.runOnce against the gateway until the returned stop is called or
// the connection ends; done receives runOnce's result.
func session(t *testing.T, c *Client, g *gateway) (stop func(), done <-chan error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan error, 1)
	go func() { ch <- c.runOnce(ctx, &websocket.Dialer{HandshakeTimeout: 5 * time.Second}, g.wsURL()) }()
	t.Cleanup(cancel)
	return cancel, ch
}

func spooled(t *testing.T, c *Client) []spool.Kind {
	t.Helper()
	k, err := c.spool.Pending()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func invResult(marker string) inventory.ScanResult { return inventory.ScanResult{Error: marker} }

// A result produced with no connection is delivered after the next connect, exactly
// once, and it is the newest one; a later reconnect does not send it again.
func TestResultProducedOfflineIsDeliveredOnceAfterConnect(t *testing.T) {
	c := newSpoolClient(t)
	g := newGateway(t)

	c.SendInventoryResult(invResult("first"))
	c.SendInventoryResult(invResult("second"))
	if got := spooled(t, c); len(got) != 1 || got[0] != spool.KindInventory {
		t.Fatalf("spool holds %v, want exactly the inventory result", got)
	}

	stop, done := session(t, c, g)
	g.waitFor(t, "the spooled inventory result", func() bool { return len(g.results("inventory_result")) >= 1 })
	if got := g.results("inventory_result"); len(got) != 1 || got[0] != "second" {
		t.Fatalf("gateway received %v, want exactly [second] (newest only, once)", got)
	}
	if got := spooled(t, c); len(got) != 0 {
		t.Errorf("spool still holds %v after delivery", got)
	}

	// The connection drops; the agent reconnects. The result must not come again.
	g.kick()
	if err := <-done; err == nil {
		t.Fatal("runOnce returned nil after the server dropped the connection")
	}
	stop()
	stop2, done2 := session(t, c, g)
	defer stop2()
	g.waitFor(t, "the second connection", func() bool { return g.connections() >= 2 })
	time.Sleep(400 * time.Millisecond) // let a (wrong) second delivery show up
	if got := g.results("inventory_result"); len(got) != 1 {
		t.Errorf("after reconnecting the gateway holds %v, want still exactly one", got)
	}
	select {
	case err := <-done2:
		t.Fatalf("second session ended: %v", err)
	default:
	}
}

// Results of different kinds are resent oldest first.
func TestReconnectResendsInTheOrderTheResultsWereStored(t *testing.T) {
	c := newSpoolClient(t)
	g := newGateway(t)

	c.SendCISScanResult(cis.ScanResult{Error: "c"})
	c.SendInventoryResult(invResult("i"))
	c.SendPatchScanResult(patch.ScanResult{Error: "p"})
	base := time.Now().Add(-time.Hour)
	for i, k := range []spool.Kind{spool.KindPatchScan, spool.KindCISScan, spool.KindInventory} {
		at := base.Add(time.Duration(i) * time.Minute)
		if err := os.Chtimes(filepath.Join(c.spool.Dir(), string(k)+".json"), at, at); err != nil {
			t.Fatal(err)
		}
	}

	session(t, c, g)
	g.waitFor(t, "all three results", func() bool { return len(g.order()) >= 3 })
	want := []string{"patch_scan_result", "cis_scan_result", "inventory_result"}
	if got := g.order(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("resent in order %v, want %v (oldest stored first)", got, want)
	}
	if got := spooled(t, c); len(got) != 0 {
		t.Errorf("spool still holds %v", got)
	}
}

// With a connection, a result goes straight out and a stale spooled one of the same
// kind is dropped so it can never be sent after the newer one.
func TestLiveSendDropsTheOlderSpooledResult(t *testing.T) {
	c := newSpoolClient(t)
	g := newGateway(t)

	c.SendInventoryResult(invResult("stale")) // offline: spooled
	conn, _, err := websocket.DefaultDialer.Dial(g.wsURL(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	c.mu.Lock()
	c.conn = conn
	c.mu.Unlock()

	c.SendInventoryResult(invResult("fresh"))
	g.waitFor(t, "the live result", func() bool { return len(g.results("inventory_result")) >= 1 })
	if got := spooled(t, c); len(got) != 0 {
		t.Errorf("the stale spooled result was not dropped: %v", got)
	}
	c.flushSpool(context.Background())
	time.Sleep(100 * time.Millisecond)
	if got := g.results("inventory_result"); fmt.Sprint(got) != "[fresh]" {
		t.Errorf("gateway received %v, want only [fresh]", got)
	}
}

// A write that fails on a connection the agent still believes in is spooled, not lost.
func TestWriteErrorOnAConnectionIsSpooled(t *testing.T) {
	c := newSpoolClient(t)
	g := newGateway(t)
	conn, _, err := websocket.DefaultDialer.Dial(g.wsURL(), nil)
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.conn = conn
	c.mu.Unlock()
	_ = conn.Close() // the connection is gone but c.conn still points at it

	c.SendPatchScanResult(patch.ScanResult{Error: "lost-link"})
	if got := spooled(t, c); len(got) != 1 || got[0] != spool.KindPatchScan {
		t.Fatalf("spool holds %v, want the patch scan result", got)
	}
}

func TestSpooledResultIsNotUploadedWithoutTheCapability(t *testing.T) {
	c := newSpoolClient(t)
	g := newGateway(t)
	c.SendInventoryResult(invResult("granted-then-revoked"))
	c.SendCISScanResult(cis.ScanResult{Error: "still-granted"})
	c.cfg.Capabilities = []string{"cis:scan"} // inventory:scan revoked while offline

	session(t, c, g)
	g.waitFor(t, "the cis result", func() bool { return len(g.results("cis_scan_result")) >= 1 })
	time.Sleep(200 * time.Millisecond)
	if got := g.results("inventory_result"); len(got) != 0 {
		t.Errorf("a result was uploaded without its capability: %v", got)
	}
	if got := spooled(t, c); len(got) != 0 {
		t.Errorf("the unusable result must be discarded, spool holds %v", got)
	}
}

func TestSpooledResultOfAnotherAgentIdIsDiscarded(t *testing.T) {
	c := newSpoolClient(t)
	g := newGateway(t)
	c.SendInventoryResult(invResult("before-reenrollment"))
	c.cfg.AgentID = "agent-2" // the agent was enrolled anew; the spool belongs to agent-1

	session(t, c, g)
	g.waitFor(t, "the first connection", func() bool { return g.connections() >= 1 })
	time.Sleep(300 * time.Millisecond)
	if got := g.results("inventory_result"); len(got) != 0 {
		t.Errorf("a result of another agent id was uploaded: %v", got)
	}
	if got := spooled(t, c); len(got) != 0 {
		t.Errorf("it must be discarded, spool holds %v", got)
	}
}

func TestResultOverTheGatewayFrameLimitIsNeitherSentNorKept(t *testing.T) {
	c := newSpoolClient(t)
	// The inventory is brought within the limit before it gets here
	// (EncodeInventoryResult); patch and CIS results are not shaped that way.
	c.SendPatchScanResult(patch.ScanResult{Error: strings.Repeat("x", maxResultFrameBytes+1)})
	c.SendCISScanResult(cis.ScanResult{Error: strings.Repeat("x", maxResultFrameBytes+1)})
	if got := spooled(t, c); len(got) != 0 {
		t.Errorf("an oversize result was spooled: %v (the gateway would drop the connection on every resend)", got)
	}
}

// What the inventory encoder hands over fits the frame limit, so the spool never
// holds an inventory the gateway would refuse.
func TestSpooledInventoryIsWithinTheGatewayLimit(t *testing.T) {
	c := newSpoolClient(t)
	big := inventory.ScanResult{}
	for i := 0; i < 60000; i++ {
		big.Packages = append(big.Packages, inventory.Package{Name: fmt.Sprintf("pkg-%d", i), Version: "1.0-1"})
	}
	c.SendInventoryResult(big)
	data, ok, err := c.spool.Get(spool.KindInventory)
	if err != nil || !ok {
		t.Fatalf("the inventory was not kept: ok %v err %v", ok, err)
	}
	if len(data) > maxResultFrameBytes {
		t.Errorf("spooled inventory is %d bytes, over the %d byte gateway limit", len(data), maxResultFrameBytes)
	}
}

// A corrupt, linked or foreign file in the spool never crashes the agent, never
// blocks the other kinds and never ends the session.
func TestUnusableSpoolFilesDoNotHurtTheSession(t *testing.T) {
	c := newSpoolClient(t)
	g := newGateway(t)
	c.SendCISScanResult(cis.ScanResult{Error: "good"})
	dir := c.spool.Dir()
	if err := os.WriteFile(filepath.Join(dir, "inventory_result.json"), []byte(`{"type":"inventory_result","packages":[`), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(filepath.Dir(dir), "outside.json")
	if err := os.WriteFile(outside, []byte(`{"type":"patch_scan_result","agent_id":"agent-1","error":"through-a-link"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "patch_scan_result.json")); err != nil {
		t.Fatal(err)
	}

	_, done := session(t, c, g)
	g.waitFor(t, "the good result", func() bool { return len(g.results("cis_scan_result")) >= 1 })
	time.Sleep(300 * time.Millisecond)
	if got := g.results("inventory_result"); len(got) != 0 {
		t.Errorf("corrupt file was sent: %v", got)
	}
	if got := g.results("patch_scan_result"); len(got) != 0 {
		t.Errorf("a symlinked file was sent: %v", got)
	}
	select {
	case err := <-done:
		t.Fatalf("the session ended because of an unusable spool file: %v", err)
	default:
	}
	if _, err := os.Stat(outside); err != nil {
		t.Errorf("the symlink target must be untouched: %v", err)
	}
}

// An unsafe spool directory (here: a symlink) is refused: nothing is read from it,
// nothing is written through it, and live delivery still works.
func TestUnsafeSpoolDirectoryIsRefusedButLiveSendingWorks(t *testing.T) {
	c := newSpoolClient(t)
	g := newGateway(t)
	elsewhere := filepath.Join(filepath.Dir(c.spool.Dir()), "elsewhere")
	if err := os.Mkdir(elsewhere, 0o700); err != nil {
		t.Fatal(err)
	}
	planted := `{"type":"inventory_result","agent_id":"agent-1","error":"planted"}`
	if err := os.WriteFile(filepath.Join(elsewhere, "inventory_result.json"), []byte(planted), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, c.spool.Dir()); err != nil {
		t.Fatal(err)
	}

	c.SendCISScanResult(cis.ScanResult{Error: "offline-into-unsafe-dir"}) // cannot be kept
	entries, _ := os.ReadDir(elsewhere)
	if len(entries) != 1 {
		t.Errorf("something was written through the symlink: %v", entries)
	}

	session(t, c, g)
	g.waitFor(t, "the connection", func() bool { return g.connections() >= 1 })
	time.Sleep(300 * time.Millisecond)
	if got := g.results("inventory_result"); len(got) != 0 {
		t.Errorf("a file behind a symlinked spool directory was sent: %v", got)
	}
	// Live sending is not affected.
	c.SendPatchScanResult(patch.ScanResult{Error: "live"})
	g.waitFor(t, "the live result", func() bool { return len(g.results("patch_scan_result")) >= 1 })
}

// A client without a spool (as built by older tests) behaves as before: offline
// results are dropped without a panic.
func TestClientWithoutSpoolDropsOfflineResults(t *testing.T) {
	c := &Client{cfg: &config.Config{AgentID: "a", Capabilities: []string{"inventory:scan"}}}
	c.SendInventoryResult(invResult("nobody listens"))
	c.flushSpool(context.Background())
}

// The scan goroutines of cmd/start run on their own tickers, so a scan can finish
// at any instant of a reconnect. Producers send an increasing sequence per kind
// while the gateway keeps dropping the connection: whatever reaches the gateway
// must arrive at most once per sequence number and in increasing order per kind,
// and once the link is stable the newest result must arrive. Run with -race.
func TestResultsFinishingDuringReconnectsAreNeverDuplicatedOrReordered(t *testing.T) {
	c := newSpoolClient(t)
	g := newGateway(t)

	ctx, cancel := context.WithCancel(context.Background())
	var sessions sync.WaitGroup
	sessions.Add(1)
	go func() {
		defer sessions.Done()
		for ctx.Err() == nil {
			_ = c.runOnce(ctx, &websocket.Dialer{HandshakeTimeout: 5 * time.Second}, g.wsURL())
			time.Sleep(3 * time.Millisecond)
		}
	}()
	defer func() { cancel(); sessions.Wait() }()

	const n = 60
	send := map[string]func(int){
		"inventory_result":  func(i int) { c.SendInventoryResult(invResult(strconv.Itoa(i))) },
		"patch_scan_result": func(i int) { c.SendPatchScanResult(patch.ScanResult{Error: strconv.Itoa(i)}) },
		"cis_scan_result":   func(i int) { c.SendCISScanResult(cis.ScanResult{Error: strconv.Itoa(i)}) },
	}

	stopKick := make(chan struct{})
	var kicker sync.WaitGroup
	kicker.Add(1)
	go func() {
		defer kicker.Done()
		for {
			select {
			case <-stopKick:
				return
			case <-time.After(25 * time.Millisecond):
				g.kick()
			}
		}
	}()

	var producers sync.WaitGroup
	for _, fn := range send {
		producers.Add(1)
		go func() {
			defer producers.Done()
			for i := 1; i < n; i++ {
				fn(i)
				time.Sleep(2 * time.Millisecond)
			}
		}()
	}
	producers.Wait()
	close(stopKick)
	kicker.Wait()

	// Make the link stable: one last drop, then wait for the connection that
	// follows it (nothing drops it any more). A frame written to a connection the
	// gateway has already closed would count as delivered and be lost, which is the
	// no-acknowledgement limit and not what this test is about.
	before := g.connections()
	g.kick()
	g.waitFor(t, "a stable connection", func() bool {
		if g.connections() <= before {
			return false
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.conn != nil
	})
	// The final result of each kind goes out live.
	for _, fn := range send {
		fn(n)
	}
	for typ := range send {
		g.waitFor(t, "the final "+typ, func() bool {
			got := g.results(typ)
			return len(got) > 0 && got[len(got)-1] == strconv.Itoa(n)
		})
	}

	for typ := range send {
		last := 0
		for _, s := range g.results(typ) {
			v, err := strconv.Atoi(s)
			if err != nil {
				t.Fatalf("%s: unexpected marker %q", typ, s)
			}
			if v <= last {
				t.Errorf("%s: sequence %d arrived after %d (duplicate or reordered)", typ, v, last)
			}
			last = v
		}
	}
	if left := spooled(t, c); len(left) != 0 {
		t.Errorf("spool still holds %v with a stable connection", left)
	}
	// The test is only meaningful if the link really flapped while results were produced.
	if got := g.connections(); got < 4 {
		t.Errorf("only %d connections were made, the reconnect path was barely exercised", got)
	}
	t.Logf("connections=%d inventory=%d patch=%d cis=%d (of %d produced each)", g.connections(),
		len(g.results("inventory_result")), len(g.results("patch_scan_result")), len(g.results("cis_scan_result")), n)
}

// The spool lives in the state directory next to config.yaml, which is the directory
// revoke removes: a revoked agent leaves no scan results behind.
func TestSpoolSitsNextToTheConfigAndInsideTheDirectoryRevokeRemoves(t *testing.T) {
	dir := t.TempDir()
	c := NewAt(&config.Config{AgentID: "a"}, "test", filepath.Join(dir, "config.yaml"))
	if got, want := c.spool.Dir(), filepath.Join(dir, "spool"); got != want {
		t.Errorf("spool dir = %s, want %s", got, want)
	}
	if got, want := spoolPath(config.DefaultConfigPath), filepath.Join(config.DataDir(), spool.DirName); got != want {
		t.Errorf("production spool dir = %s, want %s (inside DataDir, which revoke removes)", got, want)
	}
}
