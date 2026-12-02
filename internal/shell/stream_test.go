//go:build linux

package shell_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sencai/sencai-agent/internal/shell"
	"github.com/sencai/sencai-agent/internal/shell/shelltest"
)

// gatewayStub is a gateway that only accepts the data connection and hands the server end to the test; the
// frames are then exchanged over a real WebSocket, as on the wire.
type gatewayStub struct {
	srv      *httptest.Server
	conns    chan shell.Conn
	protocol string // what the stub negotiates ("" = nothing)
}

func newGatewayStub(t *testing.T, protocol string) *gatewayStub {
	g := &gatewayStub{conns: make(chan shell.Conn, 8), protocol: protocol}
	up := websocket.Upgrader{Subprotocols: nil}
	if protocol != "" {
		up.Subprotocols = []string{protocol}
	}
	g.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		g.conns <- shell.NewWSConn(c)
	}))
	t.Cleanup(g.srv.Close)
	return g
}

func (g *gatewayStub) url() string { return "ws" + strings.TrimPrefix(g.srv.URL, "http") + "/shell/x" }

func TestDialStreamNegotiatesTheSubprotocolAndLimitsFrames(t *testing.T) {
	g := newGatewayStub(t, shell.Subprotocol)
	c, err := shell.DialStream(context.Background(), websocket.DefaultDialer, g.url())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	srv := <-g.conns
	defer srv.Close()
	if err := c.Write([]byte{shell.FrameSealed, 1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	if f, err := srv.Read(time.Now().Add(2 * time.Second)); err != nil || len(f) != 4 {
		t.Fatalf("%v %v", f, err)
	}
	// a frame above the limit cannot be written, and one that arrives is cut by the read limit
	if err := c.Write(make([]byte, shell.MaxOuterFrame+1)); err == nil {
		t.Fatal("an oversized frame was written")
	}
	if err := srv.Write(make([]byte, shell.MaxOuterFrame)); err != nil {
		t.Fatal(err)
	}
	if f, err := c.Read(time.Now().Add(2 * time.Second)); err != nil || len(f) != shell.MaxOuterFrame {
		t.Fatalf("a frame of exactly the limit: %d %v", len(f), err)
	}
}

func TestDialStreamRefusesAGatewayThatDoesNotSpeakTheProtocol(t *testing.T) {
	g := newGatewayStub(t, "")
	if c, err := shell.DialStream(context.Background(), websocket.DefaultDialer, g.url()); err == nil {
		c.Close()
		t.Fatal("a connection without the sub-protocol was accepted")
	}
	if _, err := shell.DialStream(context.Background(), nil, g.url()); err == nil {
		t.Fatal("nil dialer")
	}
}

func TestATextMessageIsNotAFrame(t *testing.T) {
	g := newGatewayStub(t, shell.Subprotocol)
	c, err := shell.DialStream(context.Background(), websocket.DefaultDialer, g.url())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// the server end is a raw websocket here: write a text message
	srv := <-g.conns
	defer srv.Close()
	// shell.Conn has no text write: use a second stub connection with the raw conn
	g2 := make(chan *websocket.Conn, 1)
	s2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up := websocket.Upgrader{Subprotocols: []string{shell.Subprotocol}}
		wc, err := up.Upgrade(w, r, nil)
		if err == nil {
			g2 <- wc
		}
	}))
	defer s2.Close()
	c2, err := shell.DialStream(context.Background(), websocket.DefaultDialer, "ws"+strings.TrimPrefix(s2.URL, "http"))
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	raw := <-g2
	defer raw.Close()
	_ = raw.WriteMessage(websocket.TextMessage, []byte("hello"))
	if _, err := c2.Read(time.Now().Add(2 * time.Second)); err != shell.ErrNotBinary {
		t.Fatalf("%v", err)
	}
}

// wsEnv is an env whose data connection is a real WebSocket to a stub gateway.
func newWSEnv(t *testing.T) (*env, *gatewayStub) {
	g := newGatewayStub(t, shell.Subprotocol)
	e := newEnv(t, func(c *shell.Config) {
		c.Dial = func(ctx context.Context, sid string) (shell.Conn, error) {
			return shell.DialStream(ctx, websocket.DefaultDialer, g.url())
		}
	})
	return e, g
}

func (e *env) openWS(g *gatewayStub) *shelltest.Relay {
	e.t.Helper()
	sid := fmt.Sprintf("ckwebsocket%013d", e.nextID.Add(1))
	r := shelltest.NewRelay(e.t, agentID, sid)
	e.m.Open(shell.OpenRequest{SID: sid, RelayPub: r.Pub(), Email: testMail, Sub: testSub, Cols: 80, Rows: 24, MaxS: 3600, IdleS: 600})
	select {
	case c := <-g.conns:
		if err := r.ReadHello(c, &testKey(e.t).PublicKey, 5*time.Second); err != nil {
			e.t.Fatalf("hello: %v\n%s", err, e.logs.String())
		}
	case <-time.After(5 * time.Second):
		e.t.Fatalf("the agent never dialled\n%s", e.logs.String())
	}
	return r
}

func TestOverARealWebSocketASessionRuns(t *testing.T) {
	e, g := newWSEnv(t)
	r := e.openWS(g)
	r.Ack()
	r.ExpectReady(5 * time.Second)
	r.SendData("echo over-the-wire\n")
	r.ReadUntil("over-the-wire", 5*time.Second)
	c, _ := shell.EncodeClose(shell.CodeNormal, "bye")
	r.Send(c)
	e.waitIdle()
}

func TestOverARealWebSocketAForgedAckEndsTheConnection(t *testing.T) {
	e, g := newWSEnv(t)
	r := e.openWS(g)
	r.AckForged()
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err := r.Conn.Read(time.Now().Add(200 * time.Millisecond))
		if err != nil && !strings.Contains(err.Error(), "timeout") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the connection stayed open after a forged HELLO_ACK")
		}
	}
	if e.spawn.n.Load() != 0 {
		t.Fatal("a shell ran")
	}
	e.waitIdle()
}

func TestOverARealWebSocketASequenceGapEndsTheSession(t *testing.T) {
	e, g := newWSEnv(t)
	r := e.openWS(g)
	r.Ack()
	r.ExpectReady(5 * time.Second)
	_, _ = r.R2A.Seal([]byte{byte(shell.MsgPing), 0, 0, 0, 0, 0, 0, 0, 0})
	r.SendData("echo never\n")
	if code, _ := r.ExpectClose(5 * time.Second); code != shell.CodeProtocolError {
		t.Fatalf("code %d", code)
	}
	if strings.Contains(r.Output.String(), "never") {
		t.Fatal("input after a gap was executed")
	}
	e.waitIdle()
}

func TestOverARealWebSocketAFrameOfTheWrongTypeEndsTheSession(t *testing.T) {
	e, g := newWSEnv(t)
	r := e.openWS(g)
	r.Ack()
	r.ExpectReady(5 * time.Second)
	_ = r.Conn.Write([]byte{shell.FrameGWPeer, 1, 2, 3}) // a relay frame type the agent never receives
	if code, _ := r.ExpectClose(5 * time.Second); code != shell.CodeProtocolError {
		t.Fatalf("code %d", code)
	}
	e.waitIdle()
}

// The end of a session the agent caused is named, in clear, in the WebSocket close frame, so the gateway can pass the name on to the
// ledger. Only the registry name travels (no text of the host), and a plain Close says nothing.
func TestCloseFrameCarriesTheRegistryNameOfTheCode(t *testing.T) {
	for _, c := range []struct {
		code uint16
		want string
	}{
		{shell.CodeNormal, "normal"}, {shell.CodeIdle, "idle"}, {shell.CodeMaxDuration, "max_duration"},
		{shell.CodeAdmin, "admin"}, {shell.CodeCapabilityRevoked, "capability_revoked"}, {shell.CodeConsentWithdrawn, "consent_withdrawn"},
		{shell.CodeAgentRevoked, "agent_revoked"}, {shell.CodeAgentUpdating, "agent_updating"}, {shell.CodeSpawnFailed, "spawn_failed"},
	} {
		g := newGatewayStub(t, shell.Subprotocol)
		c0, err := shell.DialStream(context.Background(), websocket.DefaultDialer, g.url())
		if err != nil {
			t.Fatal(err)
		}
		srv := <-g.conns
		cc, ok := c0.(shell.CodeCloser)
		if !ok {
			t.Fatal("the WebSocket connection cannot close with a code")
		}
		_ = cc.CloseWithCode(c.code)
		_, err = srv.Read(time.Now().Add(2 * time.Second))
		var ce *websocket.CloseError
		if !errors.As(err, &ce) || ce.Code != websocket.CloseNormalClosure || ce.Text != c.want {
			t.Fatalf("code %d: close error %v, want 1000 %q", c.code, err, c.want)
		}
		srv.Close()
	}
	g := newGatewayStub(t, shell.Subprotocol)
	c0, _ := shell.DialStream(context.Background(), websocket.DefaultDialer, g.url())
	srv := <-g.conns
	_ = c0.Close()
	_, err := srv.Read(time.Now().Add(2 * time.Second))
	var ce *websocket.CloseError
	if !errors.As(err, &ce) || ce.Text != "" {
		t.Fatalf("a plain close must carry no reason: %v", err)
	}
	srv.Close()
}
