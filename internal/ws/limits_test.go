package ws

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sencai/sencai-agent/internal/config"
)

// exec output must be bounded: the result is one frame that agent-gateway
// refuses above its read limit, and the agent must not buffer an unbounded
// stream in memory either.
func TestHandleExec_OutputIsCapped(t *testing.T) {
	if _, err := exec.LookPath("head"); err != nil {
		t.Skip("head not installed")
	}
	c, readNext := newTestClient(t, []string{"exec"})

	c.handleExec(context.Background(), serverMsg{
		Type:     "exec",
		Command:  "head -c 1000000 /dev/zero",
		ResultID: "r-big",
	})

	got := readNext(t)
	if got["status"] != "completed" {
		t.Fatalf("status = %v, want completed", got["status"])
	}
	stdout, _ := got["stdout"].(string)
	if len(stdout) > maxExecStreamBytes+200 {
		t.Fatalf("stdout is %d bytes, want at most %d plus a short marker", len(stdout), maxExecStreamBytes)
	}
	if !strings.Contains(stdout, "output truncated") {
		t.Fatal("a truncated result must say so")
	}
}

func TestHandleExec_SmallOutputIsUntouched(t *testing.T) {
	c, readNext := newTestClient(t, []string{"exec"})
	c.handleExec(context.Background(), serverMsg{Type: "exec", Command: "/bin/echo hi", ResultID: "r-small"})
	got := readNext(t)
	if stdout, _ := got["stdout"].(string); stdout != "hi\n" {
		t.Fatalf("stdout = %q, want \"hi\\n\" with no marker", stdout)
	}
}

// serverSending starts a loopback WS server that writes each given text frame
// to the connecting agent and then returns the agent-side conn.
func serverSending(t *testing.T, frames ...string) *websocket.Conn {
	t.Helper()
	upgrader := websocket.Upgrader{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for _, f := range frames {
			if err := conn.WriteMessage(websocket.TextMessage, []byte(f)); err != nil {
				return
			}
		}
		// Keep the connection open until the client goes away so the only
		// reason readLoop can stop is the limit (or the test's ctx).
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func TestReadLoop_OversizedServerMessageEndsTheSession(t *testing.T) {
	huge := `{"type":"unknown_filler","pad":"` + strings.Repeat("A", maxServerMessageBytes) + `"}`
	conn := serverSending(t, `{"type":"unknown_small"}`, huge)

	c := &Client{cfg: &config.Config{AgentID: "a1"}, conn: conn}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	err := c.readLoop(ctx, conn)
	if !errors.Is(err, websocket.ErrReadLimit) {
		t.Fatalf("readLoop = %v, want websocket.ErrReadLimit — an oversized frame must end the session, not be buffered", err)
	}
}

func TestReadLoop_MessagesBelowTheLimitAreStillRead(t *testing.T) {
	// 1 MiB of padding is far above any real frame and still well below the limit.
	big := `{"type":"unknown_filler","pad":"` + strings.Repeat("A", 1<<20) + `"}`
	conn := serverSending(t, big, `{"type":"unknown_small"}`)

	c := &Client{cfg: &config.Config{AgentID: "a1"}, conn: conn}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Let the loop read both frames, then close the connection to end it.
	time.AfterFunc(700*time.Millisecond, func() { _ = conn.Close() })

	err := c.readLoop(ctx, conn)
	if errors.Is(err, websocket.ErrReadLimit) {
		t.Fatalf("a 1 MiB frame hit the %d-byte limit", maxServerMessageBytes)
	}
	if err == nil {
		t.Fatal("readLoop returned nil after the connection was closed")
	}
}
