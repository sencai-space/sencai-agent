package shell

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// Subprotocol is negotiated on both legs; a connection that does not negotiate it is closed
// (AGENT-SHELL-PROTOCOL.md section 4).
const Subprotocol = "sencai.agent-shell.v1"

const writeWait = 10 * time.Second

// Conn is the data connection to the gateway: one binary WebSocket message is one outer frame. The
// Session never sees a socket, so its tests can use a pair of pipes.
type Conn interface {
	// Read returns the next outer frame; it fails when none arrives before deadline (zero = none).
	Read(deadline time.Time) ([]byte, error)
	Write(frame []byte) error
	Close() error
}

// ErrNotBinary is a text message on the data connection (a violation).
var ErrNotBinary = errors.New("shell: text message on the data connection")

// wsConn is the gorilla implementation. Writes are serialised; the caller reads from one goroutine.
type wsConn struct {
	c  *websocket.Conn
	mu sync.Mutex
}

// DialStream opens wss://<gateway>/shell/<sid> with the dialer of the control connection (the same
// client certificate, the same pinned gateway CA, the same proxy) and the sub-protocol of this
// protocol. The dialer is copied, not changed.
func DialStream(ctx context.Context, d *websocket.Dialer, url string) (Conn, error) {
	if d == nil {
		return nil, errors.New("shell: no dialer")
	}
	dd := *d
	dd.Subprotocols = []string{Subprotocol}
	c, resp, err := dd.DialContext(ctx, url, http.Header{})
	if err != nil {
		if resp != nil {
			return nil, fmt.Errorf("dial data connection: %s", resp.Status)
		}
		return nil, fmt.Errorf("dial data connection: %w", err)
	}
	if c.Subprotocol() != Subprotocol {
		_ = c.Close()
		return nil, errors.New("shell: the gateway did not negotiate " + Subprotocol)
	}
	return NewWSConn(c), nil
}

// NewWSConn wraps an established WebSocket (used by DialStream and by tests of the gateway side).
func NewWSConn(c *websocket.Conn) Conn {
	c.SetReadLimit(MaxOuterFrame)
	return &wsConn{c: c}
}

func (w *wsConn) Read(deadline time.Time) ([]byte, error) {
	if err := w.c.SetReadDeadline(deadline); err != nil {
		return nil, err
	}
	typ, b, err := w.c.ReadMessage()
	if err != nil {
		return nil, err
	}
	if typ != websocket.BinaryMessage {
		return nil, ErrNotBinary
	}
	return b, nil
}

func (w *wsConn) Write(frame []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(frame) > MaxOuterFrame {
		return ErrTooLarge
	}
	if err := w.c.SetWriteDeadline(time.Now().Add(writeWait)); err != nil {
		return err
	}
	return w.c.WriteMessage(websocket.BinaryMessage, frame)
}

func (w *wsConn) Close() error {
	// A writer stuck on a full socket must not hold up the close: the close frame is a courtesy.
	if w.mu.TryLock() {
		_ = w.c.SetWriteDeadline(time.Now().Add(time.Second))
		_ = w.c.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
		w.mu.Unlock()
	}
	return w.c.Close()
}

// CodeCloser is a Conn that can say, in the WebSocket close frame, which registry code ended the session.
type CodeCloser interface {
	CloseWithCode(code uint16) error
}

// closeConn closes the data connection. The agent's end of the session (idle, maximum, a shell that exited, an order from the
// platform) is already sealed inside the stream as CLOSE, which only the relay can read. The name of the code is also put in the
// WebSocket close frame, in clear: the gateway, which relays bytes it cannot read, takes it to the platform's ledger so the list of
// sessions can say "idle" or "the shell exited" instead of "the gateway". It is the same classification the gateway already sees
// as the moment and the side that closed; it carries no terminal data, no person, no account and no text of the host, only one of
// the closed names of the registry. The gateway treats it as advisory (an unauthenticated hint), exactly like GW_CLOSE.
func closeConn(c Conn, code uint16) {
	if cc, ok := c.(CodeCloser); ok && code != 0 {
		_ = cc.CloseWithCode(code)
		return
	}
	_ = c.Close()
}

// CloseWithCode sends the close frame with the registry name of code as its reason, then closes.
func (w *wsConn) CloseWithCode(code uint16) error {
	if w.mu.TryLock() {
		_ = w.c.SetWriteDeadline(time.Now().Add(time.Second))
		_ = w.c.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, CloseFrameReason(code)))
		w.mu.Unlock()
	}
	return w.c.Close()
}

// CloseFrameReason is the reason text of the WebSocket close frame for a registry code: the name, lower case with underscores,
// "unknown" for a code outside the registry. The gateway accepts only such a token.
func CloseFrameReason(code uint16) string { return CodeName(code) }
