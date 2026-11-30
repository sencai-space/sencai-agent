// Package shelltest is the other end of the interactive terminal for tests: an in-memory data connection and a
// relay (the role of ssh-proxy-service) that speaks AGENT-SHELL-PROTOCOL.md with the same pure functions the agent
// uses. It is imported only by *_test.go files; nothing in the agent depends on it.
package shelltest

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rsa"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/shell"
)

// timeoutErr is what MemConn.Read returns at its deadline; it satisfies net.Error like a socket's error.
type timeoutErr struct{}

func (timeoutErr) Error() string   { return "memconn: read timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

// MemConn is one end of an in-memory data connection. Closing either end closes both.
type MemConn struct {
	in     chan []byte
	out    chan []byte
	closed chan struct{}
	once   *sync.Once
}

// MemPair returns the agent's end and the relay's end of a connection.
func MemPair() (*MemConn, *MemConn) {
	a2b, b2a := make(chan []byte, 256), make(chan []byte, 256)
	closed, once := make(chan struct{}), &sync.Once{}
	return &MemConn{in: b2a, out: a2b, closed: closed, once: once}, &MemConn{in: a2b, out: b2a, closed: closed, once: once}
}

// Read implements shell.Conn.
func (c *MemConn) Read(deadline time.Time) ([]byte, error) {
	// Frames that were written before the close are still delivered, like data in a socket buffer.
	select {
	case f := <-c.in:
		return f, nil
	default:
	}
	var timeout <-chan time.Time
	if !deadline.IsZero() {
		t := time.NewTimer(time.Until(deadline))
		defer t.Stop()
		timeout = t.C
	}
	select {
	case f := <-c.in:
		return f, nil
	case <-c.closed:
		select {
		case f := <-c.in:
			return f, nil
		default:
		}
		return nil, io.EOF
	case <-timeout:
		return nil, timeoutErr{}
	}
}

// Write implements shell.Conn.
func (c *MemConn) Write(frame []byte) error {
	select {
	case <-c.closed:
		return errors.New("memconn: closed")
	default:
	}
	select {
	case c.out <- append([]byte(nil), frame...):
		return nil
	case <-c.closed:
		return errors.New("memconn: closed")
	}
}

// Close implements shell.Conn.
func (c *MemConn) Close() error { c.once.Do(func() { close(c.closed) }); return nil }

// Relay is the relay side of one session.
type Relay struct {
	T       *testing.T
	AgentID string
	SID     string

	priv *ecdh.PrivateKey
	Conn shell.Conn

	R2A   *shell.Sealer // frames the relay sends
	A2R   *shell.Opener // frames the relay receives
	Hello shell.Hello

	// Output is every byte of DATA received so far.
	Output bytes.Buffer
	// AutoWindow returns credit as DATA arrives (default true); a flow control test turns it off.
	AutoWindow bool
	consumed   int
}

// NewRelay makes the relay of a session with a fresh X25519 key.
func NewRelay(t *testing.T, agentID, sid string) *Relay {
	t.Helper()
	priv, err := shell.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return &Relay{T: t, AgentID: agentID, SID: sid, priv: priv, AutoWindow: true}
}

// Pub is the relay_pub of the signed shell_open.
func (r *Relay) Pub() []byte { return r.priv.PublicKey().Bytes() }

// ReadHello reads and verifies the HELLO_AGENT (the proof against certPub, the timestamp) and derives the keys. It
// does not answer.
func (r *Relay) ReadHello(conn shell.Conn, certPub *rsa.PublicKey, wait time.Duration) error {
	r.Conn = conn
	f, err := conn.Read(time.Now().Add(wait))
	if err != nil {
		return err
	}
	h, err := shell.ParseHello(f)
	if err != nil {
		return err
	}
	if h.SID != r.SID {
		return errors.New("hello for another session")
	}
	if !shell.ProofTimestampOK(time.Now().Unix(), h.ProofTS) {
		return errors.New("proof timestamp out of range")
	}
	if err := shell.VerifyProof(certPub, r.AgentID, r.SID, h.ProofTS, r.Pub(), h.AgentPub, h.Proof); err != nil {
		return err
	}
	shared, err := shell.SharedSecret(r.priv, h.AgentPub)
	if err != nil {
		return err
	}
	keys, err := shell.DeriveKeys(shared, r.Pub(), h.AgentPub, r.AgentID, r.SID)
	if err != nil {
		return err
	}
	r.Hello = h
	r.R2A = shell.NewSealer(keys.R2A, shell.DirR2A, r.SID)
	r.A2R = shell.NewOpener(keys.A2R, shell.DirA2R, r.SID)
	return nil
}

// Ack sends the HELLO_ACK.
func (r *Relay) Ack() {
	r.T.Helper()
	th := shell.TranscriptHash(r.AgentID, r.SID, r.Hello.ProofTS, r.Pub(), r.Hello.AgentPub, r.Hello.Proof)
	r.Send(shell.EncodeHelloAck(th))
}

// AckForged sends a HELLO_ACK that confirms something else, sealed with the right keys.
func (r *Relay) AckForged() {
	r.T.Helper()
	th := shell.TranscriptHash(r.AgentID, r.SID, r.Hello.ProofTS+1, r.Pub(), r.Hello.AgentPub, r.Hello.Proof)
	r.Send(shell.EncodeHelloAck(th))
}

// Send seals and writes one inner message.
func (r *Relay) Send(plain []byte) {
	r.T.Helper()
	f, err := r.R2A.Seal(plain)
	if err != nil {
		r.T.Fatal(err)
	}
	if err := r.Conn.Write(f); err != nil {
		r.T.Logf("relay write: %v", err)
	}
}

// SendData sends terminal input.
func (r *Relay) SendData(s string) {
	r.T.Helper()
	p, err := shell.EncodeData([]byte(s))
	if err != nil {
		r.T.Fatal(err)
	}
	r.Send(p)
}

// Next reads one inner message from the agent.
func (r *Relay) Next(wait time.Duration) (shell.Inner, error) {
	f, err := r.Conn.Read(time.Now().Add(wait))
	if err != nil {
		return shell.Inner{}, err
	}
	p, err := r.A2R.Open(f)
	if err != nil {
		return shell.Inner{}, err
	}
	in, err := shell.ParseInner(p)
	if err != nil {
		return in, err
	}
	if in.Type == shell.MsgData {
		r.Output.Write(in.Data)
		if r.AutoWindow {
			r.consumed += len(in.Data)
			if r.consumed >= shell.WindowStep {
				w, _ := shell.EncodeWindow(uint32(r.consumed))
				r.consumed = 0
				r.Send(w)
			}
		}
	}
	return in, nil
}

// ExpectReady reads the READY and returns the local account the agent started the shell as.
func (r *Relay) ExpectReady(wait time.Duration) string {
	r.T.Helper()
	in, err := r.Next(wait)
	if err != nil || in.Type != shell.MsgReady {
		r.T.Fatalf("expected READY, got %+v err=%v", in, err)
	}
	return in.LocalUser
}

// ExpectClose reads until a CLOSE arrives (collecting DATA) and returns its code and reason.
func (r *Relay) ExpectClose(wait time.Duration) (uint16, string) {
	r.T.Helper()
	deadline := time.Now().Add(wait)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			r.T.Fatalf("no CLOSE within %s; output so far: %q", wait, r.Output.String())
		}
		in, err := r.Next(left)
		if err != nil {
			r.T.Fatalf("expected CLOSE, got error %v; output so far: %q", err, r.Output.String())
		}
		if in.Type == shell.MsgClose {
			return in.Code, in.Reason
		}
	}
}

// ReadUntil collects output until it contains want.
func (r *Relay) ReadUntil(want string, wait time.Duration) {
	r.T.Helper()
	deadline := time.Now().Add(wait)
	for !bytes.Contains(r.Output.Bytes(), []byte(want)) {
		left := time.Until(deadline)
		if left <= 0 {
			r.T.Fatalf("output never contained %q; got %q", want, r.Output.String())
		}
		in, err := r.Next(left)
		if err != nil {
			r.T.Fatalf("waiting for %q: %v (output %q)", want, err, r.Output.String())
		}
		if in.Type == shell.MsgClose {
			r.T.Fatalf("closed (%d %s) while waiting for %q (output %q)", in.Code, in.Reason, want, r.Output.String())
		}
	}
}
