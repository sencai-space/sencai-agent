package shell

import (
	"context"
	"crypto"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// PolicySource gives the current snapshot of shell.yaml. *PolicyLoader is the production one.
type PolicySource interface{ Load() Snapshot }

// Timers are the limits of section 11. Tests shorten them.
type Timers struct {
	Connect time.Duration // dial the data connection after the envelope was accepted (30 s)
	Ack     time.Duration // HELLO_ACK after HELLO_AGENT (15 s)
	Silence time.Duration // no sealed frame from the relay ends the session (60 s)
	Recheck time.Duration // policy and capability look while a session runs (60 s)
	Tick    time.Duration // idle, maximum, kill marker (1 s)
	Flush   time.Duration // wait for the last output after the shell exited (2 s)
	Close   time.Duration // wait for the CLOSE to be written (3 s)
	Hangup  time.Duration // after the start, a hang-up of the pty while the unit lives is login(1) reopening the terminal, not the end (5 s)
}

func (t Timers) withDefaults() Timers {
	d := func(v *time.Duration, def time.Duration) {
		if *v <= 0 {
			*v = def
		}
	}
	d(&t.Connect, 30*time.Second)
	d(&t.Ack, 15*time.Second)
	d(&t.Silence, 60*time.Second)
	d(&t.Recheck, 60*time.Second)
	d(&t.Tick, time.Second)
	d(&t.Flush, 2*time.Second)
	d(&t.Close, 3*time.Second)
	d(&t.Hangup, 5*time.Second)
	return t
}

// Config wires a Manager to its surroundings.
type Config struct {
	AgentID string
	Policy  PolicySource
	Users   UserLookup           // nil = HostUserLookup
	ShellOK func(string) bool    // nil = HostLoginShellOK
	Spawner Spawner              // required
	OpenPTY func() (*PTY, error) // nil = OpenPTY
	// Dial opens the data connection of a session (stream.go DialStream with the gateway URL).
	Dial func(ctx context.Context, sid string) (Conn, error)
	// Signer returns the RSA key of the agent's mTLS certificate (nil when it cannot sign proofs).
	Signer func() crypto.Signer
	// CapabilityGranted says whether the capability "shell" is in force now.
	CapabilityGranted func() bool
	// OnChange is called when a session starts or ends (the agent reports its policy state soon after).
	OnChange func()
	Records  Records
	Timers   Timers
	Now      func() time.Time
	Logf     func(format string, args ...any)
}

// OpenRequest is a verified shell_open.
type OpenRequest struct {
	SID        string
	RelayPub   []byte
	Email      string
	Sub        string // the envelope's by.sub: the person's Keycloak subject
	Cols, Rows uint16
	MaxS       int64
	IdleS      int64
}

// maxRefusals bounds the refusal dials that run at the same time: a refusal is an answer to a signed
// command, but it opens a connection, so a flood of commands must not become a flood of connections.
const maxRefusals = 4

// Manager runs the sessions of this agent.
type Manager struct {
	cfg Config
	tm  Timers

	mu       sync.Mutex
	sessions map[string]*session
	refusals int
	closed   bool
}

// NewManager builds a Manager. It touches nothing until a command arrives.
func NewManager(cfg Config) *Manager {
	if cfg.Users == nil {
		cfg.Users = HostUserLookup
	}
	if cfg.ShellOK == nil {
		cfg.ShellOK = HostLoginShellOK
	}
	if cfg.OpenPTY == nil {
		cfg.OpenPTY = OpenPTY
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logf == nil {
		cfg.Logf = log.Printf
	}
	if cfg.CapabilityGranted == nil {
		cfg.CapabilityGranted = func() bool { return false }
	}
	return &Manager{cfg: cfg, tm: cfg.Timers.withDefaults(), sessions: map[string]*session{}}
}

// Recover clears the files of a previous agent process.
func (m *Manager) Recover() { m.cfg.Records.Clear() }

// Active is the number of running sessions.
func (m *Manager) Active() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}

// PolicyStatus is the informative state of the local policy and of the sessions (command_status).
// It is never used to authorise anything.
func (m *Manager) PolicyStatus() Status {
	return m.cfg.Policy.Load().Summary(m.Active())
}

func (m *Manager) changed() {
	if m.cfg.OnChange != nil {
		m.cfg.OnChange()
	}
}

// clipLog limits a value that comes from outside for the journal.
func clipLog(s string, n int) string {
	if len(s) > n {
		s = s[:n]
	}
	return s
}

// Open handles a verified shell_open: the checks of the handler (section 3.3) run here, in this order:
// the capability, the local policy, the account, the session limit. It returns at once; the session runs in
// its own goroutines. A refusal is not an error of the caller: the person learns it through the data
// connection (section 10.2).
func (m *Manager) Open(req OpenRequest) {
	snap := m.cfg.Policy.Load()
	code, user := m.admit(req, snap)
	by := fmt.Sprintf("by=%q email=%q", clipLog(req.Sub, 64), clipLog(req.Email, 100))
	if code == 0 {
		s, c := m.reserve(req, user, snap.Policy)
		code = c
		if s != nil {
			// What the host's journal shows of who is behind the session (the account's own wtmp line comes from PAM).
			m.cfg.Logf("shell open sid=%q %s user=%q", req.SID, by, user.Name)
			m.changed()
			go m.run(s)
			return
		}
	}
	m.cfg.Logf("shell refused sid=%q %s code=%d (%s)", req.SID, by, code, CodeName(code))
	m.mu.Lock()
	if m.closed || m.refusals >= maxRefusals {
		m.mu.Unlock()
		return
	}
	m.refusals++
	m.mu.Unlock()
	go m.refuse(req, code)
}

// admit applies the checks that do not need the session limit. It returns 0 and the account when the
// session may start.
func (m *Manager) admit(req OpenRequest, snap Snapshot) (uint16, UserInfo) {
	if !m.cfg.CapabilityGranted() {
		return CodeCapabilityMissing, UserInfo{}
	}
	if !snap.Usable() {
		return CodeShellDisabledOpen, UserInfo{}
	}
	account, err := snap.Policy.Resolve(req.Email, req.Sub)
	if err != nil {
		return CodeUserNotMappedOpen, UserInfo{}
	}
	u, err := m.cfg.Users(account)
	if err != nil || u.Name != account || !m.cfg.ShellOK(u.Shell) {
		return CodeUserMissing, UserInfo{}
	}
	if u.UID == 0 && !snap.Policy.AllowRoot {
		return CodeRootNotAllowed, UserInfo{}
	}
	return 0, u
}

// reserve takes a session slot under the lock, so two commands cannot both pass the limit.
func (m *Manager) reserve(req OpenRequest, u UserInfo, pol Policy) (*session, uint16) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, CodeAgentShutdown
	}
	if _, dup := m.sessions[req.SID]; dup || len(m.sessions) >= pol.MaxSessions {
		return nil, CodeTooManySessions
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &session{
		m: m, req: req, user: u, ctx: ctx, cancel: cancel,
		maxS:  time.Duration(minI64(req.MaxS, int64(pol.MaxSessionSeconds))) * time.Second,
		idleS: time.Duration(minI64(req.IdleS, int64(pol.IdleSeconds))) * time.Second,
		done:  make(chan struct{}), outDone: make(chan struct{}),
		credit: NewCredit(), inq: newQueue(),
	}
	m.sessions[req.SID] = s
	return s, 0
}

func minI64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

// Close ends the session sid (or every session when sid is "*") with a close code.
func (m *Manager) Close(sid string, code uint16) {
	m.mu.Lock()
	var hit []*session
	for id, s := range m.sessions {
		if sid == "*" || id == sid {
			hit = append(hit, s)
		}
	}
	m.mu.Unlock()
	for _, s := range hit {
		s.finish(code, CodeName(code))
	}
}

// CloseAll ends every session and waits until they are gone or the time is out. Sessions that start
// after it are refused when stop is true (the agent is shutting down).
func (m *Manager) CloseAll(code uint16, wait time.Duration, stop bool) {
	m.mu.Lock()
	if stop {
		m.closed = true
	}
	var all []*session
	for _, s := range m.sessions {
		all = append(all, s)
	}
	m.mu.Unlock()
	for _, s := range all {
		s.finish(code, CodeName(code))
	}
	deadline := time.After(wait)
	for _, s := range all {
		select {
		case <-s.done:
		case <-deadline:
			return
		}
	}
}

func (m *Manager) remove(s *session) {
	m.mu.Lock()
	delete(m.sessions, s.req.SID)
	m.mu.Unlock()
	m.changed()
}

// ---- the link: the sealed stream ----------------------------------------------------------------

var (
	errGatewayClose = errors.New("shell: the gateway closed the data connection")
	errNoSigner     = errors.New("shell: the agent has no RSA key that can sign the proof")
)

type link struct {
	conn   Conn
	seal   *Sealer
	open   *Opener
	mu     sync.Mutex // seal and write in one step: the sequence number is the order on the wire
	broken atomic.Bool
}

func (l *link) send(plain []byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := l.seal.Seal(plain)
	if err != nil {
		return err
	}
	if err := l.conn.Write(f); err != nil {
		l.broken.Store(true)
		return err
	}
	return nil
}

func (l *link) sendClose(code uint16, reason string) error {
	p, err := EncodeClose(code, reason)
	if err != nil {
		p, _ = EncodeClose(code, "")
	}
	return l.send(p)
}

// recv reads one sealed message. Only one goroutine calls it.
func (l *link) recv(deadline time.Time) (Inner, error) {
	f, err := l.conn.Read(deadline)
	if err != nil {
		return Inner{}, err
	}
	if len(f) == 0 {
		return Inner{}, ErrBadMessage
	}
	switch f[0] {
	case FrameGWClose:
		return Inner{}, errGatewayClose
	case FrameSealed:
		p, err := l.open.Open(f)
		if err != nil {
			return Inner{}, err
		}
		return ParseInner(p)
	}
	return Inner{}, ErrBadType
}

// handshake runs sections 4.2 steps 2 to 5 on the agent side: keys, dial, HELLO_AGENT with the proof, and
// the verified HELLO_ACK. It starts nothing on the host.
func (m *Manager) handshake(ctx context.Context, req OpenRequest) (*link, error) {
	if m.cfg.Signer == nil {
		return nil, errNoSigner
	}
	signer := m.cfg.Signer()
	if signer == nil {
		return nil, errNoSigner
	}
	priv, err := GenerateKeyPair()
	if err != nil {
		return nil, err
	}
	agentPub := priv.PublicKey().Bytes()
	shared, err := SharedSecret(priv, req.RelayPub)
	if err != nil {
		return nil, err
	}
	keys, err := DeriveKeys(shared, req.RelayPub, agentPub, m.cfg.AgentID, req.SID)
	if err != nil {
		return nil, err
	}
	ts := m.cfg.Now().Unix()
	proof, err := SignProof(signer, m.cfg.AgentID, req.SID, ts, req.RelayPub, agentPub)
	if err != nil {
		return nil, err
	}
	hello, err := EncodeHello(Hello{SID: req.SID, AgentPub: agentPub, ProofTS: ts, Proof: proof})
	if err != nil {
		return nil, err
	}
	dctx, cancel := context.WithTimeout(ctx, m.tm.Connect)
	conn, err := m.cfg.Dial(dctx, req.SID)
	cancel()
	if err != nil {
		return nil, err
	}
	// A close of the session while we wait for the answer must not wait for the answer's deadline.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	l := &link{conn: conn, seal: NewSealer(keys.A2R, DirA2R, req.SID), open: NewOpener(keys.R2A, DirR2A, req.SID)}
	fail := func(err error) (*link, error) { stop(); _ = conn.Close(); return nil, err }
	if err := conn.Write(hello); err != nil {
		return fail(err)
	}
	in, err := l.recv(m.cfg.Now().Add(m.tm.Ack))
	if err != nil {
		return fail(fmt.Errorf("waiting for HELLO_ACK: %w", err))
	}
	want := TranscriptHash(m.cfg.AgentID, req.SID, ts, req.RelayPub, agentPub, proof)
	if in.Type != MsgHelloAck || subtle.ConstantTimeCompare(in.Transcript[:], want[:]) != 1 {
		return fail(errors.New("the HELLO_ACK does not confirm this session"))
	}
	if !stop() {
		// The session was closed while we verified: the connection is gone already.
		return nil, context.Canceled
	}
	return l, nil
}

// refuse answers a signed open that the host's policy refused: dial, prove, receive HELLO_ACK, send a
// sealed CLOSE with the code and no READY (section 10.2). No pty is started.
func (m *Manager) refuse(req OpenRequest, code uint16) {
	defer func() { m.mu.Lock(); m.refusals--; m.mu.Unlock() }()
	ctx, cancel := context.WithTimeout(context.Background(), m.tm.Connect+m.tm.Ack+m.tm.Close)
	defer cancel()
	l, err := m.handshake(ctx, req)
	if err != nil {
		m.cfg.Logf("shell sid=%q: refusal %d could not be delivered: %v", req.SID, code, err)
		return
	}
	_ = l.sendClose(code, CodeName(code))
	closeConn(l.conn, code)
}

// ---- a session -----------------------------------------------------------------------------------

type session struct {
	m    *Manager
	req  OpenRequest
	user UserInfo

	maxS, idleS time.Duration // atomically replaced by the policy recheck
	limitMu     sync.Mutex

	ctx     context.Context
	cancel  context.CancelFunc
	endOnce sync.Once
	code    uint16
	reason  string
	done    chan struct{} // closed when the teardown is complete
	outDone chan struct{} // closed when the output pump ended

	link *link
	pty  *PTY
	proc Proc
	wg   sync.WaitGroup

	credit *Credit
	win    Window
	inq    *queue

	started  time.Time
	lastAct  atomic.Int64
	bytesIn  atomic.Int64 // to the shell
	bytesOut atomic.Int64 // from the shell
}

func (s *session) limits() (time.Duration, time.Duration) {
	s.limitMu.Lock()
	defer s.limitMu.Unlock()
	return s.maxS, s.idleS
}

// finish records the first cause of the end and wakes everything. Later calls change nothing.
func (s *session) finish(code uint16, reason string) {
	s.endOnce.Do(func() {
		s.code, s.reason = code, reason
		s.cancel()
	})
}

func (s *session) touch() { s.lastAct.Store(s.m.cfg.Now().UnixNano()) }

func (m *Manager) run(s *session) {
	defer close(s.done)
	defer m.remove(s)
	s.started = m.cfg.Now()
	s.touch()
	l, err := m.handshake(s.ctx, s.req)
	if err != nil {
		if s.ctx.Err() == nil {
			m.cfg.Logf("shell sid=%q: no session: %v", s.req.SID, err)
		}
		s.finish(CodeNormal, "no_session")
		return
	}
	s.link = l
	// From here on the peer is verified. Only now does anything run on the host.
	if err := s.startShell(); err != nil {
		m.cfg.Logf("shell sid=%q: the shell could not be started: %v", s.req.SID, err)
		s.finish(CodeSpawnFailed, CodeName(CodeSpawnFailed))
	} else if ready, err := EncodeReady(s.user.Name); err != nil || s.link.send(ready) != nil {
		s.finish(CodeProtocolError, CodeName(CodeProtocolError))
	} else {
		s.wg.Add(4)
		go func() { defer s.wg.Done(); s.outLoop() }()
		go func() { defer s.wg.Done(); s.inLoop() }()
		go func() { defer s.wg.Done(); s.writeLoop() }()
		go func() { defer s.wg.Done(); s.monitor() }()
		go s.watchProc()
	}
	<-s.ctx.Done()
	s.teardown()
}

func (s *session) startShell() error {
	p, err := s.m.cfg.OpenPTY()
	if err != nil {
		return err
	}
	s.pty = p
	_ = p.SetSize(s.req.Cols, s.req.Rows)
	maxS, _ := s.limits()
	proc, err := s.m.cfg.Spawner.Start(s.ctx, SpawnRequest{SID: s.req.SID, User: s.user, PTY: p, MaxSeconds: int64(maxS / time.Second)})
	// The shell has its own descriptor of the slave now; ours must go, or the master would never see the hang-up.
	_ = p.Slave.Close()
	if err != nil {
		p.Close()
		s.pty = nil
		return err
	}
	s.proc = proc
	rec := Record{SID: s.req.SID, Mode: "setsid", User: s.user.Name, By: clipLog(s.req.Sub, 64), Email: clipLog(s.req.Email, 254),
		StartedAt: s.started.UTC(), MaxUntil: s.started.Add(s.maxS).UTC()}
	if mm, ok := s.m.cfg.Spawner.(interface{ Mode() string }); ok {
		rec.Mode = mm.Mode()
	}
	if rec.Mode == ModeSystemd {
		rec.Unit = UnitName(s.req.SID) + ".service"
	}
	if err := s.m.cfg.Records.Write(rec); err != nil {
		s.m.cfg.Logf("shell sid=%q: the session record could not be written: %v", s.req.SID, err)
	}
	return nil
}

// teardown sends the CLOSE, closes the connection and ends everything the shell started.
func (s *session) teardown() {
	code, reason := s.code, s.reason
	if s.link != nil {
		if !s.link.broken.Load() && code != 0 {
			ch := make(chan struct{})
			go func() { _ = s.link.sendClose(code, reason); close(ch) }()
			select {
			case <-ch:
			case <-time.After(s.m.tm.Close):
			}
		}
		closeConn(s.link.conn, code)
	}
	s.credit.Close()
	s.inq.Close()
	if s.proc != nil {
		s.proc.Stop()
	}
	if s.pty != nil {
		s.pty.Close()
	}
	s.wg.Wait()
	s.m.cfg.Records.Remove(s.req.SID)
	s.m.cfg.Logf("shell close sid=%q user=%q code=%d reason=%q seconds=%d bytes_in=%d bytes_out=%d",
		s.req.SID, s.user.Name, code, clipLog(reason, 64), int(s.m.cfg.Now().Sub(s.started)/time.Second), s.bytesIn.Load(), s.bytesOut.Load())
}

// outLoop pumps the terminal output to the relay. At zero credit it does not read the pty, so the
// program blocks on its own write (back pressure).
func (s *session) outLoop() {
	defer close(s.outDone)
	buf := make([]byte, MaxDataPayload)
	for {
		n, err := s.pty.Master.Read(buf)
		for off := 0; off < n; {
			g, cerr := s.credit.Take(n - off)
			if cerr != nil {
				return
			}
			p, perr := EncodeData(buf[off : off+g])
			if perr != nil || s.link.send(p) != nil {
				s.link.broken.Store(true)
				s.finish(CodeNormal, "transport_closed")
				return
			}
			s.bytesOut.Add(int64(g))
			s.touch()
			off += g
		}
		if err != nil {
			if s.startupHangup(err) {
				time.Sleep(20 * time.Millisecond)
				continue
			}
			if s.ctx.Err() == nil {
				s.finish(CodeNormal, s.exitReason())
			}
			return
		}
	}
}

// exitReason is the reason text of a shell that ended on its own.
func (s *session) exitReason() string {
	if s.proc != nil {
		select {
		case <-s.proc.Done():
		case <-time.After(500 * time.Millisecond):
		}
		if e := s.proc.Exit(); e != "" {
			return e
		}
	}
	return "exit"
}

// watchProc notices that the shell and its whole tree are gone even when the pty is still held open by a
// background process.
func (s *session) watchProc() {
	select {
	case <-s.proc.Done():
	case <-s.ctx.Done():
		return
	}
	select {
	case <-s.outDone: // the output was flushed; outLoop has finished the session
	case <-time.After(s.m.tm.Flush):
	case <-s.ctx.Done():
		return
	}
	s.finish(CodeNormal, s.exitReason())
}

// inLoop reads what the relay sends.
func (s *session) inLoop() {
	for {
		in, err := s.link.recv(s.m.cfg.Now().Add(s.m.tm.Silence))
		if err != nil {
			if s.ctx.Err() != nil {
				return
			}
			var ne net.Error
			switch {
			case errors.As(err, &ne) && ne.Timeout():
				s.link.broken.Store(true)
				s.finish(CodeNormal, "silence")
			case errors.Is(err, errGatewayClose), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), isClosedErr(err):
				s.link.broken.Store(true)
				s.finish(CodeNormal, "transport_closed")
			default:
				// A bad tag, a gap in the sequence, a text message, a frame that is not allowed: the stream lost its integrity.
				s.m.cfg.Logf("shell sid=%q: protocol violation: %v", s.req.SID, err)
				s.finish(CodeProtocolError, CodeName(CodeProtocolError))
			}
			return
		}
		if !s.handle(in) {
			return
		}
	}
}

func isClosedErr(err error) bool {
	s := err.Error()
	return strings.Contains(s, "close ") || strings.Contains(s, "use of closed") || strings.Contains(s, "connection reset") || strings.Contains(s, "broken pipe")
}

// handle processes one inner message; it returns false when the session ends.
func (s *session) handle(in Inner) bool {
	violation := func(why string) bool {
		s.m.cfg.Logf("shell sid=%q: protocol violation: %s", s.req.SID, why)
		s.finish(CodeProtocolError, CodeName(CodeProtocolError))
		return false
	}
	switch in.Type {
	case MsgData:
		if !s.win.Received(len(in.Data)) {
			return violation("more data than credit")
		}
		s.touch()
		s.bytesIn.Add(int64(len(in.Data)))
		s.inq.Push(in.Data)
	case MsgResize:
		if s.pty != nil {
			_ = s.pty.SetSize(in.Cols, in.Rows)
		}
	case MsgWindow:
		if err := s.credit.Add(int(in.Credit)); err != nil {
			return violation("window above the limit")
		}
	case MsgPing:
		_ = s.link.send(EncodePong(in.Nonce))
	case MsgPong:
		// nothing is waiting for a pong: the agent never pings
	case MsgClose:
		s.link.broken.Store(true) // the peer closed: answering is not needed
		s.finish(CodeNormal, "closed_by_relay")
		return false
	default: // HELLO_ACK and READY are valid only at their place at the start; the agent sends READY
		return violation("message out of place")
	}
	return true
}

// writeLoop hands the relay's input to the terminal and returns credit.
func (s *session) writeLoop() {
	for {
		b, ok := s.inq.Pop()
		if !ok {
			return
		}
		if _, err := s.pty.Master.Write(b); err != nil {
			return // the shell is gone; the output side ends the session
		}
		if g := s.win.Consumed(len(b)); g > 0 {
			if w, err := EncodeWindow(uint32(g)); err == nil {
				_ = s.link.send(w)
			}
		}
	}
}

// monitor enforces the idle and absolute limits, the operator's kill marker and, every Recheck, the
// local policy and the capability.
func (s *session) monitor() {
	t := time.NewTicker(s.m.tm.Tick)
	defer t.Stop()
	lastCheck := s.m.cfg.Now()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
		}
		now := s.m.cfg.Now()
		maxS, idleS := s.limits()
		if now.Sub(s.started) >= maxS {
			s.finish(CodeMaxDuration, CodeName(CodeMaxDuration))
			return
		}
		if now.Sub(time.Unix(0, s.lastAct.Load())) >= idleS {
			s.finish(CodeIdle, CodeName(CodeIdle))
			return
		}
		if s.m.cfg.Records.Killed(s.req.SID) {
			s.finish(CodeAdmin, CodeName(CodeAdmin))
			return
		}
		if now.Sub(lastCheck) >= s.m.tm.Recheck {
			lastCheck = now
			if code := s.recheck(); code != 0 {
				s.finish(code, CodeName(code))
				return
			}
		}
	}
}

// recheck looks at the capability and the policy again. A session whose permission went away ends.
func (s *session) recheck() uint16 {
	m := s.m
	if !m.cfg.CapabilityGranted() {
		return CodeCapabilityRevoked
	}
	snap := m.cfg.Policy.Load()
	if !snap.Usable() {
		return CodePolicyDisabled
	}
	acct, err := snap.Policy.Resolve(s.req.Email, s.req.Sub)
	if err != nil || acct != s.user.Name {
		return CodePolicyDisabled
	}
	u, err := m.cfg.Users(acct)
	if err != nil || u.UID != s.user.UID {
		return CodePolicyDisabled
	}
	if u.UID == 0 && !snap.Policy.AllowRoot {
		return CodePolicyDisabled
	}
	s.limitMu.Lock()
	s.maxS = time.Duration(minI64(s.req.MaxS, int64(snap.Policy.MaxSessionSeconds))) * time.Second
	s.idleS = time.Duration(minI64(s.req.IdleS, int64(snap.Policy.IdleSeconds))) * time.Second
	s.limitMu.Unlock()
	return 0
}

// ---- the input queue --------------------------------------------------------------------------------

// queue holds the input that waits for the pty. Its size is bounded by the credit the agent granted
// (256 KiB of payload), not by a count of messages.
type queue struct {
	mu     sync.Mutex
	cond   *sync.Cond
	items  [][]byte
	closed bool
}

func newQueue() *queue {
	q := &queue{}
	q.cond = sync.NewCond(&q.mu)
	return q
}

func (q *queue) Push(b []byte) {
	q.mu.Lock()
	if !q.closed {
		q.items = append(q.items, b)
	}
	q.mu.Unlock()
	q.cond.Signal()
}

func (q *queue) Pop() ([]byte, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.items) == 0 && !q.closed {
		q.cond.Wait()
	}
	if q.closed {
		return nil, false
	}
	b := q.items[0]
	q.items = q.items[1:]
	return b, true
}

func (q *queue) Close() {
	q.mu.Lock()
	q.closed = true
	q.items = nil
	q.mu.Unlock()
	q.cond.Broadcast()
}

// startupHangup tells a hang-up that is not the end. login(1), the process of the unit, calls vhangup() on the terminal and opens it
// again before it starts the shell; for those milliseconds nobody holds the slave and the master reads EIO. Reading on after a short
// pause sees the shell's output as soon as the terminal is back. Only EIO, only while the unit lives and only in the first
// Timers.Hangup after the start: a hang-up later, or one that stays after the unit is gone, is the end of the shell as before.
func (s *session) startupHangup(err error) bool {
	if !isPTYHangupEIO(err) || s.ctx.Err() != nil || s.proc == nil {
		return false
	}
	if s.m.cfg.Now().Sub(s.started) > s.m.tm.Hangup {
		return false
	}
	select {
	case <-s.proc.Done():
		return false
	default:
		return true
	}
}
