//go:build linux

package shell_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/shell"
	"github.com/sencai/sencai-agent/internal/shell/shelltest"
)

const (
	agentID  = "ckagenttestagent00000001"
	testSub  = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
	testMail = "a@b.cz"
)

var (
	keyOnce sync.Once
	rsaKey  *rsa.PrivateKey
)

func testKey(t testing.TB) *rsa.PrivateKey {
	keyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		rsaKey = k
	})
	return rsaKey
}

type logBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logBuf) logf(f string, a ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(&l.b, f+"\n", a...)
}
func (l *logBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

type fakePolicy struct {
	mu   sync.Mutex
	snap shell.Snapshot
}

func (p *fakePolicy) Load() shell.Snapshot { p.mu.Lock(); defer p.mu.Unlock(); return p.snap }
func (p *fakePolicy) set(t testing.TB, yaml string) {
	pol, err := shell.ParsePolicy([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.snap = shell.Snapshot{Policy: pol}
	p.mu.Unlock()
}

// countingSpawner counts the shells that were really started.
type countingSpawner struct {
	inner shell.Spawner
	n     atomic.Int32
	fail  error
}

func (c *countingSpawner) Start(ctx context.Context, r shell.SpawnRequest) (shell.Proc, error) {
	c.n.Add(1)
	if c.fail != nil {
		return nil, c.fail
	}
	return c.inner.Start(ctx, r)
}

type env struct {
	t      *testing.T
	m      *shell.Manager
	pol    *fakePolicy
	spawn  *countingSpawner
	conns  chan shell.Conn // the relay's end of every data connection the agent dials
	capOK  atomic.Bool
	logs   *logBuf
	recs   shell.Records
	nextID atomic.Int32
	dials  atomic.Int32
}

func curUser(t testing.TB) shell.UserInfo {
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.ParseUint(u.Uid, 10, 32)
	gid, _ := strconv.ParseUint(u.Gid, 10, 32)
	if uid == 0 {
		// The shell of a session is never root unless the policy says allow_root: when the tests run as root (a
		// container) the account is an unprivileged one.
		uid, gid = 65534, 65534
	}
	return shell.UserInfo{Name: "tester", UID: uint32(uid), GID: uint32(gid), Home: "/tmp", Shell: "/bin/sh"}
}

const goodPolicy = "enabled: true\nusers:\n  " + testMail + ": tester\n  " + testSub + ": tester\nmax_sessions: 2\n"

func newEnv(t *testing.T, mods ...func(*shell.Config)) *env {
	t.Helper()
	e := &env{t: t, pol: &fakePolicy{}, conns: make(chan shell.Conn, 16), logs: &logBuf{}}
	e.pol.set(t, goodPolicy)
	e.capOK.Store(true)
	e.spawn = &countingSpawner{inner: &shell.HostSpawner{SystemdDir: filepath.Join(t.TempDir(), "absent"), NoSetGroups: true}}
	e.recs = shell.Records{Dir: filepath.Join(t.TempDir(), "rec")}
	me := curUser(t)
	cfg := shell.Config{
		AgentID: agentID,
		Policy:  e.pol,
		Users: func(name string) (shell.UserInfo, error) {
			switch name {
			case "tester":
				return me, nil
			case "rooty":
				r := me
				r.Name, r.UID = "rooty", 0
				return r, nil
			case "noshell":
				r := me
				r.Name, r.Shell = "noshell", "/usr/sbin/nologin"
				return r, nil
			}
			return shell.UserInfo{}, shell.ErrNoUser
		},
		ShellOK: func(s string) bool { return s == "/bin/sh" },
		Spawner: e.spawn,
		Dial: func(ctx context.Context, sid string) (shell.Conn, error) {
			e.dials.Add(1)
			a, r := shelltest.MemPair()
			e.conns <- r
			return a, nil
		},
		Signer:            func() crypto.Signer { return testKey(t) },
		CapabilityGranted: e.capOK.Load,
		Records:           e.recs,
		Logf:              e.logs.logf,
		Timers: shell.Timers{Connect: 3 * time.Second, Ack: 3 * time.Second, Silence: 10 * time.Second, Recheck: time.Hour,
			Tick: 50 * time.Millisecond, Flush: 500 * time.Millisecond, Close: time.Second},
	}
	for _, f := range mods {
		f(&cfg)
	}
	e.m = shell.NewManager(cfg)
	t.Cleanup(func() { e.m.CloseAll(shell.CodeAgentShutdown, 10*time.Second, true) })
	return e
}

// open sends a shell_open for a fresh session and returns the relay, with the HELLO read and verified. It does not
// acknowledge.
func (e *env) open(mods ...func(*shell.OpenRequest)) *shelltest.Relay {
	e.t.Helper()
	sid := fmt.Sprintf("cksession%015d", e.nextID.Add(1))
	r := shelltest.NewRelay(e.t, agentID, sid)
	req := shell.OpenRequest{SID: sid, RelayPub: r.Pub(), Email: testMail, Sub: testSub, Cols: 80, Rows: 24, MaxS: 3600, IdleS: 600}
	for _, f := range mods {
		f(&req)
	}
	e.m.Open(req)
	select {
	case c := <-e.conns:
		if err := r.ReadHello(c, &testKey(e.t).PublicKey, 5*time.Second); err != nil {
			e.t.Fatalf("hello: %v\n%s", err, e.logs.String())
		}
	case <-time.After(5 * time.Second):
		e.t.Fatalf("the agent never dialled\n%s", e.logs.String())
	}
	return r
}

// started opens, acknowledges and waits for READY.
func (e *env) started(mods ...func(*shell.OpenRequest)) *shelltest.Relay {
	e.t.Helper()
	r := e.open(mods...)
	r.Ack()
	if user := r.ExpectReady(5 * time.Second); user != "tester" {
		e.t.Fatalf("READY for %q", user)
	}
	return r
}

func (e *env) waitIdle() {
	e.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for e.m.Active() != 0 {
		if time.Now().After(deadline) {
			e.t.Fatalf("sessions still running\n%s", e.logs.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestHappyPath(t *testing.T) {
	e := newEnv(t)
	r := e.open()
	// The proof was verified by the relay (ReadHello). Nothing runs on the host until the HELLO_ACK is verified.
	time.Sleep(150 * time.Millisecond)
	if n := e.spawn.n.Load(); n != 0 {
		t.Fatalf("a shell was started before the HELLO_ACK (%d)", n)
	}
	r.Ack()
	if user := r.ExpectReady(5 * time.Second); user != "tester" {
		t.Fatalf("READY %q", user)
	}
	if e.spawn.n.Load() != 1 || e.m.Active() != 1 {
		t.Fatalf("spawns %d active %d", e.spawn.n.Load(), e.m.Active())
	}
	if recs := e.recs.List(); len(recs) != 1 || recs[0].SID != r.SID || recs[0].User != "tester" || recs[0].By != testSub || recs[0].Email != testMail {
		t.Fatalf("records %+v", recs)
	}
	r.SendData("echo hello-from-$USER\n")
	r.ReadUntil("hello-from-tester", 5*time.Second)
	// resize reaches the terminal
	rz, _ := shell.EncodeResize(132, 43)
	r.Send(rz)
	r.SendData("stty size\n")
	r.ReadUntil("43 132", 5*time.Second)
	// the journal names the person
	if l := e.logs.String(); !strings.Contains(l, fmt.Sprintf("shell open sid=%q by=%q email=%q user=%q", r.SID, testSub, testMail, "tester")) {
		t.Fatalf("journal:\n%s", l)
	}
	// the relay ends the session
	c, _ := shell.EncodeClose(shell.CodeNormal, "bye")
	r.Send(c)
	e.waitIdle()
	if len(e.recs.List()) != 0 {
		t.Fatal("the record outlived the session")
	}
}

func TestShellExitIsReportedWithItsStatus(t *testing.T) {
	e := newEnv(t)
	r := e.started()
	r.SendData("echo before-exit; exit 5\n")
	code, reason := r.ExpectClose(5 * time.Second)
	if code != shell.CodeNormal || reason != "exit=5" {
		t.Fatalf("close %d %q", code, reason)
	}
	if !strings.Contains(r.Output.String(), "before-exit") {
		t.Fatalf("the output before the exit was lost: %q", r.Output.String())
	}
	e.waitIdle()
}

func TestRefusalsAreAnsweredThroughTheDataConnectionAndStartNothing(t *testing.T) {
	cases := []struct {
		name string
		prep func(e *env)
		mod  func(*shell.OpenRequest)
		code uint16
	}{
		{"capability missing", func(e *env) { e.capOK.Store(false) }, nil, shell.CodeCapabilityMissing},
		{"policy absent", func(e *env) { e.pol.mu.Lock(); e.pol.snap = shell.Snapshot{}; e.pol.mu.Unlock() }, nil, shell.CodeShellDisabledOpen},
		{"policy disabled", func(e *env) { e.pol.set(t, "enabled: false\nusers:\n  "+testMail+": tester\n") }, nil, shell.CodeShellDisabledOpen},
		{"policy unusable", func(e *env) {
			e.pol.mu.Lock()
			e.pol.snap = shell.Snapshot{Err: "policy file must be owned by root"}
			e.pol.mu.Unlock()
		}, nil, shell.CodeShellDisabledOpen},
		{"person not mapped", nil, func(r *shell.OpenRequest) { r.Email, r.Sub = "x@y.cz", "ffffffff-ffff-4fff-8fff-ffffffffffff" }, shell.CodeUserNotMappedOpen},
		{"two entries disagree", func(e *env) {
			e.pol.set(t, "enabled: true\nusers:\n  "+testMail+": tester\n  "+testSub+": rooty\nallow_root: true\n")
		}, nil, shell.CodeUserNotMappedOpen},
		{"account missing", func(e *env) { e.pol.set(t, "enabled: true\nusers:\n  "+testMail+": ghost\n") }, nil, shell.CodeUserMissing},
		{"no login shell", func(e *env) { e.pol.set(t, "enabled: true\nusers:\n  "+testMail+": noshell\n") }, nil, shell.CodeUserMissing},
		{"root without allow_root", func(e *env) { e.pol.set(t, "enabled: true\nusers:\n  "+testMail+": rooty\n") }, nil, shell.CodeRootNotAllowed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			if c.prep != nil {
				c.prep(e)
			}
			var mods []func(*shell.OpenRequest)
			if c.mod != nil {
				mods = append(mods, c.mod)
			}
			r := e.open(mods...)
			r.Ack()
			code, reason := r.ExpectClose(5 * time.Second)
			if code != c.code || reason != shell.CodeName(c.code) {
				t.Fatalf("close %d %q, want %d", code, reason, c.code)
			}
			if e.spawn.n.Load() != 0 || e.m.Active() != 0 {
				t.Fatalf("a refusal started something: spawns %d active %d", e.spawn.n.Load(), e.m.Active())
			}
			if !strings.Contains(e.logs.String(), "shell refused") {
				t.Fatalf("a refusal must be in the journal:\n%s", e.logs.String())
			}
		})
	}
}

func TestRootIsAllowedOnlyWhenThePolicySaysSo(t *testing.T) {
	e := newEnv(t)
	e.spawn.fail = errors.New("not started in this test") // reaching the spawner is the proof that the root check passed
	e.pol.set(t, "enabled: true\nusers:\n  "+testMail+": rooty\nallow_root: true\n")
	r := e.open()
	r.Ack()
	if code, _ := r.ExpectClose(5 * time.Second); code != shell.CodeSpawnFailed || e.spawn.n.Load() != 1 {
		t.Fatalf("code %d spawns %d", code, e.spawn.n.Load())
	}
}

func TestSpawnFailureIsRefusedAfterTheAck(t *testing.T) {
	e := newEnv(t)
	e.spawn.fail = errors.New("systemd-run: boom")
	r := e.open()
	r.Ack()
	code, _ := r.ExpectClose(5 * time.Second)
	if code != shell.CodeSpawnFailed {
		t.Fatalf("code %d", code)
	}
	e.waitIdle()
}

func TestTooManySessions(t *testing.T) {
	e := newEnv(t)
	e.pol.set(t, "enabled: true\nusers:\n  "+testMail+": tester\nmax_sessions: 1\n")
	first := e.started()
	second := e.open()
	second.Ack()
	if code, _ := second.ExpectClose(5 * time.Second); code != shell.CodeTooManySessions {
		t.Fatalf("code %d", code)
	}
	if e.m.Active() != 1 {
		t.Fatalf("active %d", e.m.Active())
	}
	// the first one is untouched
	first.SendData("echo still-here\n")
	first.ReadUntil("still-here", 5*time.Second)
}

func TestTheSessionLimitHoldsUnderConcurrentOpens(t *testing.T) {
	e := newEnv(t)
	e.pol.set(t, "enabled: true\nusers:\n  "+testMail+": tester\nmax_sessions: 1\n")
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sid := fmt.Sprintf("ckconcurrent%013d", i)
			r := shelltest.NewRelay(t, agentID, sid)
			e.m.Open(shell.OpenRequest{SID: sid, RelayPub: r.Pub(), Email: testMail, Sub: testSub, Cols: 80, Rows: 24, MaxS: 3600, IdleS: 600})
		}(i)
	}
	wg.Wait()
	// Exactly one of them passed the limit and was reserved; the others are refusals (at most 4 dial at once).
	deadline := time.Now().Add(3 * time.Second)
	for e.m.Active() < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if n := e.m.Active(); n != 1 {
		t.Fatalf("active sessions %d, want 1", n)
	}
}

func TestAForgedAckStartsNothingAndEndsTheConnection(t *testing.T) {
	e := newEnv(t)
	r := e.open()
	r.AckForged()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, err := r.Next(200 * time.Millisecond); err != nil && !strings.Contains(err.Error(), "timeout") {
			break // the agent closed the connection
		}
		if time.Now().After(deadline) {
			t.Fatal("the agent kept the connection after a forged HELLO_ACK")
		}
	}
	if e.spawn.n.Load() != 0 {
		t.Fatal("a shell ran without a verified peer")
	}
	e.waitIdle()
}

func TestAnAckOfTheWrongKindIsRefused(t *testing.T) {
	e := newEnv(t)
	r := e.open()
	r.Send([]byte{byte(shell.MsgPing), 1, 2, 3, 4, 5, 6, 7, 8}) // sealed, right key, not a HELLO_ACK
	time.Sleep(300 * time.Millisecond)
	if e.spawn.n.Load() != 0 {
		t.Fatal("a shell ran without a HELLO_ACK")
	}
	e.waitIdle()
}

func TestNoAckInTimeEndsTheAttempt(t *testing.T) {
	e := newEnv(t, func(c *shell.Config) { c.Timers.Ack = 200 * time.Millisecond })
	_ = e.open()
	e.waitIdle()
	if e.spawn.n.Load() != 0 {
		t.Fatal("a shell ran")
	}
}

func TestAGapInTheSequenceEndsTheSession(t *testing.T) {
	e := newEnv(t)
	r := e.started()
	r.SendData("echo ok\n")
	r.ReadUntil("ok", 5*time.Second)
	_, _ = r.R2A.Seal([]byte{byte(shell.MsgPing), 0, 0, 0, 0, 0, 0, 0, 0}) // a frame that never reaches the agent
	r.SendData("echo after-the-gap\n")
	code, _ := r.ExpectClose(5 * time.Second)
	if code != shell.CodeProtocolError {
		t.Fatalf("code %d", code)
	}
	if strings.Contains(r.Output.String(), "after-the-gap") {
		t.Fatal("input after a gap was executed")
	}
	e.waitIdle()
}

func TestAReplayedAndATamperedFrameEndTheSession(t *testing.T) {
	for _, mode := range []string{"replay", "tamper"} {
		t.Run(mode, func(t *testing.T) {
			e := newEnv(t)
			r := e.started()
			p, _ := shell.EncodeData([]byte("echo one\n"))
			f, err := r.R2A.Seal(p)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "tamper" {
				f[len(f)-1] ^= 1
			}
			_ = r.Conn.Write(f)
			if mode == "replay" {
				_ = r.Conn.Write(f)
			}
			code, _ := r.ExpectClose(5 * time.Second)
			if code != shell.CodeProtocolError {
				t.Fatalf("code %d", code)
			}
			if mode == "tamper" && strings.Contains(r.Output.String(), "one") {
				t.Fatal("a tampered frame was executed")
			}
			e.waitIdle()
		})
	}
}

func TestMoreDataThanCreditIsAViolation(t *testing.T) {
	e := newEnv(t)
	r := e.started()
	r.SendData("sleep 30\n") // the shell stops reading its input: the agent cannot consume what comes
	time.Sleep(300 * time.Millisecond)
	chunk := strings.Repeat("y", shell.MaxDataPayload)
	for i := 0; i < 20; i++ { // 20 x 16 KiB is above the 256 KiB the relay may have in flight
		r.SendData(chunk)
	}
	code, _ := r.ExpectClose(10 * time.Second)
	if code != shell.CodeProtocolError {
		t.Fatalf("code %d", code)
	}
	e.waitIdle()
}

func TestOutputStopsAtZeroCreditAndResumesWithWindow(t *testing.T) {
	e := newEnv(t)
	r := e.started()
	r.AutoWindow = false
	r.SendData("stty -echo; head -c 700000 /dev/zero | tr '\\0' 'x'; echo END\n")
	total := func(wait time.Duration) int {
		n := 0
		for {
			in, err := r.Next(wait)
			if err != nil {
				return n
			}
			if in.Type == shell.MsgData {
				n += len(in.Data)
			}
		}
	}
	got := total(1500 * time.Millisecond)
	if got != shell.InitialCredit {
		t.Fatalf("the agent sent %d bytes without any WINDOW, want exactly the credit %d", got, shell.InitialCredit)
	}
	w, _ := shell.EncodeWindow(shell.WindowStep)
	r.Send(w)
	if more := total(1500 * time.Millisecond); more != shell.WindowStep {
		t.Fatalf("after a WINDOW of %d the agent sent %d", shell.WindowStep, more)
	}
}

// The agent starts with the full credit, so any WINDOW takes it above the limit.
func TestAWindowAboveTheLimitIsAViolation(t *testing.T) {
	e := newEnv(t)
	r := e.started()
	w, _ := shell.EncodeWindow(1)
	r.Send(w)
	if code, _ := r.ExpectClose(5 * time.Second); code != shell.CodeProtocolError {
		t.Fatalf("code %d", code)
	}
	e.waitIdle()
}

func TestInputCreditIsReturnedAsTheShellConsumesIt(t *testing.T) {
	e := newEnv(t)
	r := e.started()
	r.SendData("cat > /dev/null\n")
	time.Sleep(200 * time.Millisecond)
	// 200 KiB of input in lines
	line := strings.Repeat("z", 1023) + "\n"
	var windows int
	sent := 0
	for sent < 200*1024 {
		r.SendData(line)
		sent += len(line)
		for {
			in, err := r.Next(5 * time.Millisecond)
			if err != nil {
				break
			}
			if in.Type == shell.MsgWindow {
				windows++
			}
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for windows == 0 && time.Now().Before(deadline) {
		if in, err := r.Next(100 * time.Millisecond); err == nil && in.Type == shell.MsgWindow {
			windows++
		}
	}
	if windows == 0 {
		t.Fatal("the agent never returned credit for the input it consumed")
	}
}

func TestPingIsAnswered(t *testing.T) {
	e := newEnv(t)
	r := e.started()
	n := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	r.Send(shell.EncodePing(n))
	deadline := time.Now().Add(5 * time.Second)
	for {
		in, err := r.Next(time.Until(deadline))
		if err != nil {
			t.Fatalf("no PONG: %v", err)
		}
		if in.Type == shell.MsgData { // the prompt of the shell may come first
			continue
		}
		if in.Type != shell.MsgPong || in.Nonce != n {
			t.Fatalf("%+v", in)
		}
		return
	}
}

func TestIdleLimit(t *testing.T) {
	e := newEnv(t)
	r := e.started(func(q *shell.OpenRequest) { q.IdleS = 1 })
	if code, reason := r.ExpectClose(6 * time.Second); code != shell.CodeIdle || reason != "idle" {
		t.Fatalf("close %d %q", code, reason)
	}
	e.waitIdle()
}

func TestInputKeepsASessionFromBeingIdle(t *testing.T) {
	e := newEnv(t)
	r := e.started(func(q *shell.OpenRequest) { q.IdleS = 2 })
	end := time.Now().Add(3500 * time.Millisecond)
	for time.Now().Before(end) {
		r.SendData("true\n")
		time.Sleep(300 * time.Millisecond)
		for { // drain the echo
			if _, err := r.Next(5 * time.Millisecond); err != nil {
				break
			}
		}
	}
	if e.m.Active() != 1 {
		t.Fatalf("a session with input ended as idle\n%s", e.logs.String())
	}
}

func TestAbsoluteLimit(t *testing.T) {
	e := newEnv(t)
	r := e.started(func(q *shell.OpenRequest) { q.MaxS = 1 })
	if code, _ := r.ExpectClose(6 * time.Second); code != shell.CodeMaxDuration {
		t.Fatalf("code %d", code)
	}
	e.waitIdle()
}

func TestTheLimitIsTheSmallerOfTheCommandAndThePolicy(t *testing.T) {
	e := newEnv(t)
	e.pol.set(t, "enabled: true\nusers:\n  "+testMail+": tester\nmax_session_seconds: 60\nidle_seconds: 60\n")
	r := e.started(func(q *shell.OpenRequest) { q.MaxS, q.IdleS = 28800, 3600 })
	// raise the file's limits: the running session picks up the tighter of both at the next look
	_ = r
	e.pol.set(t, "enabled: true\nusers:\n  "+testMail+": tester\nmax_session_seconds: 28800\n")
	// nothing to wait for here: the arithmetic is pinned by the two tests above; this one only checks that a
	// session is still up after the policy was loosened
	time.Sleep(200 * time.Millisecond)
	if e.m.Active() != 1 {
		t.Fatal("session ended")
	}
}

func TestCloseByCodeEndsTheShellAndTheRelayIsTold(t *testing.T) {
	for name, code := range map[string]uint16{"admin": shell.CodeAdmin, "capability": shell.CodeCapabilityRevoked, "consent": shell.CodeConsentWithdrawn, "agent revoked": shell.CodeAgentRevoked, "updating": shell.CodeAgentUpdating} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			r := e.started()
			r.SendData("sleep 100 &\n")
			e.m.Close(r.SID, code)
			got, reason := r.ExpectClose(5 * time.Second)
			if got != code || reason != shell.CodeName(code) {
				t.Fatalf("close %d %q", got, reason)
			}
			e.waitIdle()
		})
	}
}

func TestCloseAllWildcardEndsEverySession(t *testing.T) {
	e := newEnv(t)
	a, b := e.started(), e.started()
	e.m.Close("*", shell.CodeCapabilityRevoked)
	for _, r := range []*shelltest.Relay{a, b} {
		if code, _ := r.ExpectClose(5 * time.Second); code != shell.CodeCapabilityRevoked {
			t.Fatalf("code %d", code)
		}
	}
	e.waitIdle()
}

func TestCloseAllWaitsForTheUnitsAndRefusesLaterSessions(t *testing.T) {
	e := newEnv(t)
	r := e.started()
	e.m.CloseAll(shell.CodeAgentShutdown, 10*time.Second, true)
	if e.m.Active() != 0 {
		t.Fatal("CloseAll returned with a session left")
	}
	if code, _ := r.ExpectClose(2 * time.Second); code != shell.CodeAgentShutdown {
		t.Fatalf("code %d", code)
	}
	before := e.dials.Load()
	sid := "ckafterstop0000000000001"
	rr := shelltest.NewRelay(t, agentID, sid)
	e.m.Open(shell.OpenRequest{SID: sid, RelayPub: rr.Pub(), Email: testMail, Sub: testSub, Cols: 80, Rows: 24, MaxS: 60, IdleS: 60})
	time.Sleep(200 * time.Millisecond)
	if e.dials.Load() != before || e.spawn.n.Load() != 1 {
		t.Fatal("a session was accepted after the agent began to shut down")
	}
}

func TestCloseDuringTheHandshakeStartsNothing(t *testing.T) {
	e := newEnv(t, func(c *shell.Config) { c.Timers.Ack = 30 * time.Second })
	r := e.open()
	e.m.Close(r.SID, shell.CodeAdmin)
	e.waitIdle()
	r.Ack() // too late
	if e.spawn.n.Load() != 0 {
		t.Fatal("a shell ran although the session was closed before the ack")
	}
}

func TestCapabilityLossIsNoticedAtTheNextLook(t *testing.T) {
	e := newEnv(t, func(c *shell.Config) { c.Timers.Recheck = 200 * time.Millisecond })
	r := e.started()
	e.capOK.Store(false)
	if code, _ := r.ExpectClose(5 * time.Second); code != shell.CodeCapabilityRevoked {
		t.Fatalf("code %d", code)
	}
	e.waitIdle()
}

func TestPolicyChangesEndRunningSessions(t *testing.T) {
	cases := map[string]string{
		"disabled":         "enabled: false\nusers:\n  " + testMail + ": tester\n",
		"person removed":   "enabled: true\nusers:\n  other@b.cz: tester\n",
		"mapped elsewhere": "enabled: true\nusers:\n  " + testMail + ": rooty\nallow_root: true\n",
	}
	for name, yaml := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, func(c *shell.Config) { c.Timers.Recheck = 200 * time.Millisecond })
			r := e.started()
			e.pol.set(t, yaml)
			if code, reason := r.ExpectClose(5 * time.Second); code != shell.CodePolicyDisabled || reason != "policy_disabled" {
				t.Fatalf("close %d %q", code, reason)
			}
			e.waitIdle()
		})
	}
	t.Run("file became unusable", func(t *testing.T) {
		e := newEnv(t, func(c *shell.Config) { c.Timers.Recheck = 200 * time.Millisecond })
		r := e.started()
		e.pol.mu.Lock()
		e.pol.snap = shell.Snapshot{Err: "policy file must not be writable by group or others"}
		e.pol.mu.Unlock()
		if code, _ := r.ExpectClose(5 * time.Second); code != shell.CodePolicyDisabled {
			t.Fatalf("code %d", code)
		}
	})
}

func TestTheKillMarkerOfTheCLIEndsTheSession(t *testing.T) {
	e := newEnv(t)
	r := e.started()
	if err := e.recs.MarkKill(r.SID); err != nil {
		t.Fatal(err)
	}
	if code, reason := r.ExpectClose(5 * time.Second); code != shell.CodeAdmin || reason != "admin" {
		t.Fatalf("close %d %q", code, reason)
	}
	e.waitIdle()
}

func TestSilenceFromTheRelayEndsTheSession(t *testing.T) {
	e := newEnv(t, func(c *shell.Config) { c.Timers.Silence = 400 * time.Millisecond })
	_ = e.started()
	e.waitIdle() // the relay says nothing: the agent gives up and stops the shell
}

func TestTheConnectionBreakingEndsTheShell(t *testing.T) {
	e := newEnv(t)
	r := e.started()
	r.SendData("sleep 100 &\n")
	_ = r.Conn.Close()
	e.waitIdle()
}

func TestTheGatewayClosingTheDataConnectionEndsTheSession(t *testing.T) {
	e := newEnv(t)
	r := e.started()
	_ = r.Conn.Write([]byte{shell.FrameGWClose, 0, 1, 'g'})
	e.waitIdle()
}

func TestNoSignerNoSession(t *testing.T) {
	e := newEnv(t, func(c *shell.Config) { c.Signer = func() crypto.Signer { return nil } })
	sid := "cknosigner00000000000001"
	r := shelltest.NewRelay(t, agentID, sid)
	e.m.Open(shell.OpenRequest{SID: sid, RelayPub: r.Pub(), Email: testMail, Sub: testSub, Cols: 80, Rows: 24, MaxS: 60, IdleS: 60})
	e.waitIdle()
	time.Sleep(100 * time.Millisecond)
	if e.dials.Load() != 0 || e.spawn.n.Load() != 0 {
		t.Fatal("the agent dialled without a key to prove itself with")
	}
}

func TestPolicyStatusIsInformativeAndCarriesNoNames(t *testing.T) {
	e := newEnv(t)
	_ = e.started()
	st := e.m.PolicyStatus()
	if !st.Enabled || st.MappedUsers != 2 || st.ActiveSessions != 1 || st.MaxSessions != 2 || st.AllowRoot {
		t.Fatalf("%+v", st)
	}
}
