//go:build linux

package ws

import (
	"context"
	"crypto"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/fleetsig"
	"github.com/sencai/sencai-agent/internal/shell"
	"github.com/sencai/sencai-agent/internal/shell/shelltest"
)

// OPS-125 F2: the signed kinds shell_open and shell_close through the real read loop and a real verifier, into a
// real session manager. The data connection is an in-memory pair, the relay is internal/shell/shelltest, the shell
// is a login shell of the setsid mode (no systemd in a unit test). Nothing here touches the host's accounts.

const (
	shSub  = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"
	shMail = "alice@example.com"
)

type wsPolicy2 struct {
	mu   sync.Mutex
	snap shell.Snapshot
}

func (p *wsPolicy2) Load() shell.Snapshot { p.mu.Lock(); defer p.mu.Unlock(); return p.snap }
func (p *wsPolicy2) set(t *testing.T, yaml string) {
	pol, err := shell.ParsePolicy([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	p.snap = shell.Snapshot{Policy: pol}
	p.mu.Unlock()
}

type shellEnv struct {
	t      *testing.T
	a      *authority
	p      *wsPair
	pol    *wsPolicy2
	conns  chan shell.Conn
	dials  atomic.Int32
	nextID atomic.Int32
	logs   *syncBuffer
}

func newShellEnv(t *testing.T, caps ...string) *shellEnv {
	t.Helper()
	logs := captureLog(t)
	a := newAuthority(t)
	p := newSignedPair(t, a, fleetsig.ModeRequired)
	e := &shellEnv{t: t, a: a, p: p, pol: &wsPolicy2{}, conns: make(chan shell.Conn, 8), logs: logs}
	e.pol.set(t, "enabled: true\nusers:\n  "+shMail+": alice\nmax_sessions: 2\n")
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := strconv.ParseUint(u.Uid, 10, 32)
	gid, _ := strconv.ParseUint(u.Gid, 10, 32)
	if uid == 0 {
		uid, gid = 65534, 65534
	}
	acct := shell.UserInfo{Name: "alice", UID: uint32(uid), GID: uint32(gid), Home: "/tmp", Shell: "/bin/sh"}
	c := p.client
	c.shell = shell.NewManager(shell.Config{
		AgentID: wsAgentID,
		Policy:  e.pol,
		Users: func(n string) (shell.UserInfo, error) {
			if n == "alice" {
				return acct, nil
			}
			return shell.UserInfo{}, shell.ErrNoUser
		},
		ShellOK: func(s string) bool { return s == "/bin/sh" },
		Spawner: &shell.HostSpawner{SystemdDir: filepath.Join(t.TempDir(), "absent"), NoSetGroups: true},
		Dial: func(context.Context, string) (shell.Conn, error) {
			e.dials.Add(1)
			a, r := shelltest.MemPair()
			e.conns <- r
			return a, nil
		},
		Signer:            func() crypto.Signer { return c.proofSigner() },
		CapabilityGranted: func() bool { return hasCapability(c.effectiveCaps(), CapabilityShell) },
		OnChange:          c.kickStatus,
		Records:           shell.Records{Dir: filepath.Join(t.TempDir(), "rec")},
		Logf:              log.Printf,
		Timers:            shell.Timers{Tick: 50 * time.Millisecond, Recheck: time.Hour},
	})
	t.Cleanup(func() { c.shell.CloseAll(shell.CodeAgentShutdown, 10*time.Second, true) })
	if len(caps) > 0 {
		all := append(append([]string(nil), caps...), "monitor")
		sort.Strings(all)
		p.pushFrame(t, a.frame(t, "caps", "caps-shell-1", capsArgs(all...), nil))
		waitCap(t, p, caps[0])
	}
	return e
}

func jsonMap(b []byte) map[string]any {
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

// shell_open as the backend signs it: 60 seconds, the command id is the session id, the actor is a person.
func (e *shellEnv) openFrame(sid string, pub []byte, mutate func(map[string]any)) []byte {
	args := fmt.Sprintf(`{"sid":%q,"relay_pub":%q,"email":%q,"cols":100,"rows":30,"max_s":3600,"idle_s":600}`,
		sid, base64.RawURLEncoding.EncodeToString(pub), shMail)
	return e.a.frame(e.t, "shell_open", sid, args, func(b map[string]any) {
		b["exp"] = time.Now().Unix() + 60
		b["by"] = map[string]any{"act": "user", "sub": shSub, "req": "r1"}
		if mutate != nil {
			mutate(b)
		}
	})
}

func (e *shellEnv) open(mutate func(map[string]any)) *shelltest.Relay {
	e.t.Helper()
	sid := fmt.Sprintf("cksignedsession%09d", e.nextID.Add(1))
	r := shelltest.NewRelay(e.t, wsAgentID, sid)
	e.p.pushFrame(e.t, e.openFrame(sid, r.Pub(), mutate))
	select {
	case c := <-e.conns:
		if err := r.ReadHello(c, &wsTestKey(e.t).PublicKey, 5*time.Second); err != nil {
			e.t.Fatalf("hello: %v", err)
		}
	case <-time.After(5 * time.Second):
		e.t.Fatalf("the agent never dialled; log:\n%s", e.logs.String())
	}
	return r
}

func (e *shellEnv) started() *shelltest.Relay {
	e.t.Helper()
	r := e.open(nil)
	r.Ack()
	if u := r.ExpectReady(5 * time.Second); u != "alice" {
		e.t.Fatalf("READY %q", u)
	}
	return r
}

func TestSignedShellOpenRunsASessionAsTheMappedAccount(t *testing.T) {
	e := newShellEnv(t, "shell")
	r := e.started()
	r.SendData("echo hi-from-$USER\n")
	r.ReadUntil("hi-from-alice", 5*time.Second)
	// the journal names the person, with the values quoted
	if l := e.logs.String(); !strings.Contains(l, fmt.Sprintf("shell open sid=%q by=%q email=%q user=%q", r.SID, shSub, shMail, "alice")) {
		t.Fatalf("journal:\n%s", l)
	}
	// the agent reports its policy state, informatively, in command_status
	e.p.client.sendStatus()
	var st map[string]any
	deadline := time.After(5 * time.Second)
	for st == nil {
		select {
		case data := <-e.p.frames:
			if m := jsonMap(data); m["type"] == "command_status" {
				st = m
			}
		case <-deadline:
			t.Fatal("no command_status")
		}
	}
	sh, _ := st["shell"].(map[string]any)
	if st["proto"] != float64(5) || sh == nil || sh["enabled"] != true || sh["mapped_users"] != float64(1) || sh["allow_root"] != false || sh["active_sessions"] != float64(1) {
		t.Fatalf("command_status: %v", st)
	}
	if strings.Contains(fmt.Sprint(st), shMail) || strings.Contains(fmt.Sprint(st), "alice") {
		t.Fatal("the status leaks a name of the policy")
	}
}

func TestShellOpenWithoutTheCapabilityIsRefusedThroughTheDataConnection(t *testing.T) {
	e := newShellEnv(t) // no "shell" capability
	r := e.open(nil)
	r.Ack()
	if code, _ := r.ExpectClose(5 * time.Second); code != shell.CodeCapabilityMissing {
		t.Fatalf("code %d", code)
	}
	if e.p.client.shell.Active() != 0 {
		t.Fatal("a session was started")
	}
}

func TestShellOpenWithoutTheHostPolicyIsRefused(t *testing.T) {
	e := newShellEnv(t, "shell")
	e.pol.mu.Lock()
	e.pol.snap = shell.Snapshot{} // no shell.yaml
	e.pol.mu.Unlock()
	r := e.open(nil)
	r.Ack()
	if code, _ := r.ExpectClose(5 * time.Second); code != shell.CodeShellDisabledOpen {
		t.Fatalf("code %d", code)
	}
}

func TestShellKindsNeverRunUnsigned(t *testing.T) {
	e := newShellEnv(t, "shell")
	sid := "ckunsigned00000000000001"
	r := shelltest.NewRelay(t, wsAgentID, sid)
	e.p.pushFrame(t, mustJSON(map[string]any{"type": "shell_open", "sid": sid, "relay_pub": base64.RawURLEncoding.EncodeToString(r.Pub()), "email": shMail}))
	e.p.pushFrame(t, mustJSON(map[string]any{"type": "shell_close", "sid": "*", "reason": "admin"}))
	time.Sleep(300 * time.Millisecond)
	if e.dials.Load() != 0 {
		t.Fatal("an unsigned shell_open was acted on")
	}
}

func TestShellOpenMustComeFromAPerson(t *testing.T) {
	e := newShellEnv(t, "shell")
	sid := "ckservice000000000000001"
	r := shelltest.NewRelay(t, wsAgentID, sid)
	for _, by := range []map[string]any{
		{"act": "service", "sub": shSub, "req": "r"},
		{"act": "user", "sub": "u1", "req": "r"}, // not a Keycloak subject
		{"act": "apikey", "sub": shSub, "req": "r"},
	} {
		e.p.pushFrame(t, e.openFrame(sid, r.Pub(), func(b map[string]any) { b["by"] = by }))
	}
	time.Sleep(300 * time.Millisecond)
	if e.dials.Load() != 0 {
		t.Fatal("a shell_open that is not from a person was acted on")
	}
}

func TestShellOpenIsSingleUse(t *testing.T) {
	e := newShellEnv(t, "shell")
	r := e.started()
	e.p.pushFrame(t, e.openFrame(r.SID, r.Pub(), nil)) // the same envelope content, a new jti: the command id is spent
	time.Sleep(300 * time.Millisecond)
	if e.dials.Load() != 1 {
		t.Fatalf("a replayed session id dialled again (%d)", e.dials.Load())
	}
}

func TestSignedShellCloseEndsOneSessionOrAll(t *testing.T) {
	e := newShellEnv(t, "shell")
	a, b := e.started(), e.started()
	closeFrame := func(sid, reason string) []byte {
		return e.a.frame(t, "shell_close", "close-"+strconv.Itoa(int(e.nextID.Add(1))), fmt.Sprintf(`{"sid":%q,"reason":%q}`, sid, reason), func(m map[string]any) {
			m["by"] = map[string]any{"act": "service", "sub": "svc", "req": "r"}
		})
	}
	e.p.pushFrame(t, closeFrame(a.SID, "admin"))
	if code, _ := a.ExpectClose(5 * time.Second); code != shell.CodeAdmin {
		t.Fatalf("code %d", code)
	}
	b.SendData("echo b-still-runs\n")
	b.ReadUntil("b-still-runs", 5*time.Second)
	e.p.pushFrame(t, closeFrame("*", "consent_withdrawn"))
	if code, _ := b.ExpectClose(5 * time.Second); code != shell.CodeConsentWithdrawn {
		t.Fatalf("code %d", code)
	}
	waitFor(t, "sessions to end", func() bool { return e.p.client.shell.Active() == 0 })
}

func TestLosingTheShellCapabilityEndsEverySession(t *testing.T) {
	e := newShellEnv(t, "shell")
	r := e.started()
	e.p.pushFrame(t, e.a.frame(t, "caps", "caps-shell-2", capsArgs("monitor"), func(b map[string]any) {
		b["ver"] = time.Now().Unix()*1000 + 7 // a capability set must be newer than the one it replaces
	}))
	if code, _ := r.ExpectClose(5 * time.Second); code != shell.CodeCapabilityRevoked {
		t.Fatalf("code %d", code)
	}
	waitFor(t, "sessions to end", func() bool { return e.p.client.shell.Active() == 0 })
}

func TestRevokeEndsTheSessionsBeforeTheStateIsWiped(t *testing.T) {
	e := newShellEnv(t, "shell")
	r := e.started()
	wiped := make(chan struct{}, 1)
	e.p.client.removeDataDir = func(string) error { wiped <- struct{}{}; return nil }
	e.p.client.stopService = func() {}
	e.p.pushFrame(t, e.a.frame(t, "revoke", "revoke-shell", `{"reason":"r"}`, nil))
	if code, _ := r.ExpectClose(15 * time.Second); code != shell.CodeAgentRevoked {
		t.Fatalf("code %d", code)
	}
	<-wiped
	if e.p.client.shell.Active() != 0 {
		t.Fatal("a session outlived the revoke")
	}
	// and nothing new is accepted afterwards
	sid := "ckafterrevoke00000000001"
	rr := shelltest.NewRelay(t, wsAgentID, sid)
	e.p.client.shell.Open(shell.OpenRequest{SID: sid, RelayPub: rr.Pub(), Email: shMail, Sub: shSub, Cols: 80, Rows: 24, MaxS: 60, IdleS: 60})
	time.Sleep(200 * time.Millisecond)
	if e.dials.Load() != 1 {
		t.Fatal("a session was opened on a revoked agent")
	}
}

// An update ends the sessions with CLOSE(agent_updating) before the binary is replaced, and a shell_open that
// arrives while the agent drains is refused by the verifier without a trace.
func TestAnUpdateClosesSessionsAndTheDrainRefusesNewOnes(t *testing.T) {
	e := newShellEnv(t, "shell")
	r := e.started()
	end := e.p.client.beginDrain()
	e.p.client.shellCloseAll(shell.CodeAgentUpdating, false)
	if code, _ := r.ExpectClose(5 * time.Second); code != shell.CodeAgentUpdating {
		t.Fatalf("code %d", code)
	}
	sid := "ckduringdrain00000000001"
	rr := shelltest.NewRelay(t, wsAgentID, sid)
	e.p.pushFrame(t, e.openFrame(sid, rr.Pub(), nil))
	time.Sleep(300 * time.Millisecond)
	if e.dials.Load() != 1 {
		t.Fatal("a shell_open was acted on while the agent drained")
	}
	if rej := e.p.client.fleet.Status("v").Rej; rej[fleetsig.AgentUpdating] != 1 {
		t.Fatalf("the refusal must be accounted as agent_updating: %v", rej)
	}
	end()
	// the drain left no trace: the same envelope is acceptable afterwards
	e.p.pushFrame(t, e.openFrame(sid, rr.Pub(), nil))
	select {
	case <-e.conns:
	case <-time.After(5 * time.Second):
		t.Fatal("the same shell_open must be acceptable after the drain")
	}
}

func TestDataConnectionURLFollowsTheGatewayURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://fleet.sencai.space:4400":  "wss://fleet.sencai.space:4400/shell/ckabc",
		"https://fleet.sencai.space:4400/": "wss://fleet.sencai.space:4400/shell/ckabc",
		"http://127.0.0.1:4400":            "ws://127.0.0.1:4400/shell/ckabc",
	} {
		if got, err := deriveGatewayURL(in, "/shell/ckabc"); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", in, got, err, want)
		}
	}
	if got, _ := deriveWSURL("https://fleet.sencai.space:4400"); got != "wss://fleet.sencai.space:4400/ws" {
		t.Errorf("the control URL changed: %q", got)
	}
}
