package ws

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/sencai/sencai-agent/internal/fleetsig"
	"github.com/sencai/sencai-agent/internal/gatecheck"
)

// gate_check (controlled fix, fix-design 8.7). The verified command reaches handleGateCheck only through
// dispatchSigned (the kind has no unsigned form). The checks run on the agent process context in a goroutine counted
// by workStart, so a reconnect cancels nothing and an update waits for the run. The result is one final
// gate_check_result; when the connection is down it is dropped and the backend marks the call lost and re-sends it
// under a new cid (a gate run is repeatable).

// gateRunners holds one runner per client (its rate limiter is per agent process). Tests Store their own.
var gateRunners sync.Map // *Client -> *gatecheck.Runner

func gateRunnerOf(c *Client) *gatecheck.Runner {
	if r, ok := gateRunners.Load(c); ok {
		return r.(*gatecheck.Runner)
	}
	nr := gatecheck.New()
	// the local capability set is read on every check, so a revoked grant stops the next probe
	nr.HasCap = func(name string) bool { return hasCapability(c.effectiveCaps(), name) }
	r, _ := gateRunners.LoadOrStore(c, nr)
	return r.(*gatecheck.Runner)
}

type gateCheckMsg struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Status     string `json:"status"`
	Detail     string `json:"detail"`
	Reason     string `json:"reason,omitempty"`
	ExitCode   *int   `json:"exit_code,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

type gateResultMsg struct {
	Type       string         `json:"type"`
	AgentID    string         `json:"agent_id"`
	CID        string         `json:"cid"`
	ResultSeq  int            `json:"result_seq"`
	Final      bool           `json:"final"`
	Phase      string         `json:"phase"`
	Status     string         `json:"status"`
	StartedAt  string         `json:"started_at"`
	FinishedAt string         `json:"finished_at"`
	Checks     []gateCheckMsg `json:"checks"`
}

// handleGateCheck refuses without the local capability (the signature does not replace that check) and otherwise runs
// the checks.
func (c *Client) handleGateCheck(cmd *fleetsig.Command, a fleetsig.GateCheckArgs) {
	if !hasCapability(c.effectiveCaps(), capGateCheck) {
		c.refuseFix("gate_check_result", cmd.CID, a.Phase, capGateCheck)
		return
	}
	done := c.workStart()
	go func() {
		defer done()
		c.runGateCheck(c.rootContext(), cmd.CID, a)
	}()
}

func (c *Client) runGateCheck(ctx context.Context, cid string, a fleetsig.GateCheckArgs) {
	checks := make([]gatecheck.Check, 0, len(a.Checks))
	for _, s := range a.Checks {
		checks = append(checks, gatecheck.Check{ID: s.ID, Type: s.Type, Target: s.Target, Args: s.Args, Expect: s.Expect,
			Contains: s.Contains, TimeoutS: int(s.TimeoutS)})
	}
	started := time.Now().UTC()
	results := gateRunnerOf(c).Run(ctx, a.Phase, cid, time.Duration(a.TotalTimeoutS)*time.Second, checks)
	msg := gateResultMsg{Type: "gate_check_result", AgentID: c.cfg.AgentID, CID: cid, ResultSeq: 1, Final: true, Phase: a.Phase,
		Status: "failed", StartedAt: started.Format(time.RFC3339), FinishedAt: time.Now().UTC().Format(time.RFC3339),
		Checks: make([]gateCheckMsg, 0, len(results))}
	if gatecheck.Passed(results) {
		msg.Status = "passed"
	}
	for _, r := range results {
		msg.Checks = append(msg.Checks, gateCheckMsg{ID: r.ID, Type: r.Type, Status: r.Status, Detail: r.Detail, Reason: r.Reason, ExitCode: r.ExitCode, DurationMS: r.DurationMS})
	}
	log.Printf("ws: gate_check: cid=%s phase=%s status=%s checks=%d", trimLog(cid), a.Phase, msg.Status, len(msg.Checks))
	c.sendResult("gate_check_result", msg)
}
