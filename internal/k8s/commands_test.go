package k8s

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

func quietLogger() *log.Logger { return log.New(io.Discard, "", 0) }

// TestHeartbeatReturnsCommandsFromTheResponse is the whole channel in one
// assertion: the backend can hand work down on a heartbeat response.
func TestHeartbeatReturnsCommandsFromTheResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"data":{"status":"connected","commands":[
			{"id":"cmd-1","type":"ping"},
			{"id":"cmd-2","type":"k8s_secret.apply","payload":{"namespace":"default"}}
		]}}`)
	}))
	defer srv.Close()

	c := NewBackendClient(srv.URL, srv.Client(), "0.1.0-test")
	got, err := c.Heartbeat(context.Background(), "agent-1", "tok", Metrics{}, "0.1.0-test", nil, nil)
	if err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 commands, got %d", len(got))
	}
	if got[0].ID != "cmd-1" || got[0].Type != "ping" {
		t.Errorf("first command = %#v", got[0])
	}
	var payload map[string]string
	if err := json.Unmarshal(got[1].Payload, &payload); err != nil {
		t.Fatalf("payload did not survive: %v", err)
	}
	if payload["namespace"] != "default" {
		t.Errorf("payload = %#v", payload)
	}
}

// TestHeartbeatSurvivesAnUndecodableBody pins the deliberate fail-open: the
// heartbeat's own job is to report liveness, and a malformed command list
// must not turn a healthy cluster into an unreachable one.
func TestHeartbeatSurvivesAnUndecodableBody(t *testing.T) {
	for _, body := range []string{"", "not json at all", `{"data":{"commands":"a string, not a list"}}`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		}))
		c := NewBackendClient(srv.URL, srv.Client(), "0.1.0-test")
		got, err := c.Heartbeat(context.Background(), "agent-1", "tok", Metrics{}, "", nil, nil)
		srv.Close()
		if err != nil {
			t.Errorf("body %q must not fail the heartbeat, got: %v", body, err)
		}
		if len(got) != 0 {
			t.Errorf("body %q should yield no commands, got %d", body, len(got))
		}
	}
}

// TestReportCommandResultTreatsConflictAsSuccess — 409 means the backend
// already settled this command, which is the NORMAL outcome of an
// at-least-once redelivery arriving after the first report landed. Surfacing
// it as an error would train an operator to ignore real ones.
func TestReportCommandResultTreatsConflictAsSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"detail":"Command is not awaiting a result"}`)
	}))
	defer srv.Close()

	c := NewBackendClient(srv.URL, srv.Client(), "0.1.0-test")
	if err := c.ReportCommandResult(context.Background(), "agent-1", "tok", "cmd-1", "completed", ""); err != nil {
		t.Errorf("409 must be treated as success, got: %v", err)
	}
}

// TestReportCommandResultNeverEchoesTheToken — the error path stringifies the
// backend's body, and a proxy that quotes the offending header would
// otherwise write this cluster's live credential into the pod log.
func TestReportCommandResultNeverEchoesTheToken(t *testing.T) {
	const token = "super-secret-connection-token"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = io.WriteString(w, "upstream rejected X-K8s-Agent-Token: "+token)
	}))
	defer srv.Close()

	c := NewBackendClient(srv.URL, srv.Client(), "0.1.0-test")
	err := c.ReportCommandResult(context.Background(), "agent-1", token, "cmd-1", "failed", "")
	if err == nil {
		t.Fatal("a 502 must surface as an error")
	}
	if strings.Contains(err.Error(), token) {
		t.Errorf("the connection token leaked into the error: %s", err.Error())
	}
}

// TestRunCommandsReportsEveryOutcomeIncludingUnknownTypes.
//
// The unknown-type case is the one worth protecting: staying silent would
// leave the command in `dispatched` until it expired, and the operator would
// be told nothing at all rather than "your agent is too old for this".
func TestRunCommandsReportsEveryOutcomeIncludingUnknownTypes(t *testing.T) {
	type report struct{ id, status, message string }
	var mu sync.Mutex
	var reports []report

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct{ Status, Message string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		mu.Lock()
		reports = append(reports, report{id: parts[len(parts)-2], status: body.Status, message: body.Message})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"data":{"status":"ok"}}`)
	}))
	defer srv.Close()

	d := Deps{
		Backend:      NewBackendClient(srv.URL, srv.Client(), "0.1.0-test"),
		AgentVersion: "0.1.0-test",
		Logger:       quietLogger(),
	}
	d.runCommands(context.Background(), "agent-1", "tok", []AgentCommand{
		{ID: "cmd-known", Type: "ping"},
		{ID: "cmd-unknown", Type: "definitely-not-a-real-command"},
	})

	mu.Lock()
	defer mu.Unlock()
	if len(reports) != 2 {
		t.Fatalf("every command must be reported, got %d reports", len(reports))
	}
	byID := map[string]report{}
	for _, r := range reports {
		byID[r.id] = r
	}
	if byID["cmd-known"].status != "completed" {
		t.Errorf("ping should complete, got %q", byID["cmd-known"].status)
	}
	if byID["cmd-unknown"].status != "failed" {
		t.Errorf("an unknown type must be reported as failed, got %q", byID["cmd-unknown"].status)
	}
	if !strings.Contains(byID["cmd-unknown"].message, "definitely-not-a-real-command") {
		t.Errorf("the failure must name the type an operator has to look up, got %q", byID["cmd-unknown"].message)
	}
}

// TestRunCommands_ShutdownLeavesUnfinishedWorkForRedelivery pins the other
// half of the reporting contract: what must NOT be reported.
//
// A cancelled context means this pod is going away (SIGTERM during a
// rollout, an eviction), not that the command was a bad one. Reporting a
// command that never ran — or one whose only failure was the cancellation
// itself — turns work the backend would have redelivered to the
// replacement pod into a terminal `failed` the user has to retry by hand.
// Worse, the failure text is "context canceled", which the mapping used to
// render as `timeout`: a verdict about the cluster for something that was
// never asked of it.
//
// Leaving them unreported is safe precisely because every handler is
// idempotent, so it costs one redelivery and nothing else.
func TestRunCommands_ShutdownLeavesUnfinishedWorkForRedelivery(t *testing.T) {
	var mu sync.Mutex
	var reported, started []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		mu.Lock()
		reported = append(reported, parts[len(parts)-2])
		mu.Unlock()
		_, _ = io.WriteString(w, `{"data":{"status":"ok"}}`)
	}))
	defer srv.Close()

	// cancel is rebound per subtest; the handlers below close over it so a
	// command can cancel the batch it is itself running in — the only way
	// to reach the "failed while shutting down" branch, which needs a
	// context that was live when the command started.
	var cancel context.CancelFunc
	record := func(id string) {
		mu.Lock()
		started = append(started, id)
		mu.Unlock()
	}
	handlers["shutdown-ok"] = func(_ context.Context, _ Deps, _ commandSession, cmd AgentCommand) (string, error) {
		record(cmd.ID)
		return "ok", nil
	}
	handlers["shutdown-cancel-then-fail"] = func(_ context.Context, _ Deps, _ commandSession, cmd AgentCommand) (string, error) {
		record(cmd.ID)
		cancel()
		return "", context.Canceled
	}
	defer delete(handlers, "shutdown-ok")
	defer delete(handlers, "shutdown-cancel-then-fail")

	for _, tc := range []struct {
		name         string
		preCancelled bool
		commands     []AgentCommand
		wantStarted  []string
		wantReported []string
	}{
		{
			name:         "a batch collected before the pod started shutting down runs nothing at all",
			preCancelled: true,
			commands: []AgentCommand{
				{ID: "cmd-a1", Type: "shutdown-ok"},
				{ID: "cmd-a2", Type: "shutdown-ok"},
			},
			wantStarted:  nil,
			wantReported: nil,
		},
		{
			name: "only the command that really finished is reported",
			commands: []AgentCommand{
				{ID: "cmd-b1", Type: "shutdown-ok"},
				{ID: "cmd-b2", Type: "shutdown-cancel-then-fail"},
				{ID: "cmd-b3", Type: "shutdown-ok"},
			},
			wantStarted:  []string{"cmd-b1", "cmd-b2"},
			wantReported: []string{"cmd-b1"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mu.Lock()
			reported, started = nil, nil
			mu.Unlock()

			ctx, c := context.WithCancel(context.Background())
			cancel = c
			defer c()
			if tc.preCancelled {
				c()
			}

			var logBuf bytes.Buffer
			d := Deps{
				Backend:      NewBackendClient(srv.URL, srv.Client(), "0.1.0-test"),
				AgentVersion: "0.1.0-test",
				Logger:       log.New(&logBuf, "", 0),
			}
			d.runCommands(ctx, "agent-1", "tok", tc.commands)

			mu.Lock()
			gotStarted, gotReported := slices.Clone(started), slices.Clone(reported)
			mu.Unlock()

			if !slices.Equal(gotStarted, tc.wantStarted) {
				t.Errorf("commands started = %v, want %v", gotStarted, tc.wantStarted)
			}
			if !slices.Equal(gotReported, tc.wantReported) {
				t.Errorf("commands reported = %v, want %v — anything else is a redelivery turned into a hand-retry",
					gotReported, tc.wantReported)
			}
			// The operator has to be able to tell "left for the next pod"
			// from "vanished": leaving a command unreported is only
			// acceptable because it is said out loud.
			if !strings.Contains(logBuf.String(), "redeliver") {
				t.Errorf("the log must say the skipped commands are left for redelivery, got:\n%s", logBuf.String())
			}
		})
	}
}

// TestRunOneCommandContainsAPanic — commands run inline on the heartbeat
// goroutine, so a panicking handler would stop the cluster reporting liveness
// entirely. It must become a `failed` result instead.
func TestRunOneCommandContainsAPanic(t *testing.T) {
	handlers["panic-for-test"] = func(context.Context, Deps, commandSession, AgentCommand) (string, error) {
		panic("boom")
	}
	defer delete(handlers, "panic-for-test")

	d := Deps{AgentVersion: "0.1.0-test", Logger: quietLogger()}
	status, message := d.runOneCommand(context.Background(), commandSession{AgentID: "a", ConnectionToken: "t"}, AgentCommand{ID: "c", Type: "panic-for-test"})
	if status != commandResultFailed {
		t.Fatalf("a panicking handler must report failed, got %q", status)
	}
	if !strings.Contains(message, "panicked") {
		t.Errorf("the message should say it panicked, got %q", message)
	}
}
