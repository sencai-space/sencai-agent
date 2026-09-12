package k8s

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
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
	got, err := c.Heartbeat(context.Background(), "agent-1", "tok", Metrics{}, "0.1.0-test", nil)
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
		got, err := c.Heartbeat(context.Background(), "agent-1", "tok", Metrics{}, "", nil)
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
