package k8s

import (
	"context"
	"fmt"
	"time"
)

// Command execution for the in-cluster agent.
//
// The agent has no inbound network path — it lives inside a customer's
// cluster, frequently behind egress-only network policy — so anything the
// platform wants done arrives on a connection the agent opened itself. It
// already opens one every heartbeat, so commands ride that response. See
// sencai-backend's internal/k8sagent/schema_commands.sql for the queue side.
//
// # The contract every handler must satisfy: idempotence
//
// Delivery is at-least-once. The backend marks a command dispatched when it
// hands it over, not when it succeeds, and re-offers anything it never got a
// result for. A pod evicted between collecting and reporting therefore sees
// the same command again on a later tick — so **running a command twice must
// be indistinguishable from running it once**.
//
// The alternative (mark done on dispatch) would lose commands silently on
// every eviction, and for reconcile-shaped work a secret that was supposed to
// be written and silently was not looks exactly like one that was.
//
// # Why failures are reported rather than retried here
//
// A handler that fails reports `failed` and stops. It does not retry locally,
// because the agent cannot tell a transient failure from a permanent one, and
// a local retry loop would turn one bad command into a tight loop against the
// Kubernetes API. The backend owns the retry decision — it has the dispatch
// count, the history and the operator looking at it.

// commandTimeout bounds a single command. Generous, because applying a
// manifest against a slow API server is legitimately not instant — but
// bounded, because a handler that hangs forever would stop the heartbeat
// (commands run inline on the heartbeat goroutine) and the cluster would be
// reported unreachable for a reason that has nothing to do with reachability.
const commandTimeout = 2 * time.Minute

const (
	commandResultCompleted = "completed"
	commandResultFailed    = "failed"
)

// commandSession is the identity a batch of commands runs under: the agent
// id and connection token the heartbeat that delivered them used. Handlers
// that call back to the backend (k8s_secret.apply fetches its value) need
// both; the token is a live credential and must never appear in a result
// message or a log line.
type commandSession struct {
	AgentID         string
	ConnectionToken string
}

// commandHandler executes one command type. The returned string is the
// human-facing result message; it is written to an append-only audit trail,
// so it must never contain secret material.
type commandHandler func(ctx context.Context, d Deps, s commandSession, cmd AgentCommand) (string, error)

// handlers is the dispatch table.
//
// `ping` is deliberately not a placeholder: it is the one command that
// proves the whole channel — enqueue, collect, execute, report — without
// touching a single cluster resource. An operator debugging "is this agent
// actually listening?" needs exactly that, and needs it to be safe to run
// against production.
//
// The k8s_secret.* handlers are secretinject.go. They run only when the
// operator opted in (SENCAI_SECRET_INJECTION_ENABLED plus a namespace
// list); otherwise they answer refused_disabled without touching anything.
var handlers = map[string]commandHandler{
	"ping": func(_ context.Context, d Deps, _ commandSession, _ AgentCommand) (string, error) {
		return fmt.Sprintf("pong from agent %s", d.AgentVersion), nil
	},
	commandTypeK8sSecretApply:  secretCommand(handleK8sSecretApply),
	commandTypeK8sSecretDelete: secretCommand(handleK8sSecretDelete),
}

// runCommands executes a batch and reports each outcome.
//
// Every command is reported, including ones this agent does not understand —
// an unknown type is a `failed` result naming the type, not silence. Silence
// would leave the command in `dispatched` until it expired, and the operator
// would be told nothing at all rather than "your agent is too old for this".
//
// Progress is marked before each command. A full batch (up to ten commands,
// each bounded by its own timeout plus a 15s report) can legitimately take
// longer than the liveness window, and a busy agent must never read as a
// wedged one to the kubelet.
//
// # Shutdown mid-batch
//
// When ctx is cancelled (SIGTERM during a rollout or an eviction), the
// commands this pod has not started, and a command that FAILED while the
// cancellation was in effect, are deliberately left unreported. Such a
// failure is almost always the cancellation itself ("context canceled" on
// the first network call), not a verdict on the command, and reporting it
// would turn a command the backend would have redelivered to the
// replacement pod into a terminal failure the user has to retry by hand.
// Leaving it is safe because every handler is idempotent (see above): a
// write that was in flight is simply seen again, and settled, on
// redelivery. A command that COMPLETED is still reported, on a context
// detached from the shutdown, so work that really happened is recorded.
func (d Deps) runCommands(ctx context.Context, agentID, connectionToken string, commands []AgentCommand) {
	session := commandSession{AgentID: agentID, ConnectionToken: connectionToken}
	for i, cmd := range commands {
		if ctx.Err() != nil {
			d.Logger.Printf("shutting down: %d command(s) of this batch not started; not reported, so the backend redelivers them",
				len(commands)-i)
			return
		}
		d.Health.MarkProgress()
		status, message := d.runOneCommand(ctx, session, cmd)

		if status == commandResultFailed && ctx.Err() != nil {
			d.Logger.Printf("command %s (%s) failed while the agent was shutting down (%s); not reported, left for redelivery",
				cmd.ID, cmd.Type, message)
			continue
		}

		// A separate, short-lived context for the report: if ctx is already
		// cancelled (the pod is shutting down), a command that completed
		// still has a chance to be recorded instead of being redone.
		reportCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		err := d.Backend.ReportCommandResult(reportCtx, agentID, connectionToken, cmd.ID, status, message)
		cancel()
		if err != nil {
			// Not fatal and not retried here — the backend re-offers
			// anything it never got a result for, so a lost report costs one
			// redelivery, which handlers already have to tolerate.
			d.Logger.Printf("command %s (%s) finished as %s but the result could not be reported: %v",
				cmd.ID, cmd.Type, status, err)
			continue
		}
		d.Logger.Printf("command %s (%s): %s — %s", cmd.ID, cmd.Type, status, message)
	}
}

// runOneCommand runs a single handler and converts its outcome into the
// (status, message) pair the backend expects. Never panics out: a handler
// that panics would take the heartbeat goroutine with it and the cluster
// would stop reporting liveness entirely.
func (d Deps) runOneCommand(ctx context.Context, s commandSession, cmd AgentCommand) (status, message string) {
	defer func() {
		if rec := recover(); rec != nil {
			status = commandResultFailed
			message = fmt.Sprintf("handler for %q panicked: %v", cmd.Type, rec)
			d.Logger.Printf("PANIC in command handler %q (%s): %v", cmd.Type, cmd.ID, rec)
		}
	}()

	handler, ok := handlers[cmd.Type]
	if !ok {
		return commandResultFailed, fmt.Sprintf(
			"this agent (version %s) has no handler for command type %q — it is either too old for this command or the type is wrong",
			d.AgentVersion, cmd.Type)
	}

	runCtx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()

	msg, err := handler(runCtx, d, s, cmd)
	if err != nil {
		return commandResultFailed, err.Error()
	}
	if msg == "" {
		msg = "ok"
	}
	return commandResultCompleted, msg
}
