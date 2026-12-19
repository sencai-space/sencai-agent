package ws

import (
	"testing"
	"time"
)

// The first-scan schedule (internal/scanrun.Periodic) starts counting when the agent's
// connection to the gateway first comes up. FirstConnected must stay open until a
// session really connected, close exactly then, and stay closed across reconnects.
func TestFirstConnectedClosesOnTheFirstSuccessfulConnectionOnly(t *testing.T) {
	c := newSpoolClient(t)
	up := c.FirstConnected()
	select {
	case <-up:
		t.Fatal("FirstConnected is closed before any connection")
	case <-time.After(50 * time.Millisecond):
	}

	g := newGateway(t)
	stop, done := session(t, c, g)
	select {
	case <-up:
	case <-time.After(5 * time.Second):
		t.Fatal("FirstConnected did not close after the connection came up")
	}

	// the client may report "connected" a moment before the gateway has registered the connection;
	// kicking earlier would miss it and the session would never end
	g.waitFor(t, "the first connection", func() bool { return g.connections() >= 1 })
	g.kick()
	select {
	case <-done:
	case <-time.After(patchWaitLimit):
		t.Fatal("the session did not end after the gateway closed the connection")
	}
	stop()
	stop2, _ := session(t, c, g)
	defer stop2()
	g.waitFor(t, "the second connection", func() bool { return g.connections() >= 2 })
	select {
	case <-c.FirstConnected():
	default:
		t.Fatal("FirstConnected reopened after a reconnect")
	}
}

func TestFirstConnectedIsTheSameChannelEveryTime(t *testing.T) {
	c := newSpoolClient(t)
	if c.FirstConnected() != c.FirstConnected() {
		t.Fatal("FirstConnected returned two different channels: a waiter would never be woken")
	}
}
