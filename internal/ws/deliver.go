package ws

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"path/filepath"
	"time"

	"github.com/gorilla/websocket"

	"github.com/sencai/sencai-agent/internal/spool"
)

// Reliable delivery of scan results (inventory v2, "Agent delivery").
//
// inventory_result, patch_scan_result and cis_scan_result come from scans that run
// once a day. A scan that finishes while the agent has no connection to the gateway
// (the gateway is restarting, the proxy is down, the link flaps) used to be dropped,
// and the platform then saw the previous day's data until the next scan. Now such a
// result is written to a small on-disk spool (internal/spool) and sent right after
// the next successful connect.
//
// What this does NOT give you, and nothing here pretends to: there is no end-to-end
// acknowledgement in this wave. The gateway relays a result to sencai-backend
// fire-and-forget and never answers the agent, so the only fact the agent can know is
// that the WebSocket write succeeded. That is what "delivered" means in this file:
// the frame was handed to the connection. A result lost between the connection and
// the backend (gateway down at that instant, backend rejecting it) is not resent;
// the next daily scan replaces it. A crash between a successful write and removing
// the spool file sends that result a second time after the restart: the same data
// again, never an older result after a newer one.

// maxResultFrameBytes is the largest result frame the agent will write. It equals
// agent-gateway's default read limit (WS_MAX_MESSAGE_BYTES, 4 MiB); a larger frame
// makes the gateway close the connection, and a result that did that once would do
// it again on every reconnect from the spool. It is also the contract's ceiling for
// a whole inventory message.
const maxResultFrameBytes = 4 << 20

// deliverResult sends one scan result, or keeps it for the next connection.
//
// deliverMu makes "write, then clear any older spooled result of this kind" one step
// with respect to the flush that follows a connect, so an older spooled result can
// never be sent after a newer live one, and a result is never sent twice.
func (c *Client) deliverResult(kind spool.Kind, msg any) {
	payload, err := json.Marshal(msg)
	if err != nil {
		log.Printf("ws: %s: cannot encode the result, dropped: %v", kind, err)
		return
	}
	if len(payload) > maxResultFrameBytes {
		log.Printf("ws: %s: result is %d bytes, over the gateway's %d byte message limit, dropped",
			kind, len(payload), maxResultFrameBytes)
		return
	}

	c.deliverMu.Lock()
	defer c.deliverMu.Unlock()

	err = c.writeRaw(payload)
	if err == nil {
		// Handed to the connection. This is the delivery point: there is no
		// acknowledgement from the gateway or the backend to wait for (see the
		// comment at the top of this file). Anything still spooled for this kind is
		// older than what was just sent.
		c.dropSpooled(kind)
		return
	}
	if errors.Is(err, errNotConnected) {
		log.Printf("ws: %s: no connection to the gateway", kind)
	} else {
		log.Printf("ws: %s: send failed: %v", kind, err)
	}
	c.spoolResult(kind, payload)
}

// spoolResult keeps payload as the newest result of kind for the next connection.
func (c *Client) spoolResult(kind spool.Kind, payload []byte) {
	if c.spool == nil {
		log.Printf("ws: %s: result dropped (no spool configured)", kind)
		return
	}
	if err := c.spool.Put(kind, payload); err != nil {
		log.Printf("ws: %s: could not keep the result for the next connection, dropped: %v", kind, err)
		return
	}
	log.Printf("ws: %s: not delivered, kept for the next connection", kind)
}

// dropSpooled removes an older spooled result of kind after a newer one went out.
func (c *Client) dropSpooled(kind spool.Kind) {
	if c.spool == nil {
		return
	}
	if err := c.spool.Remove(kind); err != nil {
		log.Printf("ws: %s: could not remove the older spooled result: %v", kind, err)
	}
}

// writeRaw writes an already encoded frame, serialised with every other outbound
// write by c.mu, like writeFrame.
func (c *Client) writeRaw(payload []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return errNotConnected
	}
	if err := c.conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return err
	}
	return c.conn.WriteMessage(websocket.TextMessage, payload)
}

// resultCapability is the capability under which a kind may be uploaded: the same
// grant the Send*Result methods check before a result is produced for the gateway.
func resultCapability(kind spool.Kind) string {
	switch kind {
	case spool.KindInventory:
		return "inventory:scan"
	case spool.KindPatchScan:
		return "patch_management:scan"
	case spool.KindCISScan:
		return "cis:scan"
	}
	return ""
}

// flushSpool sends what the spool holds, oldest first, once per connection. It is
// started by runOnce right after the connection is up and holds deliverMu for its
// whole run, so a scan that finishes meanwhile waits and goes out after it.
//
// A spooled result is checked again before it leaves the host: the capability must
// still be granted (deny-by-default, a revoked grant means nothing is uploaded), it
// must belong to this agent id (the agent may have been enrolled anew since), and
// it must fit the gateway's frame limit. One that fails is discarded, not kept: it
// would fail the same way next time.
func (c *Client) flushSpool(ctx context.Context) {
	if c.spool == nil {
		return
	}
	c.deliverMu.Lock()
	defer c.deliverMu.Unlock()

	kinds, err := c.spool.Pending()
	if err != nil {
		log.Printf("ws: spool: cannot list pending results: %v", err)
		return
	}
	for _, kind := range kinds {
		if ctx.Err() != nil {
			return
		}
		payload, ok, err := c.spool.Get(kind)
		if err != nil {
			log.Printf("ws: spool: cannot read the %s result: %v", kind, err)
			return
		}
		if !ok {
			continue // unusable file, already discarded and logged by the spool
		}
		if reason := c.rejectSpooled(kind, payload); reason != "" {
			log.Printf("ws: spool: discarding the %s result: %s", kind, reason)
			c.dropSpooled(kind)
			continue
		}
		if err := c.writeRaw(payload); err != nil {
			log.Printf("ws: spool: %s result kept, connection lost while resending: %v", kind, err)
			return
		}
		// Delivery point, as in deliverResult: the write succeeded.
		log.Printf("ws: spool: resent the %s result kept while offline", kind)
		if err := c.spool.Remove(kind); err != nil {
			log.Printf("ws: spool: could not remove the %s result after sending it (it will be sent again): %v", kind, err)
		}
	}
}

// rejectSpooled returns why a spooled payload must not be sent now, "" if it may.
func (c *Client) rejectSpooled(kind spool.Kind, payload []byte) string {
	if len(payload) > maxResultFrameBytes {
		return "it is over the gateway's message limit"
	}
	if want := resultCapability(kind); want == "" || !hasCapability(c.effectiveCaps(), want) {
		return "the agent no longer holds the " + resultCapability(kind) + " capability"
	}
	var head struct {
		AgentID string `json:"agent_id"`
	}
	if err := json.Unmarshal(payload, &head); err != nil || head.AgentID != c.cfg.AgentID {
		return "it was produced for a different agent id"
	}
	return ""
}

// spoolPath is the spool directory for the state directory of configPath.
func spoolPath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), spool.DirName)
}
