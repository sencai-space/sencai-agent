package ws

import (
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// The result of a signed command names the envelope it answers: the frame carries "jti", the id of the envelope this agent
// verified (VULN-38). The platform compares it with the envelope it sealed for that command id, so a result cannot be
// attached to a command it does not belong to. The field is added in ONE place, to the bytes of the frame about to be
// written (annotateJTI), so no result type can forget it; a result with no known envelope (a legacy unsigned frame, a
// scheduled scan) simply has none.

const (
	jtiLedgerCap = 256
	jtiLedgerTTL = 24 * time.Hour
	// jtiKeyUpdate is the ledger key of a self-update: update_result carries no command id.
	jtiKeyUpdate = "update"
)

var reJTI = regexp.MustCompile(`^[0-9a-f]{32}$`)

// resultFrameTypes are the frames that answer one signed command, with the field that holds the command id ("" = the
// single update key).
var resultFrameTypes = map[string]bool{
	"exec_result":            true,
	"runbook_result":         true,
	"update_result":          true,
	"secret_delivery_result": true,
	"patch_preview_result":   true,
	"patch_apply_progress":   true,
	"patch_apply_result":     true,
	"gate_check_result":      true,
}

type jtiEntry struct {
	jti string
	at  time.Time
}

// jtiLedger remembers, for a day, the envelope id of the commands this agent verified. The zero value is ready to use.
type jtiLedger struct {
	mu    sync.Mutex
	m     map[string]jtiEntry
	order []string
	now   func() time.Time
}

func (l *jtiLedger) clock() time.Time {
	if l.now != nil {
		return l.now()
	}
	return time.Now()
}

// record remembers the envelope id of a verified command under its command id (or jtiKeyUpdate).
func (l *jtiLedger) record(key, jti string) {
	if key == "" || !reJTI.MatchString(jti) {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.m == nil {
		l.m = map[string]jtiEntry{}
	}
	if _, ok := l.m[key]; !ok {
		l.order = append(l.order, key)
	}
	l.m[key] = jtiEntry{jti: jti, at: l.clock()}
	for len(l.order) > jtiLedgerCap {
		delete(l.m, l.order[0])
		l.order = l.order[1:]
	}
}

func (l *jtiLedger) lookup(key string) (string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.m[key]
	if !ok || l.clock().Sub(e.at) > jtiLedgerTTL {
		return "", false
	}
	return e.jti, true
}

// annotate adds "jti" to a frame that answers a verified command. The frame is returned unchanged for anything else.
func (l *jtiLedger) annotate(frame []byte) []byte {
	var h struct {
		Type        string `json:"type"`
		ResultID    string `json:"result_id"`
		ExecutionID string `json:"execution_id"`
		CID         string `json:"cid"`
		CommandID   string `json:"command_id"`
		JTI         string `json:"jti"`
	}
	if len(frame) < 2 || frame[len(frame)-1] != '}' || json.Unmarshal(frame, &h) != nil || !resultFrameTypes[h.Type] || h.JTI != "" {
		return frame
	}
	key := ""
	switch {
	case h.Type == "update_result":
		key = jtiKeyUpdate
	case h.ResultID != "":
		key = h.ResultID
	case h.ExecutionID != "":
		key = h.ExecutionID
	case h.CID != "":
		key = h.CID
	case h.CommandID != "":
		key = h.CommandID
	}
	jti, ok := l.lookup(key)
	if !ok {
		return frame
	}
	out := make([]byte, 0, len(frame)+48)
	out = append(out, frame[:len(frame)-1]...)
	if !strings.HasSuffix(string(frame[:len(frame)-1]), "{") {
		out = append(out, ',')
	}
	out = append(out, `"jti":"`...)
	out = append(out, jti...)
	out = append(out, `"}`...)
	return out
}

// writeJSON is conn.WriteJSON with the jti of the answered command added. The caller holds whatever lock protects conn.
func (c *Client) writeJSON(conn *websocket.Conn, msg any) error {
	b, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return conn.WriteMessage(websocket.TextMessage, c.jtis.annotate(b))
}
