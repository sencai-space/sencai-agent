package ws

import (
	"encoding/json"
	"strings"
	"testing"
)

// VULN-32: the heartbeat carries the capacities next to the usage, and leaves them out when they were not measured
// (a zero capacity must never reach the backend as a measurement).
func TestHeartbeatMsgCarriesCapacitiesOnlyWhenMeasured(t *testing.T) {
	full, err := json.Marshal(heartbeatMsg{Type: "heartbeat", MemoryUsedBytes: 1, DiskUsedBytes: 2, MemoryTotalBytes: 8 << 30, DiskTotalBytes: 40 << 30})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(full, &got); err != nil {
		t.Fatal(err)
	}
	if got["memory_total_bytes"] != float64(8<<30) || got["disk_total_bytes"] != float64(40<<30) {
		t.Fatalf("capacities missing from %s", full)
	}

	bare, _ := json.Marshal(heartbeatMsg{Type: "heartbeat", MemoryUsedBytes: 1, DiskUsedBytes: 2})
	if strings.Contains(string(bare), "memory_total_bytes") || strings.Contains(string(bare), "disk_total_bytes") {
		t.Fatalf("an unmeasured capacity must be omitted: %s", bare)
	}
}
