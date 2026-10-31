package ws

import (
	"encoding/json"
	"fmt"

	"github.com/sencai/sencai-agent/internal/inventory"
)

// maxInventoryMessageBytes is agent-gateway's read limit for one frame
// (WS_MAX_MESSAGE_BYTES, 4 MiB); a larger frame closes the connection.
const maxInventoryMessageBytes = 4 << 20

// EncodeInventoryResult builds the exact inventory_result frame the agent
// sends (contract inventory-v2): the scan result is brought within the
// contract limits (inventory.Limit) and, when the encoded message is still
// larger than the gateway accepts, the package list is cut until it fits and
// Error names the cut. The same bytes are printed by `sencai-agent inventory`.
func EncodeInventoryResult(agentID string, result inventory.ScanResult) ([]byte, error) {
	base := inventory.Limit(result)
	cur := base
	for attempt := 0; attempt < 8; attempt++ {
		b, err := json.Marshal(inventoryResultMsg{
			Type:       "inventory_result",
			AgentID:    agentID,
			ScanResult: cur,
		})
		if err != nil {
			return nil, err
		}
		if len(b) <= maxInventoryMessageBytes {
			return b, nil
		}
		if len(base.Packages) == 0 {
			break
		}
		// Keep a share of the packages proportional to how far over the limit
		// the message is, with a margin; the loop converges in a few rounds.
		keep := int(float64(len(cur.Packages)) * float64(maxInventoryMessageBytes) / float64(len(b)) * 0.95)
		if keep >= len(cur.Packages) {
			keep = len(cur.Packages) - 1
		}
		cur = inventory.TruncatePackages(base, keep)
	}
	return nil, fmt.Errorf("inventory message does not fit %d bytes", maxInventoryMessageBytes)
}
