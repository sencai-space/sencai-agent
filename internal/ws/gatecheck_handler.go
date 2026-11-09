package ws

import "github.com/sencai/sencai-agent/internal/fleetsig"

// handleGateCheck is the VM-A02 stub of the gate_check handler; VM-A07 replaces the body
// (internal/gatecheck executes the checks). It answers refused until then.
func (c *Client) handleGateCheck(cmd *fleetsig.Command, a fleetsig.GateCheckArgs) {
	c.refuseFix("gate_check_result", cmd.CID, a.Phase, capGateCheck)
}
