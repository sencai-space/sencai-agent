package ws

import (
	"log"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

// Patch v2 handlers (controlled fix, VM-A02 provides the signatures and these refusal
// stubs; VM-A01 replaces the bodies of handlePatchPreview and handlePatchApply, VM-A07 the
// body of handleGateCheck in gatecheck_handler.go).
//
// The verified command reaches them only through dispatchSigned: the three kinds have no
// unsigned form. The real handlers MUST run on c.rootContext(), never on the connection
// context, so a reconnect does not cancel an apply. Until they exist every call answers
// refused/not_implemented, or capability_missing when the local capability is not held,
// and does nothing to the host.

// Capabilities the three kinds need locally (checked against the effective set, so a lapsed
// lease or a revoked grant stops them). The signature does not replace this check.
const (
	capPatchPreview = "patch_management:scan"
	capPatchApply   = "patch_management:apply"
	capGateCheck    = "patch_management:gate"
)

// Stable refusal reasons used by the stubs (fix-design 8.2).
const (
	reasonCapabilityMissing = "capability_missing"
	reasonNotImplemented    = "not_implemented"
)

// fixRefusalMsg is the final message of a refused patch_preview, patch_apply or gate_check
// (flat JSON; the gateway replaces agent_id with the id of the mTLS certificate).
type fixRefusalMsg struct {
	Type      string `json:"type"`
	AgentID   string `json:"agent_id"`
	CID       string `json:"cid"`
	ResultSeq int    `json:"result_seq"`
	Final     bool   `json:"final"`
	Phase     string `json:"phase,omitempty"` // gate_check_result only
	Status    string `json:"status"`
	Reason    string `json:"reason"`
}

// refuseFix reports a final refusal for the named result type.
func (c *Client) refuseFix(msgType, cid, phase, capNeeded string) {
	reason := reasonNotImplemented
	if !hasCapability(c.effectiveCaps(), capNeeded) {
		reason = reasonCapabilityMissing
	}
	log.Printf("ws: %s: cid=%s refused: %s", msgType, trimLog(cid), reason)
	c.sendResult(msgType, fixRefusalMsg{
		Type: msgType, AgentID: c.cfg.AgentID, CID: cid, ResultSeq: 1, Final: true, Phase: phase,
		Status: "refused", Reason: reason,
	})
}

func (c *Client) handlePatchPreview(cmd *fleetsig.Command, a fleetsig.PatchPreviewArgs) {
	c.refuseFix("patch_preview_result", cmd.CID, "", capPatchPreview)
}

func (c *Client) handlePatchApply(cmd *fleetsig.Command, a fleetsig.PatchApplyArgs) {
	c.refuseFix("patch_apply_result", cmd.CID, "", capPatchApply)
}
