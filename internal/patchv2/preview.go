package patchv2

import (
	"context"
	"time"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

// PreviewResult is the body of a patch_preview_result without the message envelope (type,
// agent_id, cid, result_seq, final); the websocket handler adds those (fix-design 7.5).
type PreviewResult struct {
	Status              string        `json:"status"`
	Reason              string        `json:"reason"`
	PkgMgr              string        `json:"pkg_mgr"`
	GeneratedAt         string        `json:"generated_at"`
	Refreshed           bool          `json:"refreshed"`
	Items               []ItemOutcome `json:"items"`
	Deps                []Dep         `json:"deps"`
	Installs            int           `json:"installs"`
	Upgrades            int           `json:"upgrades"`
	Removals            int           `json:"removals"`
	Held                []string      `json:"held"`
	DownloadBytes       int64         `json:"download_bytes"`
	InstallDeltaBytes   int64         `json:"install_delta_bytes"`
	EstimatedSeconds    int           `json:"estimated_seconds"`
	KernelInTransaction bool          `json:"kernel_in_transaction"`
	ExcludedHits        []string      `json:"excluded_hits"`
	TxnHash             string        `json:"txn_hash"`
}

// Preview statuses (fix-design 7.5).
const (
	StatusCompleted = "completed"
	StatusRefused   = "refused"
	StatusFailed    = "failed"
)

// Limits of the wire message.
const (
	maxPreviewDeps  = fleetsig.MaxAllowDeps
	updateTimeout   = 120 * time.Second
	simulateTimeout = 5 * time.Minute
)

// Preview simulates the transaction of a verified patch_preview command. It installs
// nothing: with Refresh it runs `apt-get update` (package lists only) and then `apt-get -s`.
func (d *Driver) Preview(ctx context.Context, a fleetsig.PatchPreviewArgs, now func() time.Time) PreviewResult {
	res := PreviewResult{
		PkgMgr: fleetsig.PkgMgrApt, Items: []ItemOutcome{}, Deps: []Dep{}, Held: []string{}, ExcludedHits: []string{},
	}
	if a.Refresh {
		uctx, cancel := context.WithTimeout(ctx, updateTimeout)
		out, err := d.Run.Run(uctx, Cmd{Name: "apt-get", Args: []string{"update", "-qq"}})
		cancel()
		res.GeneratedAt = now().UTC().Format(time.RFC3339)
		if err != nil || out.ExitCode != 0 {
			res.Status, res.Reason = StatusFailed, ReasonUpdateFailed
			return res
		}
		res.Refreshed = true
	}
	sctx, cancel := context.WithTimeout(ctx, simulateTimeout)
	defer cancel()
	v, err := d.Evaluate(sctx, Input{Items: a.Items, Origin: a.Origin, Exclude: a.Exclude})
	res.GeneratedAt = now().UTC().Format(time.RFC3339)
	if err != nil {
		res.Status, res.Reason = StatusFailed, ReasonSimulationFailed
		return res
	}
	res.Items = v.Items
	if len(v.Deps) > maxPreviewDeps {
		// The apply command can carry 400 allowed dependencies at most: a bigger transaction
		// could never be approved, so it is refused here, not cut off silently.
		res.Deps = v.Deps[:maxPreviewDeps]
		if v.Refusal == "" {
			v.Refusal = ReasonTransactionGrew
		}
	} else {
		res.Deps = v.Deps
	}
	res.Installs, res.Upgrades, res.Removals = v.Installs, v.Upgrades, v.Removals
	res.Held, res.ExcludedHits = capNames(v.Held), capNames(v.ExcludedHits)
	res.DownloadBytes, res.InstallDeltaBytes, res.EstimatedSeconds = v.DownloadBytes, v.InstallDeltaBytes, v.EstimatedSeconds
	res.KernelInTransaction, res.TxnHash = v.KernelInTransaction, v.TxnHash
	if v.OK() {
		res.Status = StatusCompleted
	} else {
		res.Status, res.Reason = StatusRefused, v.Refusal
	}
	return res
}

// capNames cuts a name list to the 400 the backend keeps.
func capNames(n []string) []string {
	if len(n) > maxPreviewDeps {
		return n[:maxPreviewDeps]
	}
	return n
}
