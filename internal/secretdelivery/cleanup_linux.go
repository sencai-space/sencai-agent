//go:build linux

package secretdelivery

import (
	"context"
	"slices"
)

// RevokeCleanup removes everything this agent delivered (contract §5.10),
// before a revoke wipes /etc/sencai-agent. It runs only when snap is usable
// and cleanup_on_revoke is true; the caller additionally requires the
// secret:deliver capability. For every applied or incomplete manifest entry it
// runs the delete logic of §5.7/§5.8 — a unit's variables in one pass, so the
// unit is reloaded and restarted once — within RevokeCleanupBudget. No
// results are sent; each outcome is logged with the injection id and the
// code only, never the message.
//
// Reach, measured on the platform side: the revoke frame is pushed only on a
// LIVE connection (the gateway's status poll), and a revoked agent never
// reconnects. An agent that is offline when it is revoked never runs this,
// and deleting an agent pushes nothing at all.
func (h *Host) RevokeCleanup(ctx context.Context, snap PolicySnapshot) []CleanupResult {
	if !snap.Usable() || !snap.Policy.CleanupOnRevoke {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, RevokeCleanupBudget)
	defer cancel()

	m, err := h.manifest.read()
	if err != nil {
		h.logf("secretdelivery: revoke cleanup skipped: %s", ManifestUnreadableError)
		return nil
	}
	var results []CleanupResult
	record := func(id string, code Code) {
		results = append(results, CleanupResult{SecretInjectionID: id, Code: code})
		h.logf("secretdelivery: revoke cleanup of injection %s: %s", id, code)
	}

	units := map[string][]envRemoval{}
	for _, id := range m.sortedEntryIDs() {
		e := m.Entries[id]
		if !e.holdsTarget() {
			continue
		}
		if e.Method == MethodEnvVar {
			units[e.Unit] = append(units[e.Unit], envRemoval{id: id, name: e.Name, restart: e.Restart, generation: e.Generation})
			continue
		}
		if ctx.Err() != nil {
			record(id, CodeTimeout)
			continue
		}
		p := HostDeletePayload{V: HostPayloadVersion, SecretInjectionID: id, Method: MethodFile, Path: e.Path, Generation: e.Generation}
		record(id, h.deleteFile(ctx, snap.Policy, p, e).Code)
	}

	unitNames := make([]string, 0, len(units))
	for u := range units {
		unitNames = append(unitNames, u)
	}
	slices.Sort(unitNames)
	for _, unit := range unitNames {
		removals := units[unit]
		code := CodeTimeout
		if ctx.Err() == nil {
			if oerr := h.systemdCheck(); oerr != nil {
				code = oerr.code
			} else {
				code = h.removeEnvVars(ctx, snap.Policy, unit, removals).Code
			}
		}
		for _, r := range removals {
			record(r.id, code)
		}
	}
	return results
}
