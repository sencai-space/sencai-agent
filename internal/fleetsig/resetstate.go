package fleetsig

// ResetLocal clears what `sencai-agent signing reset` is allowed to clear: the seen
// set, the version high-water marks, the leases, the quarantine order and the fence.
// It keeps the trust state (revocations, epoch, added keys), the organisation pin and
// the minimum version: dropping a revocation would trust a leaked key again. It
// never touches the latch; only the separate, explicit unlock does.
func ResetLocal(st *State) {
	st.Seen = map[string]int64{}
	st.HW = map[string]int64{}
	st.HWKid = map[string]string{}
	st.Hash = map[string]string{}
	st.LastQ = 0
	st.Fence = 0
	st.Caps = nil
	st.Probes = nil
}
