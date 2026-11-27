package fleetsig

// Reason is the stable machine-readable code of a rejection. Only these strings
// ever reach a log line, a metric label or a command_status report; text taken
// from an envelope never does.
type Reason string

// The reasons below are the single list shared by the verifier, command_status
// and the metrics. The first group is covered by the golden vectors; the last
// five are local decisions of the agent.
const (
	FrameTooLarge          Reason = "frame_too_large"
	BadFrame               Reason = "bad_frame"
	UnsupportedVersion     Reason = "unsupported_version"
	UnknownKID             Reason = "unknown_kid"
	KeyRevoked             Reason = "key_revoked"
	KeyNotYetValid         Reason = "key_not_yet_valid"
	KeyExpired             Reason = "key_expired"
	BadSignature           Reason = "bad_signature"
	BadPayload             Reason = "bad_payload"
	KIDMismatch            Reason = "kid_mismatch"
	KindNotAllowedForKey   Reason = "kind_not_allowed_for_key"
	ScopeViolation         Reason = "scope_violation"
	WrongAgent             Reason = "wrong_agent"
	WrongOrg               Reason = "wrong_org"
	NotYetValid            Reason = "not_yet_valid"
	Expired                Reason = "expired"
	TTLTooLong             Reason = "ttl_too_long"
	VerInFuture            Reason = "ver_in_future"
	BeforeReset            Reason = "before_reset"
	Replay                 Reason = "replay"
	ReplayStoreFull        Reason = "replay_store_full"
	StaleVersion           Reason = "stale_version"
	VersionConflict        Reason = "version_conflict"
	StaleOrder             Reason = "stale_order"
	StaleEpoch             Reason = "stale_epoch"
	WouldOrphanRoots       Reason = "would_orphan_roots"
	InsufficientSignatures Reason = "insufficient_signatures"
	UnsignedRefused        Reason = "unsigned_refused"

	// Local decisions of the agent, not part of the golden vectors.
	StateUnavailable     Reason = "state_unavailable"
	AgentUpdating        Reason = "agent_updating"
	DowngradeRefused     Reason = "downgrade_refused"
	UpdateHashMismatch   Reason = "update_hash_mismatch"
	RecipientKeyMismatch Reason = "rpk_mismatch"

	// gateway_ca (VULN-61): the set is not a valid set of CA certificates, or it would leave the agent without a CA that verifies the gateway.
	BadCASet         Reason = "bad_ca_set"
	WouldLoseGateway Reason = "would_lose_gateway"
)

// AllReasons lists every reason, for tests and metric pre-registration.
var AllReasons = []Reason{
	FrameTooLarge, BadFrame, UnsupportedVersion, UnknownKID, KeyRevoked, KeyNotYetValid, KeyExpired,
	BadSignature, BadPayload, KIDMismatch, KindNotAllowedForKey, ScopeViolation, WrongAgent, WrongOrg,
	NotYetValid, Expired, TTLTooLong, VerInFuture, BeforeReset, Replay, ReplayStoreFull, StaleVersion,
	VersionConflict, StaleOrder, StaleEpoch, WouldOrphanRoots, InsufficientSignatures, UnsignedRefused,
	StateUnavailable, AgentUpdating, DowngradeRefused, UpdateHashMismatch, RecipientKeyMismatch,
	BadCASet, WouldLoseGateway,
}
