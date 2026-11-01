// Package k8s implements the client-side logic for the in-cluster
// Kubernetes fleet monitoring agent (cmd/k8sagent): env-derived
// configuration (config.go), the register/heartbeat HTTP contract against
// sencai-backend (client.go), cluster metrics collection via client-go
// (collector.go), and the register→heartbeat lifecycle loop (agent.go).
// cmd/k8sagent/main.go is a thin wrapper that supplies the real in-cluster
// ServiceAccount credentials (rest.InClusterConfig) and os.Getenv — every
// exported type/function here takes its dependencies as parameters so
// tests substitute an httptest.Server for the backend and
// k8s.io/client-go/kubernetes/fake for the cluster (see each file's own
// *_test.go).
//
// This package exists to close a real, previously-undetected gap:
// k8s-agent's DaemonSet (../k8s-agent, a sibling repo) has always deployed
// ghcr.io/sencai-space/sencai-agent — the HOST-fleet binary (see
// cmd/enroll.go/cmd/start.go, which enroll into agent-gateway over mTLS, a
// completely different protocol) — and set four env vars (SENCAI_API_URL,
// SENCAI_CLUSTER_NAME, SENCAI_ORGANISATION_ID, SENCAI_REGISTRATION_TOKEN)
// that binary has never once read: os.Getenv("SENCAI_PUSHGATEWAY_URL") is,
// and remains, the only env var referenced anywhere in that binary's
// source. The DaemonSet has therefore always deployed a container that
// starts, stays Running, and does nothing at all — see this repo's
// CLAUDE.md for the finding this package closes, and
// cmd/k8sagent/main.go's own doc comment for the new build target that
// ships this code.
//
// Server contract (do not guess it — verified 2026-08-08 directly against
// sencai-backend/internal/k8sagent/{types.go,handler.go} and the
// authoritative live example, sencai-e2e/tests/fleet/FLT-17.spec.ts):
//
//   - POST {API}/api/v1/k8s-agents/register — registrationToken travels in
//     the JSON body, never a header. No auth header of any kind on this
//     call. Response envelope is {"data":{"agentId":...,
//     "connectionToken":...,"clusterName":...}}.
//   - POST {API}/api/v1/k8s-agents/{agentId}/heartbeat — authenticated by
//     the per-record X-K8s-Agent-Token header (the connectionToken from
//     register, NOT the registration token, NOT Authorization). A
//     mismatched/stale token is existence-oracle-safe: the handler
//     collapses "no such agent" and "agent exists but token doesn't
//     match" into an identical 404 (see HeartbeatHandler's own doc
//     comment) — it does not return 401/403 the way a conventional
//     bearer-auth API might. This package treats 404 as the primary
//     real-world "re-register" signal and 401/403 as defense-in-depth,
//     see client.go's ErrHeartbeatTokenInvalid doc comment.
//
// # Identity persistence (identity.go) — closes a second, related gap
//
// Closing the "never even tried to register" gap above left a second,
// quieter one: with no persisted state, EVERY restart of this process —
// not just the first one ever — called Register again, no matter the
// cause (rollout, node drain, OOM kill, eviction, ...). Two consequences:
// (1) the one-time registration token (SENCAI_REGISTRATION_TOKEN) has a
// TTL — default 24h, capped at 7 days server-side, see sencai-backend's
// internal/k8sagent/regtoken.go — so a restart after that window expired
// made Register fail permanently (a 4xx, RegisterError.Permanent()==true)
// and the process exit non-zero with no way to recover on its own:
// CrashLoopBackOff forever. (2) every restart, successful or not, minted a
// brand-new cluster record server-side (the server-side half of this
// problem is out of this package's scope — see the task that closed this
// gap for the server-side dedup fix), duplicating the same physical
// cluster in the fleet view.
//
// Run now persists the agentId+connectionToken pair a successful
// Register/re-Register returns into a Kubernetes Secret in this agent's
// own namespace (identity.go's LoadIdentity/SaveIdentity — never on disk;
// the pod's root filesystem is read-only and only /tmp, an emptyDir, is
// writable, neither of which survives a restart) and reads it back FIRST
// on every start, registering only when no valid identity is found. A
// heartbeat that comes back ErrHeartbeatTokenInvalid (the persisted
// identity turned out to be stale — the backend record was deleted,
// database restored, etc.) still re-registers, but that path is now
// bounded (see agent.go's own maxReRegistrationAttempts/
// ReRegistrationCooldown) rather than able to retry once per
// HeartbeatInterval forever.
//
// # Secret Injection (k8s_secret.apply / k8s_secret.delete)
//
// Opt-in (SENCAI_SECRET_INJECTION_ENABLED plus a namespace list, config.go).
// The agent writes one key of one Kubernetes Secret on the platform's
// behalf, or removes it again. The command carries identifiers only; the
// value is pulled at execution time from the backend's material route,
// sealed to an X25519 key generated for that one command (material.go,
// seal.go). Ownership is decided from metadata alone before any Secret data
// is read (secretmeta.go), and only Secrets carrying this agent's ownership
// contract are ever modified (secretinject.go). The heartbeat carries a
// capability report — enabled, namespaces, RBAC verified by
// SelfSubjectAccessReview (capability.go) — so the platform knows what this
// agent will actually do.
//
// # Cluster inventory (inventory*.go)
//
// Opt-in (SENCAI_INVENTORY_ENABLED, inventory_config.go). The agent lists nodes, namespaces, running pods (aggregated to
// workloads and their container images), network policies, ingresses and optionally RBAC bindings and Argo CD
// Applications, projects every object down to an allowlist (inventory_project.go: the API's JSON is decoded into structs
// that have no field for env, args, volumes, annotations or secret references), and uploads the result on its own
// endpoint and cadence, separate from the heartbeat, as a begin / chunk / commit snapshot (inventory_wire.go,
// inventory_chunk.go, inventory_client.go). The runner (inventory.go) has its own goroutine and never touches Health;
// the heartbeat carries only a capability report. With the feature off there is no goroutine and no request.
package k8s
