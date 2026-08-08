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
package k8s
