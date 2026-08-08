package k8s

import (
	"context"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// This file closes the gap described in this package's own doc comment
// history and CLAUDE.md: before it existed, Run started from zero on every
// restart — pod rollout, node drain, OOM kill, eviction, anything — calling
// Register again every time. The one-time registration token this agent is
// configured with (SENCAI_REGISTRATION_TOKEN) has a TTL (default 24h,
// capped at 7 days server-side — see sencai-backend's
// internal/k8sagent/regtoken.go), so a restart after that window expires
// made Register fail permanently (a 4xx RegisterError, Permanent()==true)
// and the whole process exit non-zero — CrashLoopBackOff with no way to
// recover on its own. Every restart, successful or not, also minted a
// brand-new cluster record server-side, duplicating the same cluster in
// the fleet view.
//
// LoadIdentity/SaveIdentity persist the agentId+connectionToken pair a
// successful Register (or re-Register, see agent.go's own
// ErrHeartbeatTokenInvalid handling) returns, in a Kubernetes Secret in
// this agent's own namespace — never on disk (the pod runs with
// readOnlyRootFilesystem: true and only /tmp, an emptyDir, is writable,
// which does not survive a restart either way). The Secret survives a pod
// restart because Kubernetes Secrets are cluster-persisted objects, not
// pod-local state.

// secretKeyAgentID/secretKeyConnectionToken are the two keys this agent
// ever reads or writes on its identity Secret.
const (
	secretKeyAgentID         = "agentId"
	secretKeyConnectionToken = "connectionToken"
)

// defaultIdentityNamespace matches sencai-backend's own server-side
// default for an omitted registration namespace (see config.go's own
// Namespace field doc comment) — used only as a last-resort fallback here;
// every real deployment artifact (Helm chart's configmap.yaml, the flat
// manifest) always sets SENCAI_NAMESPACE explicitly to the exact namespace
// the pod itself runs in, so this path is not expected to be exercised in
// practice.
const defaultIdentityNamespace = "sencai-system"

// Identity is the agentId + connectionToken pair Run persists after a
// successful Register/re-Register and reads back at startup.
//
// ConnectionToken must never be logged — it is the live bearer credential
// for this cluster's heartbeat channel, exactly as sensitive as the
// registration token itself once minted (see client.go's own
// RegisterResult doc comment, which this type mirrors).
type Identity struct {
	AgentID         string
	ConnectionToken string
}

// namespaceOrDefault resolves the namespace whose Secret API LoadIdentity/
// SaveIdentity should use — cfgNamespace (SENCAI_NAMESPACE) when set,
// falling back to defaultIdentityNamespace otherwise. Deliberately does
// NOT change Config.Namespace's own default (LoadConfig leaves it "" when
// unset, by design — see that field's doc comment, matched by
// TestLoadConfig_Defaults) — this is purely a local fallback for choosing
// which namespace to talk to the Kubernetes API in, independent of what
// gets reported to the backend.
func namespaceOrDefault(cfgNamespace string) string {
	if cfgNamespace != "" {
		return cfgNamespace
	}
	return defaultIdentityNamespace
}

// LoadIdentity reads the persisted identity from the named Secret in ns.
// Returns (nil, nil) — never an error — for every "no valid identity is
// stored" case: the Secret does not exist yet (first-ever start, the
// overwhelmingly common case), or it exists but is missing/empty either
// required key (a partial/corrupted write, e.g. a process killed mid-Save)
// — both mean the same thing to the caller: register fresh. A non-nil
// error is reserved for a genuine Kubernetes API problem (RBAC
// misconfiguration, apiserver unreachable, ...), which the caller treats
// as "could not determine identity, register fresh" too (see agent.go) —
// distinguished here only so that case can be logged distinctly.
func LoadIdentity(ctx context.Context, cs kubernetes.Interface, ns, secretName string) (*Identity, error) {
	secret, err := cs.CoreV1().Secrets(ns).Get(ctx, secretName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("get identity secret %s/%s: %w", ns, secretName, err)
	}
	agentID := string(secret.Data[secretKeyAgentID])
	token := string(secret.Data[secretKeyConnectionToken])
	if agentID == "" || token == "" {
		return nil, nil
	}
	return &Identity{AgentID: agentID, ConnectionToken: token}, nil
}

// identityLabels is applied to the Secret SaveIdentity creates — this
// agent's own bookkeeping, not something an operator or Helm ever needs to
// look at, but labeled consistently with every other resource this fleet
// creates for easy identification (`kubectl get secrets -l
// app.kubernetes.io/name=sencai-agent`).
func identityLabels() map[string]string {
	return map[string]string{
		"app.kubernetes.io/name":       "sencai-agent",
		"app.kubernetes.io/component":  "agent-identity",
		"app.kubernetes.io/managed-by": "sencai-agent",
	}
}

// SaveIdentity persists identity into the named Secret in ns, creating it
// if it doesn't exist yet or overwriting its data (get-then-update — the
// RBAC Role granted for this Secret intentionally does not include
// "patch", see k8s-agent's own role.yaml) if it does. A fresh
// registration's identity always fully replaces whatever was stored
// before.
//
// Best-effort by design (see agent.go's own call sites): a failure here
// must never abort Run — worst case, the NEXT restart just fails to find a
// valid identity and registers again, exactly like every restart did
// before this mechanism existed. It must never be treated as fatal.
func SaveIdentity(ctx context.Context, cs kubernetes.Interface, ns, secretName string, identity Identity) error {
	client := cs.CoreV1().Secrets(ns)
	data := map[string][]byte{
		secretKeyAgentID:         []byte(identity.AgentID),
		secretKeyConnectionToken: []byte(identity.ConnectionToken),
	}

	existing, err := client.Get(ctx, secretName, metav1.GetOptions{})
	if err == nil {
		existing.Data = data
		if _, uerr := client.Update(ctx, existing, metav1.UpdateOptions{}); uerr != nil {
			return fmt.Errorf("update identity secret %s/%s: %w", ns, secretName, uerr)
		}
		return nil
	}
	if !apierrors.IsNotFound(err) {
		return fmt.Errorf("read identity secret %s/%s before save: %w", ns, secretName, err)
	}

	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      secretName,
			Namespace: ns,
			Labels:    identityLabels(),
		},
		Type: corev1.SecretTypeOpaque,
		Data: data,
	}
	if _, cerr := client.Create(ctx, secret, metav1.CreateOptions{}); cerr != nil {
		if !apierrors.IsAlreadyExists(cerr) {
			return fmt.Errorf("create identity secret %s/%s: %w", ns, secretName, cerr)
		}
		// Lost a create race (e.g. a rolling-update surge pod, see
		// deployment.yaml's maxSurge:1, briefly running two instances) —
		// fall back to update against whatever now exists.
		existing, gerr := client.Get(ctx, secretName, metav1.GetOptions{})
		if gerr != nil {
			return fmt.Errorf("re-read identity secret %s/%s after create race: %w", ns, secretName, gerr)
		}
		existing.Data = data
		if _, uerr := client.Update(ctx, existing, metav1.UpdateOptions{}); uerr != nil {
			return fmt.Errorf("update identity secret %s/%s after create race: %w", ns, secretName, uerr)
		}
	}
	return nil
}
