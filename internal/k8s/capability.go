package k8s

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/kubernetes"
)

// The Secret Injection capability report, and the per-process state behind
// it.
//
// # Why the agent reports its own scope instead of the backend trusting the chart
//
// The Helm chart decides which namespaces get a Role, but the platform
// never sees the chart — it sees this agent. And a chart value is a
// statement of intent, not a fact: a RoleBinding can fail to apply, be
// deleted, or be shadowed by an admission policy. So the agent tells the
// backend, on every heartbeat, what it will actually do (enabled, which
// namespaces) and what it has verified it CAN do there — one
// SelfSubjectAccessReview per verb it needs (get, create, update, delete
// on secrets) per namespace. SelfSubjectAccessReview needs no RBAC of its
// own: every authenticated identity may ask about itself.
//
// The report is advisory for the UI and for the backend's create-time
// validation. It is never the gate: every command is re-checked here
// against the local allow-list, and the Kubernetes API enforces RBAC on
// the real write regardless of what the report said.
//
// # Refresh cost
//
// Five API calls per namespace (one namespace Get, four reviews). The
// refresh runs at most every capabilityRefreshInterval and is bounded by
// capabilityRefreshBudget, because it runs inline before a heartbeat and
// a slow API server must not be able to delay liveness reporting by more
// than that. With the default client-side rate limit (QPS 5, burst 10) a
// long namespace list may not finish inside one budget; the next refresh
// then resumes where this one stopped (cursor) instead of starting over
// and never reaching the tail.

const (
	// secretInjectionProtocol is the command/payload contract version this
	// agent speaks. An agent that omits the report entirely is "not
	// supported" to the backend.
	secretInjectionProtocol = 1

	capabilityRefreshInterval = 5 * time.Minute
	// capabilityRetryInterval paces refreshes that did not cover every
	// namespace, so a long list converges in minutes rather than waiting
	// the full interval per slice, without spending a budget on every tick.
	capabilityRetryInterval = 30 * time.Second

	rbacSelfCheckOK          = "ok"
	rbacSelfCheckPartial     = "partial"
	rbacSelfCheckUnavailable = "unavailable"

	// Reasons are short and stable: the backend and UI show them, and the
	// "unverified" prefix is the one a consumer may match on.
	reasonUnverified       = "unverified: the agent cannot run SelfSubjectAccessReview here, so RBAC was not checked"
	reasonNamespaceMissing = "namespace does not exist"
	reasonNotCheckedYet    = "not checked yet"

	maxReasonLen = 200
)

// capabilityRefreshBudget bounds one refresh. A package var, not a const,
// only so a test can exercise "resumes where it stopped" without waiting
// real seconds — same convention as RegisterInitialBackoff.
var capabilityRefreshBudget = 10 * time.Second

// secretInjectionVerbs are exactly the verbs the chart's per-namespace Role
// grants and the handlers use. Never patch, list or watch.
var secretInjectionVerbs = []string{"get", "create", "update", "delete"}

// serviceAccountTokenPath is where the kubelet mounts this pod's
// ServiceAccount token. A package var, not a const, so tests can point it
// at a file of their own.
var serviceAccountTokenPath = "/var/run/secrets/kubernetes.io/serviceaccount/token"

// SecretInjectionReport is the "secretInjection" object on the heartbeat
// body. Field names are the wire contract with sencai-backend.
type SecretInjectionReport struct {
	Protocol      int                  `json:"protocol"`
	Enabled       bool                 `json:"enabled"`
	Namespaces    []NamespaceReadiness `json:"namespaces"`
	RBACSelfCheck string               `json:"rbacSelfCheck"`
	ConfigError   string               `json:"configError"`
}

// NamespaceReadiness is one opted-in namespace as the agent last saw it.
//
// Ready is true when every required verb was verified, and ALSO when RBAC
// could not be verified at all (rbacSelfCheck "unavailable", Reason
// starting with "unverified") — fail-open, but visibly so, because a
// cluster that forbids SelfSubjectAccessReview would otherwise never be
// usable even with a correct Role. A namespace the API positively reports
// as missing, or a verb the review positively denies, is never Ready.
type NamespaceReadiness struct {
	Name   string `json:"name"`
	Ready  bool   `json:"ready"`
	Reason string `json:"reason"`
}

// nsCheck is one stored result plus whether it was verified.
type nsCheck struct {
	NamespaceReadiness
	unverified bool
}

// secretInjectionState is the process-wide Secret Injection state: the
// parsed opt-in, the ServiceAccount identity the agent writes as, and the
// cached capability report. Safe for concurrent use; nil means disabled.
type secretInjectionState struct {
	mu sync.Mutex

	cfg          SecretInjectionConfig
	ownNamespace string
	allowed      map[string]bool
	logger       *log.Logger
	now          func() time.Time

	// writer is "system:serviceaccount:<ns>:<sa>" — the username the API
	// server attributes our writes to, recorded on every Secret we create
	// and required on every Secret we modify. Empty until resolved.
	writer      string
	writerError string

	results     map[string]nsCheck
	cursor      int
	complete    bool
	refreshedAt time.Time
}

// newSecretInjectionState builds the state from the loaded config and logs
// the outcome once, loudly when the operator's configuration was refused.
func newSecretInjectionState(cfg *Config, logger *log.Logger) *secretInjectionState {
	s := &secretInjectionState{
		logger:       logger,
		now:          time.Now,
		ownNamespace: namespaceOrDefault(""),
		allowed:      map[string]bool{},
		results:      map[string]nsCheck{},
	}
	if cfg != nil {
		s.cfg = cfg.SecretInjection
		s.ownNamespace = namespaceOrDefault(cfg.Namespace)
	}
	// Belt and braces for a hand-built Config (LoadConfig already
	// guarantees both): a disabled feature has no namespaces, and an
	// enabled one with no namespaces is a configuration error, not a
	// feature that is on and can never do anything.
	if s.cfg.Enabled && len(s.cfg.Namespaces) == 0 && s.cfg.ConfigError == "" {
		s.cfg.ConfigError = "secret injection is enabled but no namespace is configured"
	}
	if s.cfg.ConfigError != "" {
		s.cfg.Enabled = false
	}
	if !s.cfg.Enabled {
		s.cfg.Namespaces = nil
	}
	for _, ns := range s.cfg.Namespaces {
		s.allowed[ns] = true
	}

	switch {
	case s.cfg.ConfigError != "":
		s.logf("ERROR: secret injection is disabled by a configuration error (monitoring continues): %s", s.cfg.ConfigError)
	case s.cfg.Enabled:
		s.resolveWriter()
		if s.writerIdentity() != "" {
			s.logf("secret injection enabled for namespace(s) %s, writing as %s",
				strings.Join(s.cfg.Namespaces, ","), s.writerIdentity())
		}
		if cfg != nil && !materialTransportAllowed(cfg.APIURL) {
			s.logf("WARNING: secret injection is enabled but SENCAI_API_URL (%s) is plain http:// to a host outside the cluster — "+
				"every k8s_secret.apply will be refused with refused_insecure_transport; use https:// or an in-cluster *.svc address",
				redactURL(cfg.APIURL))
		}
	}
	return s
}

func (s *secretInjectionState) logf(format string, args ...any) {
	if s.logger != nil {
		s.logger.Printf(format, args...)
	}
}

// resolveWriter reads the ServiceAccount token's "sub" claim and checks it
// names a ServiceAccount in the agent's own namespace. Failure disables
// the feature (it is reported as the configError) and is logged once per
// distinct message.
func (s *secretInjectionState) resolveWriter() {
	sub, err := readServiceAccountSubject(serviceAccountTokenPath)
	if err == nil {
		err = validateWriterSubject(sub, s.ownNamespace)
	}

	s.mu.Lock()
	prev := s.writerError
	if err != nil {
		s.writer = ""
		s.writerError = truncateText("secret injection is disabled: "+err.Error(), maxConfigErrorLen)
	} else {
		s.writer = sub
		s.writerError = ""
	}
	cur := s.writerError
	s.mu.Unlock()

	if cur != "" && cur != prev {
		s.logf("ERROR: %s (monitoring continues)", cur)
	}
}

// enabled reports whether k8s_secret.* commands may run at all.
func (s *secretInjectionState) enabled() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.enabledLocked()
}

func (s *secretInjectionState) enabledLocked() bool {
	return s.cfg.Enabled && s.cfg.ConfigError == "" && s.writerError == "" && s.writer != ""
}

func (s *secretInjectionState) configErrorLocked() string {
	if s.cfg.ConfigError != "" {
		return s.cfg.ConfigError
	}
	if s.cfg.Enabled && s.writerError != "" {
		return s.writerError
	}
	return ""
}

func (s *secretInjectionState) writerIdentity() string {
	if s == nil {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writer
}

// Report returns the capability report for the next heartbeat, refreshing
// it first when it is stale. Never nil for a non-nil state: this binary
// always sends the object, so the backend can tell "disabled" from "an
// agent too old to know about secret injection".
func (s *secretInjectionState) Report(ctx context.Context, cs kubernetes.Interface) *SecretInjectionReport {
	if s == nil {
		return nil
	}
	if s.stale() {
		s.refresh(ctx, cs)
	}
	return s.snapshot()
}

func (s *secretInjectionState) stale() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refreshedAt.IsZero() {
		return true
	}
	age := s.now().Sub(s.refreshedAt)
	if !s.complete {
		return age >= capabilityRetryInterval
	}
	return age >= capabilityRefreshInterval
}

// refresh re-verifies the opted-in namespaces within capabilityRefreshBudget.
func (s *secretInjectionState) refresh(ctx context.Context, cs kubernetes.Interface) {
	if s.cfg.Enabled && s.cfg.ConfigError == "" && s.writerIdentity() == "" {
		// The identity is fixed for a pod's lifetime, so a resolved one is
		// never re-read; an unresolved one is retried here.
		s.resolveWriter()
	}
	if !s.enabled() || cs == nil || len(s.cfg.Namespaces) == 0 {
		s.mu.Lock()
		s.refreshedAt = s.now()
		s.complete = true
		s.mu.Unlock()
		return
	}

	budgetCtx, cancel := context.WithTimeout(ctx, capabilityRefreshBudget)
	defer cancel()

	namespaces := s.cfg.Namespaces
	n := len(namespaces)
	s.mu.Lock()
	start := s.cursor % n
	s.mu.Unlock()

	checked := make(map[string]nsCheck, n)
	ssarUnavailable := false
	done := 0
	for i := 0; i < n; i++ {
		if budgetCtx.Err() != nil {
			break
		}
		ns := namespaces[(start+i)%n]
		res, unavailable, ok := checkNamespaceReadiness(budgetCtx, cs, ns, ssarUnavailable)
		if !ok {
			break
		}
		if unavailable {
			// Every later review would fail the same way; stop asking.
			ssarUnavailable = true
		}
		checked[ns] = res
		done++
	}

	s.mu.Lock()
	for ns, r := range checked {
		s.results[ns] = r
	}
	s.cursor = (start + done) % n
	s.complete = done == n
	s.refreshedAt = s.now()
	s.mu.Unlock()
}

// snapshot renders the cached state as a report.
func (s *secretInjectionState) snapshot() *SecretInjectionReport {
	s.mu.Lock()
	defer s.mu.Unlock()

	rep := &SecretInjectionReport{
		Protocol:      secretInjectionProtocol,
		Namespaces:    []NamespaceReadiness{},
		RBACSelfCheck: rbacSelfCheckUnavailable,
		ConfigError:   s.configErrorLocked(),
	}
	if !s.enabledLocked() {
		return rep
	}
	rep.Enabled = true

	allReady, allChecked, anyUnverified := true, true, false
	for _, ns := range s.cfg.Namespaces {
		r, ok := s.results[ns]
		if !ok {
			r = nsCheck{NamespaceReadiness: NamespaceReadiness{Name: ns, Reason: reasonNotCheckedYet}}
			allChecked = false
		}
		if r.unverified {
			anyUnverified = true
		}
		if !r.Ready {
			allReady = false
		}
		rep.Namespaces = append(rep.Namespaces, r.NamespaceReadiness)
	}
	switch {
	case anyUnverified:
		rep.RBACSelfCheck = rbacSelfCheckUnavailable
	case allReady && allChecked:
		rep.RBACSelfCheck = rbacSelfCheckOK
	default:
		rep.RBACSelfCheck = rbacSelfCheckPartial
	}
	return rep
}

// checkNamespaceReadiness verifies one namespace. ok is false only when
// the budget ran out mid-check, in which case the partial result is
// discarded rather than recorded as a failure.
func checkNamespaceReadiness(ctx context.Context, cs kubernetes.Interface, ns string, skipReview bool) (res nsCheck, reviewUnavailable, ok bool) {
	notReady := func(reason string) nsCheck {
		return nsCheck{NamespaceReadiness: NamespaceReadiness{Name: ns, Reason: truncateText(reason, maxReasonLen)}}
	}
	unverified := nsCheck{NamespaceReadiness: NamespaceReadiness{Name: ns, Ready: true, Reason: reasonUnverified}, unverified: true}

	var lookupErr error
	if _, err := cs.CoreV1().Namespaces().Get(ctx, ns, metav1.GetOptions{}); err != nil {
		if ctx.Err() != nil {
			return nsCheck{}, false, false
		}
		if apierrors.IsNotFound(err) {
			return notReady(reasonNamespaceMissing), false, true
		}
		lookupErr = err
	}

	if skipReview {
		return unverified, true, true
	}

	var missing []string
	for _, verb := range secretInjectionVerbs {
		allowed, err := selfCheckSecretAccess(ctx, cs, ns, verb)
		if err != nil {
			if ctx.Err() != nil {
				return nsCheck{}, false, false
			}
			if reviewUnavailableError(err) {
				return unverified, true, true
			}
			return notReady("rbac check failed: " + err.Error()), false, true
		}
		if !allowed {
			missing = append(missing, verb)
		}
	}
	if len(missing) > 0 {
		return notReady("rbac missing on secrets: " + strings.Join(missing, ",")), false, true
	}
	if lookupErr != nil {
		return notReady("namespace lookup failed: " + lookupErr.Error()), false, true
	}
	return nsCheck{NamespaceReadiness: NamespaceReadiness{Name: ns, Ready: true}}, false, true
}

// selfCheckSecretAccess asks the API server whether this pod's own
// ServiceAccount may perform verb on secrets in ns.
func selfCheckSecretAccess(ctx context.Context, cs kubernetes.Interface, ns, verb string) (bool, error) {
	review := &authorizationv1.SelfSubjectAccessReview{
		Spec: authorizationv1.SelfSubjectAccessReviewSpec{
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Namespace: ns,
				Verb:      verb,
				Group:     "",
				Resource:  "secrets",
			},
		},
	}
	res, err := cs.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, review, metav1.CreateOptions{})
	if err != nil {
		return false, err
	}
	return res.Status.Allowed && !res.Status.Denied, nil
}

// reviewUnavailableError reports whether err means "this cluster will not
// answer SelfSubjectAccessReview at all" (a hardened authorizer, or the API
// not served), as opposed to a transient failure of one request.
func reviewUnavailableError(err error) bool {
	return apierrors.IsForbidden(err) || apierrors.IsNotFound(err) || apierrors.IsMethodNotSupported(err)
}

// maxServiceAccountTokenBytes bounds the token read. Projected tokens are a
// few KiB; anything far larger is not a token.
const maxServiceAccountTokenBytes = 64 << 10

// readServiceAccountSubject returns the "sub" claim of the mounted
// ServiceAccount token. The signature is not verified — it is this pod's
// own kubelet-mounted credential, and the claim is used only to label
// what the API server will independently attribute our writes to anyway.
//
// The token is a live credential: it is never logged, never returned, and
// its bytes are zeroed before this function returns. Errors describe the
// shape problem only, never any part of the token.
func readServiceAccountSubject(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("no ServiceAccount token is mounted at %s", path)
		}
		return "", fmt.Errorf("cannot read the ServiceAccount token at %s", path)
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, maxServiceAccountTokenBytes))
	defer clear(raw)
	if err != nil {
		return "", fmt.Errorf("cannot read the ServiceAccount token at %s", path)
	}

	parts := bytes.Split(bytes.TrimSpace(raw), []byte("."))
	if len(parts) != 3 {
		return "", errors.New("the mounted ServiceAccount token is not a JWT")
	}
	claims, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(string(parts[1]), "="))
	defer clear(claims)
	if err != nil {
		return "", errors.New("the mounted ServiceAccount token's claims are not valid base64url")
	}
	var parsed struct {
		Sub string `json:"sub"`
	}
	if err := json.Unmarshal(claims, &parsed); err != nil {
		return "", errors.New("the mounted ServiceAccount token's claims are not valid JSON")
	}
	if parsed.Sub == "" {
		return "", errors.New("the mounted ServiceAccount token has no sub claim")
	}
	return parsed.Sub, nil
}

// validateWriterSubject checks sub is "system:serviceaccount:<ns>:<sa>"
// with <ns> equal to the agent's own namespace. A mismatch means the pod
// is not where its configuration says it is, and the ownership contract
// (which records this identity on every Secret) would be built on a lie.
func validateWriterSubject(sub, ownNamespace string) error {
	const prefix = "system:serviceaccount:"
	if !strings.HasPrefix(sub, prefix) {
		return fmt.Errorf("the pod's identity %q is not a ServiceAccount", truncateText(sub, 120))
	}
	ns, sa, found := strings.Cut(strings.TrimPrefix(sub, prefix), ":")
	if !found || ns == "" || sa == "" || strings.Contains(sa, ":") {
		return fmt.Errorf("the pod's identity %q is not of the form system:serviceaccount:<namespace>:<name>", truncateText(sub, 120))
	}
	if ns != ownNamespace {
		return fmt.Errorf("the pod runs as ServiceAccount %q in namespace %q, but SENCAI_NAMESPACE says %q", sa, ns, ownNamespace)
	}
	if errs := validation.IsDNS1123Subdomain(sa); len(errs) > 0 {
		return fmt.Errorf("the pod's ServiceAccount name %q is not valid: %s", truncateText(sa, 120), strings.Join(errs, "; "))
	}
	return nil
}
