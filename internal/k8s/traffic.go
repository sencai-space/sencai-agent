package k8s

// Traffic switching in the customer's own cluster (CLOUD-36): k8s_traffic.switch and k8s_traffic.rollback.
//
// What makes these commands different from every other command of this agent is that they are accepted only inside a
// SIGNED envelope (internal/fleetsig, profile k8s), the same model the host fleet uses: sencai-backend signs through Vault
// Transit, the agent verifies against the keys compiled into this binary. The heartbeat token alone never authorises one;
// a command without a valid envelope is refused whatever the backend's queue says. The arguments come from the VERIFIED
// envelope, never from the unsigned payload next to it.
//
// What the agent may touch is decided here, locally, twice over: the operator's allowlist (SENCAI_TRAFFIC_ALLOW, exact
// namespace/Kind/name entries) and the Role the chart grants. The envelope can name an object but never widen the list.
//
// Only a Traefik TraefikService with exactly two weighted services <name>-blue and <name>-green is supported in this
// version. A switch records the previous weights on the object itself (annotation), sets the new weights, and then checks
// that the green Service has a ready endpoint; if it has none the weights are put back and the command fails. A rollback
// restores the recorded weights. Both are idempotent: running one twice leaves the same state.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

const (
	commandTypeK8sTrafficSwitch   = "k8s_traffic.switch"
	commandTypeK8sTrafficRollback = "k8s_traffic.rollback"

	annotationPreviousWeights = "sencai.space/previous-weights"
	annotationLastDeployment  = "sencai.space/last-deployment"

	// A recorded previous weight is whatever the customer had (Traefik weights are not percentages); only absurd values
	// are refused when restoring.
	maxRestorableWeight = 1_000_000

	trafficCommandTimeout = 90 * time.Second
	maxTrafficAllowed     = 50
)

// Result codes of the traffic commands (the backend keeps the same allow-list).
const (
	trafficCodeSwitched          = "switched"
	trafficCodeRolledBack        = "rolled_back"
	trafficCodeAlreadyCurrent    = "already_current"
	trafficCodeRefusedDisabled   = "refused_disabled"
	trafficCodeRefusedUnsigned   = "refused_unsigned"
	trafficCodeRefusedSignature  = "refused_signature"
	trafficCodeRefusedBinding    = "refused_binding"
	trafficCodeRefusedNotAllowed = "refused_object_not_allowed"
	trafficCodeRefusedKind       = "refused_unsupported_kind"
	trafficCodeRefusedShape      = "refused_unexpected_shape"
	trafficCodeNoPrevious        = "no_previous_state"
	trafficCodeHealthFailed      = "health_failed_rolled_back"
	trafficCodeKubeForbidden     = "kube_forbidden"
	trafficCodeKubeNotFound      = "kube_not_found"
	trafficCodeKubeConflict      = "kube_conflict"
	trafficCodeKubeError         = "kube_error"
)

var trafficNameRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

var traefikServiceGVR = schema.GroupVersionResource{Group: "traefik.io", Version: "v1alpha1", Resource: "traefikservices"}

// TrafficConfig is the parsed SENCAI_TRAFFIC_* opt-in. Off unless an operator enables it AND lists at least one object.
type TrafficConfig struct {
	Enabled bool
	// Allow holds "namespace/Kind/name" entries, exactly as listed.
	Allow       []string
	ConfigError string
}

func parseTrafficConfig(enabledRaw, allowRaw, ownNamespace string) TrafficConfig {
	enabledRaw = strings.TrimSpace(enabledRaw)
	allowRaw = strings.TrimSpace(allowRaw)
	if enabledRaw == "" && allowRaw == "" {
		return TrafficConfig{}
	}
	fail := func(format string, args ...any) TrafficConfig {
		return TrafficConfig{ConfigError: truncateText(fmt.Sprintf(format, args...), maxConfigErrorLen)}
	}
	var enabled bool
	switch strings.ToLower(enabledRaw) {
	case "true":
		enabled = true
	case "", "false":
	default:
		return fail("SENCAI_TRAFFIC_ENABLED must be \"true\" or \"false\", got %q", enabledRaw)
	}
	var entries []string
	seen := map[string]bool{}
	if allowRaw != "" {
		for _, e := range strings.Split(allowRaw, ",") {
			e = strings.TrimSpace(e)
			parts := strings.Split(e, "/")
			if len(parts) != 3 || !trafficNameRE.MatchString(parts[0]) || !trafficNameRE.MatchString(parts[2]) ||
				(parts[1] != "TraefikService" && parts[1] != "Service") {
				return fail("SENCAI_TRAFFIC_ALLOW entry %q is not namespace/Kind/name", e)
			}
			if isProtectedNamespace(parts[0], ownNamespace) {
				return fail("SENCAI_TRAFFIC_ALLOW names the protected namespace %q", parts[0])
			}
			if seen[e] {
				continue
			}
			seen[e] = true
			entries = append(entries, e)
		}
	}
	if len(entries) > maxTrafficAllowed {
		return fail("SENCAI_TRAFFIC_ALLOW lists more than %d objects", maxTrafficAllowed)
	}
	if enabled && len(entries) == 0 {
		return fail("SENCAI_TRAFFIC_ENABLED is true but SENCAI_TRAFFIC_ALLOW is empty")
	}
	if !enabled && len(entries) > 0 {
		return fail("SENCAI_TRAFFIC_ALLOW is set but SENCAI_TRAFFIC_ENABLED is not true")
	}
	return TrafficConfig{Enabled: enabled, Allow: entries}
}

func (c TrafficConfig) allows(ns, kind, name string) bool {
	if !c.Enabled {
		return false
	}
	want := ns + "/" + kind + "/" + name
	for _, e := range c.Allow {
		if e == want {
			return true
		}
	}
	return false
}

// --- the verifier ----------------------------------------------------------

// trafficVerifiers holds one verifier per agent id for the life of the process. Its replay memory is in RAM: after a pod
// restart an envelope that is still inside its (at most five minutes) lifetime could be seen again, which the idempotent
// handlers turn into a no-op.
type trafficVerifiers struct {
	mu   sync.Mutex
	byID map[string]*fleetsig.Verifier
	make func(agentID string) *fleetsig.Verifier
}

func (t *trafficVerifiers) get(agentID string) *fleetsig.Verifier {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.byID == nil {
		t.byID = map[string]*fleetsig.Verifier{}
	}
	if v, ok := t.byID[agentID]; ok {
		return v
	}
	mk := t.make
	if mk == nil {
		mk = newTrafficVerifier
	}
	v := mk(agentID)
	t.byID[agentID] = v
	return v
}

// trafficExtraKeyEnv holds the PEM of ONE additional command key for a development cluster. It is read only when
// SENCAI_AGENT_ALLOW_EXTRA_KEYS=true, like the host agent's extra key files, and logged loudly.
const trafficExtraKeyEnv = "SENCAI_TRAFFIC_EXTRA_COMMAND_KEY_PEM"

func newTrafficVerifier(agentID string) *fleetsig.Verifier {
	logger := func(format string, args ...any) { fmt.Fprintf(os.Stderr, "k8s-agent: "+format+"\n", args...) }
	keys, err := fleetsig.EmbeddedKeySet()
	if err != nil {
		logger("ERROR fleetsig: this build carries no usable fleet keys (%v); signed traffic commands cannot be verified", err)
		keys = fleetsig.EmptyKeySet()
	}
	if os.Getenv(fleetsig.AllowExtraKeysEnv) == "true" {
		if pemText := os.Getenv(trafficExtraKeyEnv); strings.TrimSpace(pemText) != "" {
			k, kerr := fleetsig.ParsePublicKeyPEM(pemText, fleetsig.RoleCommand)
			if kerr != nil {
				logger("ERROR fleetsig: %s refused: %v", trafficExtraKeyEnv, kerr)
			} else {
				k.Extra = true
				all := append(append([]*fleetsig.Key{}, keys.Roots()...), keys.CommandKeys()...)
				if ks, e2 := fleetsig.NewKeySetFromKeys(append(all, k)...); e2 != nil {
					logger("ERROR fleetsig: cannot add the extra command key: %v", e2)
				} else {
					keys = ks
					logger("WARNING fleetsig: %s=true, an extra command key is trusted — never use this on a production cluster", fleetsig.AllowExtraKeysEnv)
				}
			}
		}
	}
	return fleetsig.New(fleetsig.Options{
		AgentID: agentID,
		Mode:    fleetsig.ModeRequired,
		Keys:    keys,
		Store:   &fleetsig.MemStore{},
		Profile: fleetsig.ProfileK8s,
		Logf:    logger,
	})
}

// --- handlers --------------------------------------------------------------

type trafficArgs struct {
	Deployment string `json:"deployment"`
	Namespace  string `json:"namespace"`
	ObjectKind string `json:"object_kind"`
	ObjectName string `json:"object_name"`
	Green      *int   `json:"green_weight,omitempty"`
}

type trafficOutcome struct {
	code   string
	text   string
	failed bool
}

func (o trafficOutcome) render(token string) string {
	text := sanitizeErrorBody(flattenControlChars(o.text), token)
	if text == "" {
		text = "(no detail)"
	}
	return o.code + ": " + truncateText(text, 500)
}

func trafficOK(code, f string, a ...any) trafficOutcome {
	return trafficOutcome{code: code, text: fmt.Sprintf(f, a...)}
}
func trafficFail(code, f string, a ...any) trafficOutcome {
	return trafficOutcome{code: code, text: fmt.Sprintf(f, a...), failed: true}
}

func trafficCommand(wantKind string, fn func(ctx context.Context, d Deps, a trafficArgs, cmdID string) trafficOutcome) commandHandler {
	return func(ctx context.Context, d Deps, s commandSession, cmd AgentCommand) (msg string, err error) {
		ctx, cancel := context.WithTimeout(ctx, trafficCommandTimeout)
		defer cancel()
		defer func() {
			if rec := recover(); rec != nil {
				if d.Logger != nil {
					d.Logger.Printf("PANIC in %s handler for command %s; the panic value is not printed", cmd.Type, cmd.ID)
				}
				msg, err = "", errors.New(trafficFail(trafficCodeKubeError, "internal error in the agent's traffic handler").render(s.ConnectionToken))
			}
		}()
		fail := func(o trafficOutcome) (string, error) { return "", errors.New(o.render(s.ConnectionToken)) }

		if !d.Config.Traffic.Enabled {
			return fail(trafficFail(trafficCodeRefusedDisabled, "traffic switching is not enabled on this agent"))
		}
		if len(cmd.Signed) == 0 {
			return fail(trafficFail(trafficCodeRefusedUnsigned, "traffic commands are accepted only in a signed envelope"))
		}
		v := d.trafficVerifiers.get(s.AgentID)
		res := v.Process(cmd.Signed)
		if !res.Accepted || res.Cmd == nil {
			return fail(trafficFail(trafficCodeRefusedSignature, "the signed envelope was refused: %s", res.Reason))
		}
		if res.Cmd.Kind != wantKind || res.Cmd.CID != cmd.ID {
			return fail(trafficFail(trafficCodeRefusedBinding, "the signed envelope is not for this command"))
		}
		var a trafficArgs
		dec := json.NewDecoder(strings.NewReader(string(res.Cmd.Args)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&a); err != nil {
			return fail(trafficFail(trafficCodeRefusedBinding, "the signed arguments could not be read"))
		}
		o := fn(ctx, d, a, cmd.ID)
		if o.failed {
			return fail(o)
		}
		return o.render(s.ConnectionToken), nil
	}
}

func (d Deps) trafficAllowed(a trafficArgs) (trafficOutcome, bool) {
	if !d.Config.Traffic.allows(a.Namespace, a.ObjectKind, a.ObjectName) {
		return trafficFail(trafficCodeRefusedNotAllowed, "%s/%s/%s is not on this agent's allowlist", a.Namespace, a.ObjectKind, a.ObjectName), false
	}
	if a.ObjectKind != "TraefikService" {
		return trafficFail(trafficCodeRefusedKind, "only TraefikService objects are supported in this version"), false
	}
	if d.Dynamic == nil {
		return trafficFail(trafficCodeKubeError, "no Kubernetes dynamic client is available"), false
	}
	return trafficOutcome{}, true
}

type weights struct {
	Blue  int64 `json:"blue"`
	Green int64 `json:"green"`
}

// readWeights returns the indexes of the blue and green entries of spec.weighted.services and their weights.
func readWeights(obj *unstructured.Unstructured, name string) (blueIdx, greenIdx int, w weights, greenSvc string, err error) {
	svcs, found, e := unstructured.NestedSlice(obj.Object, "spec", "weighted", "services")
	if e != nil || !found || len(svcs) != 2 {
		return 0, 0, w, "", errors.New("spec.weighted.services must hold exactly two services")
	}
	blueIdx, greenIdx = -1, -1
	for i, s := range svcs {
		m, ok := s.(map[string]any)
		if !ok {
			return 0, 0, w, "", errors.New("a weighted service is not an object")
		}
		n, _ := m["name"].(string)
		wt, ok := toInt64(m["weight"])
		if (n == name+"-blue" || n == name+"-green") && (!ok || wt < 0) {
			// Traefik treats a missing weight as 1, not 0: reading it as 0 would let a switch write {0,0} and a rollback
			// restore it, leaving the route without traffic. Refuse instead of guessing (CLOUD-36 review M3).
			return 0, 0, w, "", fmt.Errorf("service %s has no usable integer weight", n)
		}
		switch n {
		case name + "-blue":
			blueIdx, w.Blue = i, wt
		case name + "-green":
			greenIdx, w.Green, greenSvc = i, wt, n
		}
	}
	if blueIdx < 0 || greenIdx < 0 {
		return 0, 0, w, "", fmt.Errorf("the services must be named %s-blue and %s-green", name, name)
	}
	return blueIdx, greenIdx, w, greenSvc, nil
}

func toInt64(v any) (int64, bool) {
	switch t := v.(type) {
	case int64:
		return t, true
	case int:
		return int64(t), true
	case float64:
		return int64(t), true
	}
	return 0, false
}

func setWeights(obj *unstructured.Unstructured, blueIdx, greenIdx int, w weights) error {
	svcs, _, _ := unstructured.NestedSlice(obj.Object, "spec", "weighted", "services")
	b := svcs[blueIdx].(map[string]any)
	g := svcs[greenIdx].(map[string]any)
	b["weight"], g["weight"] = w.Blue, w.Green
	return unstructured.SetNestedSlice(obj.Object, svcs, "spec", "weighted", "services")
}

func mapKubeErr(err error, what string) trafficOutcome {
	switch {
	case apierrors.IsForbidden(err):
		return trafficFail(trafficCodeKubeForbidden, "the agent may not %s", what)
	case apierrors.IsNotFound(err):
		return trafficFail(trafficCodeKubeNotFound, "%s: object not found", what)
	case apierrors.IsConflict(err):
		return trafficFail(trafficCodeKubeConflict, "%s: the object changed concurrently; nothing was overwritten, send the command again", what)
	}
	return trafficFail(trafficCodeKubeError, "%s: %v", what, err)
}

func handleTrafficSwitch(ctx context.Context, d Deps, a trafficArgs, cmdID string) trafficOutcome {
	if o, ok := d.trafficAllowed(a); !ok {
		return o
	}
	if a.Green == nil {
		return trafficFail(trafficCodeRefusedBinding, "the signed arguments carry no green weight")
	}
	res := d.Dynamic.Resource(traefikServiceGVR).Namespace(a.Namespace)
	obj, err := res.Get(ctx, a.ObjectName, metav1.GetOptions{})
	if err != nil {
		return mapKubeErr(err, "read the TraefikService")
	}
	bi, gi, cur, greenSvc, err := readWeights(obj, a.ObjectName)
	if err != nil {
		return trafficFail(trafficCodeRefusedShape, "%v", err)
	}
	want := weights{Blue: int64(100 - *a.Green), Green: int64(*a.Green)}
	if cur == want {
		return trafficOK(trafficCodeAlreadyCurrent, "%s/%s already has green %d, blue %d", a.Namespace, a.ObjectName, want.Green, want.Blue)
	}
	prev, _ := json.Marshal(cur)
	ann := obj.GetAnnotations()
	if ann == nil {
		ann = map[string]string{}
	}
	oldPrev, hadPrev := ann[annotationPreviousWeights]
	oldLast, hadLast := ann[annotationLastDeployment]
	ann[annotationPreviousWeights] = string(prev)
	ann[annotationLastDeployment] = a.Deployment
	obj.SetAnnotations(ann)
	if err := setWeights(obj, bi, gi, want); err != nil {
		return trafficFail(trafficCodeRefusedShape, "%v", err)
	}
	updated, err := res.Update(ctx, obj, metav1.UpdateOptions{FieldManager: "sencai-agent"})
	if err != nil {
		return mapKubeErr(err, "update the TraefikService")
	}
	blueSvc := a.ObjectName + "-blue"
	for _, chk := range []struct {
		svc    string
		weight int64
	}{{greenSvc, want.Green}, {blueSvc, want.Blue}} {
		if chk.weight == 0 {
			continue
		}
		if ready, why := d.serviceReady(ctx, a.Namespace, chk.svc); !ready {
			// put the weights and the annotations back before reporting
			if bi2, gi2, _, _, e := readWeights(updated, a.ObjectName); e == nil {
				if err2 := setWeights(updated, bi2, gi2, cur); err2 == nil {
					a2 := updated.GetAnnotations()
					if a2 == nil {
						a2 = map[string]string{}
					}
					if hadPrev {
						a2[annotationPreviousWeights] = oldPrev
					} else {
						delete(a2, annotationPreviousWeights)
					}
					if hadLast {
						a2[annotationLastDeployment] = oldLast
					} else {
						delete(a2, annotationLastDeployment)
					}
					updated.SetAnnotations(a2)
					if _, err3 := res.Update(ctx, updated, metav1.UpdateOptions{FieldManager: "sencai-agent"}); err3 != nil {
						return trafficFail(trafficCodeKubeError, "service %s has no ready endpoint (%s) and the weights could not be put back: %v", chk.svc, why, err3)
					}
				}
			}
			return trafficFail(trafficCodeHealthFailed, "service %s has no ready endpoint (%s); the previous weights were restored", chk.svc, why)
		}
	}
	return trafficOK(trafficCodeSwitched, "%s/%s now has green %d, blue %d", a.Namespace, a.ObjectName, want.Green, want.Blue)
}

func handleTrafficRollback(ctx context.Context, d Deps, a trafficArgs, cmdID string) trafficOutcome {
	if o, ok := d.trafficAllowed(a); !ok {
		return o
	}
	res := d.Dynamic.Resource(traefikServiceGVR).Namespace(a.Namespace)
	obj, err := res.Get(ctx, a.ObjectName, metav1.GetOptions{})
	if err != nil {
		return mapKubeErr(err, "read the TraefikService")
	}
	ann := obj.GetAnnotations()
	raw, ok := ann[annotationPreviousWeights]
	if !ok {
		return trafficFail(trafficCodeNoPrevious, "%s/%s has no recorded previous state to restore", a.Namespace, a.ObjectName)
	}
	// The recorded state belongs to the deployment that switched the object. A rollback signed for another deployment
	// must not undo it (CLOUD-36 review M1).
	if last := ann[annotationLastDeployment]; a.Deployment == "" || last != a.Deployment {
		return trafficFail(trafficCodeRefusedBinding, "%s/%s was last switched by another deployment; this rollback is not for it", a.Namespace, a.ObjectName)
	}
	var prev weights
	if json.Unmarshal([]byte(raw), &prev) != nil || prev.Blue < 0 || prev.Green < 0 || prev.Blue > maxRestorableWeight || prev.Green > maxRestorableWeight {
		return trafficFail(trafficCodeRefusedShape, "the recorded previous state is not readable")
	}
	bi, gi, _, _, err := readWeights(obj, a.ObjectName)
	if err != nil {
		return trafficFail(trafficCodeRefusedShape, "%v", err)
	}
	if err := setWeights(obj, bi, gi, prev); err != nil {
		return trafficFail(trafficCodeRefusedShape, "%v", err)
	}
	delete(ann, annotationPreviousWeights)
	obj.SetAnnotations(ann)
	if _, err := res.Update(ctx, obj, metav1.UpdateOptions{FieldManager: "sencai-agent"}); err != nil {
		return mapKubeErr(err, "update the TraefikService")
	}
	return trafficOK(trafficCodeRolledBack, "%s/%s restored to green %d, blue %d", a.Namespace, a.ObjectName, prev.Green, prev.Blue)
}

// serviceReady reports whether the Service has at least one ready address, read from its EndpointSlices (the Endpoints
// object is deprecated). An endpoint whose ready condition is unset counts as ready, as the API defines. The hash only
// keeps the log line short.
func (d Deps) serviceReady(ctx context.Context, ns, svc string) (bool, string) {
	if d.Clientset == nil {
		return false, "no Kubernetes client"
	}
	list, err := d.Clientset.DiscoveryV1().EndpointSlices(ns).List(ctx, metav1.ListOptions{LabelSelector: "kubernetes.io/service-name=" + svc})
	if err != nil {
		h := sha256.Sum256([]byte(err.Error()))
		return false, "endpoint slices unreadable " + hex.EncodeToString(h[:4])
	}
	for _, sl := range list.Items {
		for _, ep := range sl.Endpoints {
			if ep.Conditions.Ready == nil || *ep.Conditions.Ready {
				return true, ""
			}
		}
	}
	return false, "no ready address"
}

var _ dynamic.Interface

func init() {
	handlers[commandTypeK8sTrafficSwitch] = trafficCommand(fleetsig.KindK8sTrafficSwitch, handleTrafficSwitch)
	handlers[commandTypeK8sTrafficRollback] = trafficCommand(fleetsig.KindK8sTrafficRollback, handleTrafficRollback)
}

// TrafficReportProtocol is the capability protocol of the "trafficSwitch" heartbeat member.
const TrafficReportProtocol = 1

// TrafficObjectReport names one allowlisted object. Names are the customer's own configuration and are sent so the
// platform can offer the switch only for a deployment whose object this agent may touch.
type TrafficObjectReport struct {
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
}

// TrafficReport is the heartbeat capability report of traffic switching: sent by every agent that knows the feature, also
// when it is off, so "supported but disabled" differs from "too old to know it".
type TrafficReport struct {
	Protocol    int                   `json:"protocol"`
	Enabled     bool                  `json:"enabled"`
	Objects     []TrafficObjectReport `json:"objects"`
	ConfigError string                `json:"configError,omitempty"`
}

// Report builds the capability report from the local configuration.
func (c TrafficConfig) Report() *TrafficReport {
	r := &TrafficReport{Protocol: TrafficReportProtocol, Enabled: c.Enabled && c.ConfigError == "", ConfigError: c.ConfigError, Objects: []TrafficObjectReport{}}
	if !r.Enabled {
		return r
	}
	for _, e := range c.Allow {
		parts := strings.SplitN(e, "/", 3)
		if len(parts) == 3 {
			r.Objects = append(r.Objects, TrafficObjectReport{Namespace: parts[0], Kind: parts[1], Name: parts[2]})
		}
	}
	return r
}
