package k8s

// The `workloads` section (cluster-inventory contract §4.5.1, decisions D-01, D-13, D-39): running pods aggregated to
// a workload (namespace, kind, name) with its distinct containers. The pod is the observed unit because only the
// running pod carries status.containerStatuses[].imageID, the one piece of evidence of the digest that actually runs.

import (
	"context"
	"errors"
	"log"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var (
	ownerKindRe    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,62}$`)
	capabilityRe   = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,31}$`)
	templateHashRe = regexp.MustCompile(`^[a-z0-9]{1,63}$`)
)

type collectWorkloads struct{}

func (collectWorkloads) Name() string { return secWorkloads }

// podListCall is one pod list request.
type podListCall struct {
	Path  string
	Query url.Values
}

// podListPlan decides how pods are listed (§4.3). An allow list of exact names lists per allowed namespace, so denied
// pods never enter the agent's memory; otherwise one cluster-wide list narrowed by `metadata.namespace!=x` for every
// exact deny entry. Glob entries cannot be expressed as a field selector; the client-side filter always runs as well.
func podListPlan(f nsFilter) []podListCall {
	if names, ok := f.scopedNamespaces(); ok {
		calls := make([]podListCall, 0, len(names))
		for _, ns := range names {
			calls = append(calls, podListCall{Path: "/api/v1/namespaces/" + ns + "/pods", Query: qv("fieldSelector", podPhaseSelector)})
		}
		return calls
	}
	sel := podPhaseSelector
	for _, ns := range f.ExactDeny() {
		sel += ",metadata.namespace!=" + ns
	}
	return []podListCall{{Path: "/api/v1/pods", Query: qv("fieldSelector", sel)}}
}

func (collectWorkloads) Collect(ctx context.Context, kr kubeReader, f nsFilter, cf *cycleFacts, lg *log.Logger) sectionResult {
	var platforms map[string]string
	if cf != nil {
		platforms = cf.NodePlatform
	}
	agg := newWorkloadAggregator(platforms)
	for _, call := range podListPlan(f) {
		// Each list fills its own aggregator that is merged only when the list finished, so a restart of the list after
		// an expired continue token (410) can never leave pods of the abandoned pass behind. Workload keys include the
		// namespace and a namespace is listed by one call only, so a merge is a plain union.
		var callAgg *workloadAggregator
		fresh := func() { callAgg = agg.child() }
		fresh()
		err := listAll(ctx, kr, call.Path, call.Query, pageSizePods, fresh, func(page []byte) error {
			var l podList
			if err := decodeJSON(page, &l); err != nil {
				return errors.New("unparseable pod list")
			}
			for i := range l.Items {
				if !f.Allowed(l.Items[i].Metadata.Namespace) {
					continue // client-side filter, always: field selectors are an optimisation
				}
				callAgg.addPod(&l.Items[i])
			}
			return nil
		})
		if err != nil {
			return kubeErrorResult("pods", err)
		}
		agg.absorb(callAgg)
	}
	res := sectionResult{Status: invOK, Workloads: agg.workloads()}
	if agg.truncated {
		res.Status, res.Reason = invPartial, reasonTruncated
	}
	// The collector contract is "sorted records": the aggregate is built from maps, whose order is random.
	res.normalizeAndSort(secWorkloads)
	return res
}

// ---------------------------------------------------------------------------------------------------------------------
// Aggregation
// ---------------------------------------------------------------------------------------------------------------------

type workloadKey struct{ ns, kind, name string }

type containerKey struct {
	init                           bool
	name, image, imageID, platform string
}

// Tri-state rank of a *bool for the worst-case merge: false < unset < true, the lowest wins.
const (
	rankFalse = iota
	rankUnset
	rankTrue
)

func rankOf(b *bool) int {
	switch {
	case b == nil:
		return rankUnset
	case *b:
		return rankTrue
	}
	return rankFalse
}

func boolOfRank(r int) *bool {
	switch r {
	case rankTrue:
		t := true
		return &t
	case rankFalse:
		f := false
		return &f
	}
	return nil
}

type containerAgg struct {
	rec         wireContainer // identity + the flags of the first pod; flags are merged below
	privileged  bool
	runAsNonRt  int // rank, lowest wins
	readOnlyFs  int
	requestsAll bool
	caps        map[string]bool
	pods        int
}

type workloadAgg struct {
	key               workloadKey
	inferred          bool
	pods              int
	hostNetwork       bool
	hostPID           bool
	saCount           map[string]int
	anyAutomountTrue  bool
	anyAutomountUnset bool
	containers        map[containerKey]*containerAgg
}

type workloadAggregator struct {
	platforms map[string]string
	byKey     map[workloadKey]*workloadAgg
	totalCts  int
	truncated bool
	// baseWorkloads/baseContainers are what the parent aggregator held when this child list started (limit accounting).
	baseWorkloads  int
	baseContainers int
}

func newWorkloadAggregator(platforms map[string]string) *workloadAggregator {
	return &workloadAggregator{platforms: platforms, byKey: map[workloadKey]*workloadAgg{}}
}

// child is an empty aggregator that counts the limits on top of what a already holds.
func (a *workloadAggregator) child() *workloadAggregator {
	return &workloadAggregator{
		platforms: a.platforms, byKey: map[workloadKey]*workloadAgg{},
		baseWorkloads: len(a.byKey) + a.baseWorkloads, baseContainers: a.totalCts + a.baseContainers,
	}
}

// absorb adds the workloads of a finished child list.
func (a *workloadAggregator) absorb(c *workloadAggregator) {
	for k, w := range c.byKey {
		a.byKey[k] = w
	}
	a.totalCts += c.totalCts
	a.truncated = a.truncated || c.truncated
}

// deriveOwner implements §4.5.1 step 1.
func deriveOwner(p *podProj) (kind, name string, inferred bool) {
	podKind, podName := "Pod", p.Metadata.Name
	var owner *ownerRefProj
	for i := range p.Metadata.OwnerReferences {
		o := &p.Metadata.OwnerReferences[i]
		if o.Controller != nil && *o.Controller {
			owner = o
			break
		}
	}
	if owner == nil && len(p.Metadata.OwnerReferences) > 0 {
		owner = &p.Metadata.OwnerReferences[0]
	}
	if owner == nil || owner.Kind == "Node" || owner.Name == "" || len(owner.Name) > limName || hasControlChars(owner.Name) {
		return podKind, podName, false
	}
	if owner.Kind == "ReplicaSet" {
		if h := p.Metadata.Labels[labelPodTemplateHash]; h != "" && templateHashRe.MatchString(h) &&
			strings.HasSuffix(owner.Name, "-"+h) && len(owner.Name) > len(h)+1 {
			return "Deployment", strings.TrimSuffix(owner.Name, "-"+h), true
		}
		return "ReplicaSet", owner.Name, false
	}
	if !ownerKindRe.MatchString(owner.Kind) {
		return podKind, podName, false
	}
	return owner.Kind, owner.Name, false
}

// addPod folds one pod into its workload.
func (a *workloadAggregator) addPod(p *podProj) {
	if p.Metadata.Name == "" || p.Metadata.Namespace == "" {
		return
	}
	// Completed pods are excluded server-side; the same rule runs here because a field selector is only an optimisation.
	if ph := p.Status.Phase; ph == "Succeeded" || ph == "Failed" {
		return
	}
	kind, name, inferred := deriveOwner(p)
	key := workloadKey{p.Metadata.Namespace, kind, name}
	w := a.byKey[key]
	if w == nil {
		if a.baseWorkloads+len(a.byKey) >= limitWorkloads {
			a.truncated = true // stop adding new workload keys
			return
		}
		w = &workloadAgg{key: key, inferred: inferred, saCount: map[string]int{}, containers: map[containerKey]*containerAgg{}}
		a.byKey[key] = w
	}
	w.pods++
	w.hostNetwork = w.hostNetwork || p.Spec.HostNetwork
	w.hostPID = w.hostPID || p.Spec.HostPID
	w.saCount[p.Spec.ServiceAccountName]++
	switch {
	case p.Spec.AutomountServiceAccountToken == nil:
		w.anyAutomountUnset = true
	case *p.Spec.AutomountServiceAccountToken:
		w.anyAutomountTrue = true
	}

	platform := ""
	if p.Spec.NodeName != "" && a.platforms != nil {
		platform = a.platforms[p.Spec.NodeName]
	}
	ids := map[string]string{}
	for _, s := range p.Status.ContainerStatuses {
		ids[s.Name] = s.ImageID
	}
	initIDs := map[string]string{}
	for _, s := range p.Status.InitContainerStatuses {
		initIDs[s.Name] = s.ImageID
	}
	for i := range p.Spec.Containers {
		a.addContainer(w, &p.Spec.Containers[i], false, ids[p.Spec.Containers[i].Name], platform, p)
	}
	for i := range p.Spec.InitContainers {
		a.addContainer(w, &p.Spec.InitContainers[i], true, initIDs[p.Spec.InitContainers[i].Name], platform, p)
	}
}

func (a *workloadAggregator) addContainer(w *workloadAgg, c *containerProj, init bool, imageID, platform string, p *podProj) {
	if c.Name == "" || c.Image == "" {
		return
	}
	ck := containerKey{init: init, name: c.Name, image: c.Image, imageID: imageID, platform: platform}
	ct := w.containers[ck]

	// Effective flags (§4.5.1 step 3).
	privileged := c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged
	runAsNonRoot := c.SecurityContext.RunAsNonRoot
	if runAsNonRoot == nil {
		runAsNonRoot = p.Spec.SecurityContext.RunAsNonRoot
	}
	readOnly := c.SecurityContext.ReadOnlyRootFilesystem
	requestsSet := c.Resources.Requests.CPU && c.Resources.Requests.Memory
	var caps []string
	for _, cn := range c.SecurityContext.Capabilities.Add {
		if capabilityRe.MatchString(cn) {
			caps = append(caps, cn)
		}
	}

	if ct == nil {
		if len(w.containers) > limitContainersPerWorkload || a.baseContainers+a.totalCts >= limitContainersTotal {
			// One past the per-workload limit is kept on purpose: it makes applyLimits omit the whole workload as
			// "too many containers" instead of sending a silently shortened container list.
			if a.baseContainers+a.totalCts >= limitContainersTotal {
				a.truncated = true
			}
			return
		}
		a.totalCts++
		res := ResolveDigest(c.Image, imageID)
		pull := c.ImagePullPolicy
		switch pull {
		case "Always", "IfNotPresent", "Never":
		default:
			pull = ""
		}
		ct = &containerAgg{
			rec: wireContainer{
				Name: c.Name, Init: init, Image: c.Image, ImageID: imageID, PullPolicy: pull, Digest: res.Digest,
				DigestKind: res.Kind, Platform: platform,
			},
			privileged: privileged, runAsNonRt: rankOf(runAsNonRoot), readOnlyFs: rankOf(readOnly),
			requestsAll: requestsSet, caps: map[string]bool{},
		}
		w.containers[ck] = ct
	} else {
		ct.privileged = ct.privileged || privileged
		if r := rankOf(runAsNonRoot); r < ct.runAsNonRt {
			ct.runAsNonRt = r
		}
		if r := rankOf(readOnly); r < ct.readOnlyFs {
			ct.readOnlyFs = r
		}
		ct.requestsAll = ct.requestsAll && requestsSet
	}
	ct.pods++
	for _, cn := range caps {
		ct.caps[cn] = true
	}
}

// workloads renders the aggregate as wire records (unsorted: applyLimits sorts).
func (a *workloadAggregator) workloads() []wireWorkload {
	out := make([]wireWorkload, 0, len(a.byKey))
	for _, w := range a.byKey {
		rec := wireWorkload{
			Namespace: w.key.ns, Kind: w.key.kind, Name: w.key.name, ControllerInferred: w.inferred, Pods: w.pods,
			HostNetwork: w.hostNetwork, HostPid: w.hostPID, ServiceAccount: mostFrequent(w.saCount),
			Containers: make([]wireContainer, 0, len(w.containers)),
		}
		// automountToken takes the LEAST protective value present: true if any pod has true, else unset if any pod has
		// it unset, else false (mounting a service account token is the risky state).
		switch {
		case w.anyAutomountTrue:
			t := true
			rec.AutomountToken = &t
		case w.anyAutomountUnset:
			// unset: omitted
		default:
			f := false
			rec.AutomountToken = &f
		}
		for _, ct := range w.containers {
			c := ct.rec
			c.Pods = ct.pods
			c.Privileged = ct.privileged
			c.RunAsNonRoot = boolOfRank(ct.runAsNonRt)
			c.ReadOnlyRootFs = boolOfRank(ct.readOnlyFs)
			c.RequestsSet = ct.requestsAll
			if len(ct.caps) > 0 {
				names := make([]string, 0, len(ct.caps))
				for n := range ct.caps {
					names = append(names, n)
				}
				sort.Strings(names)
				if len(names) > limitCapabilitiesAdd {
					names = names[:limitCapabilitiesAdd]
				}
				c.CapabilitiesAdd = names
			}
			rec.Containers = append(rec.Containers, c)
		}
		out = append(out, rec)
	}
	return out
}

// mostFrequent returns the most frequent key; a tie is broken by the smallest string.
func mostFrequent(counts map[string]int) string {
	best, bestN := "", -1
	for s, n := range counts {
		if n > bestN || (n == bestN && s < best) {
			best, bestN = s, n
		}
	}
	return best
}
