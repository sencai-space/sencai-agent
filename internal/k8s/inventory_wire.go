package k8s

// The wire contract of the cluster inventory (cluster-inventory-design.md §4.6, VM-301).
//
// Everything the agent ever sends about a cluster is one of the types in this file. They are defined once, for
// ALL seven sections, so VM-302/VM-303 (which add the netpol/ingress/rbac/argo collectors) never touch a wire
// type: JSON member order is the struct field order, `omitempty` is part of the contract, and
// testdata/inventory-wire-fields.golden.txt (TestWireFieldNamesGolden) makes adding or renaming a field a
// reviewed edit. The same shapes are decoded by sencai-backend (internal/clusterinventory); the byte-level
// fixture both sides test against is testdata/cluster-inventory-v1.golden.json.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"unicode/utf8"
)

// inventoryProtocol is the integer the agent and the backend negotiate (`protocol` in every request).
const inventoryProtocol = 1

// Phases of a snapshot upload.
const (
	invPhaseBegin  = "begin"
	invPhaseChunk  = "chunk"
	invPhaseCommit = "commit"
)

// Wire names of the sections, and the canonical order everything is sent, hashed and listed in.
const (
	secNodes           = "nodes"
	secNamespaces      = "namespaces"
	secNetworkPolicies = "networkPolicies"
	secWorkloads       = "workloads"
	secIngresses       = "ingresses"
	secRBAC            = "rbac"
	secArgo            = "argo"
)

// inventorySectionOrder is the canonical order of the seven sections (content hash, chunk layout, heartbeat report).
var inventorySectionOrder = []string{secNodes, secNamespaces, secNetworkPolicies, secWorkloads, secIngresses, secRBAC, secArgo}

// defaultInventorySections is what SENCAI_INVENTORY_SECTIONS means when it is not set (rbac and argo are opt-in).
var defaultInventorySections = []string{secNodes, secNamespaces, secNetworkPolicies, secWorkloads, secIngresses}

// Section statuses (§14).
const (
	invOK           = "ok"
	invPartial      = "partial"
	invForbidden    = "forbidden"
	invError        = "error"
	invNotInstalled = "not_installed"
	invDisabled     = "disabled"
)

// carriesRecords reports whether a section with this status sends its records (and is hashed with them).
func carriesRecords(status string) bool { return status == invOK || status == invPartial }

// Digest kinds (§4.5.2).
const (
	digestRepo   = "repo_digest"
	digestSpec   = "spec_pinned"
	digestConfig = "config_id"
	digestNone   = "none"
)

// Limits (§4.6.4), identical in the agent and the backend.
const (
	limitNodes                 = 1000
	limitNamespaces            = 5000
	limitNetworkPolicies       = 5000
	limitWorkloads             = 20000
	limitContainersPerWorkload = 64
	limitContainersTotal       = 50000
	limitIngresses             = 5000
	limitIngressHosts          = 64
	limitIngressTLS            = 16
	limitRBAC                  = 2000
	limitRBACSubjects          = 50
	limitRBACRoleRisks         = 16
	limitArgo                  = 2000
	limitCapabilitiesAdd       = 16
	limitChunks                = 200

	// chunkBudgetBytes is the agent's own ceiling for one chunk request body; the backend accepts the router's 1 MiB.
	chunkBudgetBytes = 700 * 1024
	// maxBeginBytes is the ceiling of a begin request body (the backend answers 413 above it).
	maxBeginBytes = 16 * 1024
	// maxSnapshotBytes bounds the projected snapshot held in memory (§4.10).
	maxSnapshotBytes = 24 << 20
)

// String length limits (§4.6.4). A record with a longer (or control-character) string is omitted, never shortened.
const (
	limName          = 253
	limNamespace     = 63
	limContainerName = 63
	limKind          = 63
	limImage         = 1024
	limImageID       = 1024
	limOSImage       = 255
	limKernel        = 128
	limKubelet       = 64
	limRuntime       = 128
	limProviderID    = 255
	limIP            = 45
	limRepo          = 255
	limPath          = 255
	limRevision      = 128
	limReason        = 200
	limDigest        = 71 // "sha256:" + 64 hex
	limPlatform      = 32
)

// ---------------------------------------------------------------------------------------------------------------------
// Requests
// ---------------------------------------------------------------------------------------------------------------------

// wireBegin opens a snapshot (§4.6.1).
type wireBegin struct {
	Protocol        int                 `json:"protocol"`
	Phase           string              `json:"phase"`
	SnapshotID      string              `json:"snapshotId"`
	CollectedAt     string              `json:"collectedAt"`
	Cluster         wireCluster         `json:"cluster"`
	Agent           wireAgent           `json:"agent"`
	NamespaceFilter wireNamespaceFilter `json:"namespaceFilter"`
	Sections        wireSections        `json:"sections"`
	Chunks          int                 `json:"chunks"`
	ContentHash     string              `json:"contentHash"`
}

type wireCluster struct {
	UID               string `json:"uid,omitempty"`
	KubernetesVersion string `json:"kubernetesVersion,omitempty"`
}

type wireAgent struct {
	Version string `json:"version"`
}

// wireNamespaceFilter carries the shape of the namespace scope, never its names: Hash is the SHA-256 of the sorted lists.
type wireNamespaceFilter struct {
	Mode       string `json:"mode"`
	AllowCount int    `json:"allowCount"`
	DenyCount  int    `json:"denyCount"`
	Hash       string `json:"hash"`
}

// wireSections always names all seven sections, in canonical order (a struct, not a map, so the order is fixed).
type wireSections struct {
	Nodes           wireSectionState `json:"nodes"`
	Namespaces      wireSectionState `json:"namespaces"`
	NetworkPolicies wireSectionState `json:"networkPolicies"`
	Workloads       wireSectionState `json:"workloads"`
	Ingresses       wireSectionState `json:"ingresses"`
	RBAC            wireSectionState `json:"rbac"`
	Argo            wireSectionState `json:"argo"`
}

// wireSectionState is one section as the begin request declares it. Containers is set for the workloads section only.
type wireSectionState struct {
	Status     string `json:"status"`
	Records    int    `json:"records"`
	Containers *int   `json:"containers,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// set returns a pointer to the state of the named section.
func (s *wireSections) set(name string) *wireSectionState {
	switch name {
	case secNodes:
		return &s.Nodes
	case secNamespaces:
		return &s.Namespaces
	case secNetworkPolicies:
		return &s.NetworkPolicies
	case secWorkloads:
		return &s.Workloads
	case secIngresses:
		return &s.Ingresses
	case secRBAC:
		return &s.RBAC
	case secArgo:
		return &s.Argo
	}
	return nil
}

// wireChunk carries records of the sections in canonical order; an empty section is omitted.
type wireChunk struct {
	Protocol        int                 `json:"protocol"`
	Phase           string              `json:"phase"`
	SnapshotID      string              `json:"snapshotId"`
	Index           int                 `json:"index"`
	Nodes           []wireNode          `json:"nodes,omitempty"`
	Namespaces      []wireNamespace     `json:"namespaces,omitempty"`
	NetworkPolicies []wireNetworkPolicy `json:"networkPolicies,omitempty"`
	Workloads       []wireWorkload      `json:"workloads,omitempty"`
	Ingresses       []wireIngress       `json:"ingresses,omitempty"`
	RBAC            []wireRBAC          `json:"rbac,omitempty"`
	Argo            []wireArgo          `json:"argo,omitempty"`
}

// wireCommit closes a snapshot.
type wireCommit struct {
	Protocol   int    `json:"protocol"`
	Phase      string `json:"phase"`
	SnapshotID string `json:"snapshotId"`
}

// ---------------------------------------------------------------------------------------------------------------------
// Records
// ---------------------------------------------------------------------------------------------------------------------

type wireNode struct {
	Name             string `json:"name"`
	OSImage          string `json:"osImage"`
	KernelVersion    string `json:"kernelVersion"`
	KubeletVersion   string `json:"kubeletVersion"`
	ContainerRuntime string `json:"containerRuntime"`
	Architecture     string `json:"architecture"`
	ControlPlane     bool   `json:"controlPlane"`
	Ready            *bool  `json:"ready,omitempty"`
	Unschedulable    bool   `json:"unschedulable"`
	ProviderID       string `json:"providerId,omitempty"`
	InternalIP       string `json:"internalIp,omitempty"`
}

type wireNamespace struct {
	Name       string `json:"name"`
	PSAEnforce string `json:"psaEnforce,omitempty"`
	PSAAudit   string `json:"psaAudit,omitempty"`
	PSAWarn    string `json:"psaWarn,omitempty"`
}

type wireNetworkPolicy struct {
	Namespace          string `json:"namespace"`
	Policies           int    `json:"policies"`
	DefaultDenyIngress bool   `json:"defaultDenyIngress"`
	DefaultDenyEgress  bool   `json:"defaultDenyEgress"`
}

type wireWorkload struct {
	Namespace          string          `json:"namespace"`
	Kind               string          `json:"kind"`
	Name               string          `json:"name"`
	ControllerInferred bool            `json:"controllerInferred"`
	Pods               int             `json:"pods"`
	HostNetwork        bool            `json:"hostNetwork"`
	HostPid            bool            `json:"hostPid"`
	ServiceAccount     string          `json:"serviceAccount"`
	AutomountToken     *bool           `json:"automountToken,omitempty"`
	Containers         []wireContainer `json:"containers"`
}

type wireContainer struct {
	Name            string   `json:"name"`
	Init            bool     `json:"init"`
	Image           string   `json:"image"`
	ImageID         string   `json:"imageId,omitempty"`
	PullPolicy      string   `json:"pullPolicy"`
	Digest          string   `json:"digest,omitempty"`
	DigestKind      string   `json:"digestKind"`
	Platform        string   `json:"platform,omitempty"`
	Privileged      bool     `json:"privileged"`
	RunAsNonRoot    *bool    `json:"runAsNonRoot,omitempty"`
	ReadOnlyRootFs  *bool    `json:"readOnlyRootFs,omitempty"`
	CapabilitiesAdd []string `json:"capabilitiesAdd,omitempty"`
	RequestsSet     bool     `json:"requestsSet"`
	Pods            int      `json:"pods"`
}

type wireIngress struct {
	Namespace string           `json:"namespace"`
	Name      string           `json:"name"`
	Class     string           `json:"class,omitempty"`
	Hosts     []string         `json:"hosts"`
	TLS       []wireIngressTLS `json:"tls"`
}

type wireIngressTLS struct {
	Hosts      []string `json:"hosts"`
	SecretName string   `json:"secretName,omitempty"`
}

type wireRBAC struct {
	Scope             string        `json:"scope"`
	Namespace         string        `json:"namespace,omitempty"`
	Name              string        `json:"name"`
	RoleKind          string        `json:"roleKind"`
	RoleName          string        `json:"roleName"`
	RoleRisks         []string      `json:"roleRisks"`
	Subjects          []wireSubject `json:"subjects"`
	SubjectsTruncated bool          `json:"subjectsTruncated"`
}

type wireSubject struct {
	Kind      string `json:"kind"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}

type wireArgo struct {
	Namespace      string `json:"namespace"`
	Name           string `json:"name"`
	Project        string `json:"project"`
	Sync           string `json:"sync"`
	Health         string `json:"health"`
	Revision       string `json:"revision,omitempty"`
	TargetRevision string `json:"targetRevision,omitempty"`
	Repo           string `json:"repo,omitempty"`
	Path           string `json:"path,omitempty"`
	DestNamespace  string `json:"destNamespace,omitempty"`
	AutoSync       bool   `json:"autoSync"`
}

// ---------------------------------------------------------------------------------------------------------------------
// Compact JSON and the content-hash view
// ---------------------------------------------------------------------------------------------------------------------

// marshalCompact is the one JSON encoding of a record: compact, member order as declared, no HTML escaping. Chunk
// bodies are assembled from it and the content hash is computed over it, so both sides of the wire see the same bytes.
func marshalCompact(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// hashWorkload and hashContainer are wireWorkload/wireContainer without their `pods` members (§4.6.3: pod counts do
// not change the content hash, so a replica count flapping does not turn an unchanged cluster into a full upload).
// TestHashViewMatchesWireTypes keeps them in step with the wire types by reflection.
type hashWorkload struct {
	Namespace          string          `json:"namespace"`
	Kind               string          `json:"kind"`
	Name               string          `json:"name"`
	ControllerInferred bool            `json:"controllerInferred"`
	HostNetwork        bool            `json:"hostNetwork"`
	HostPid            bool            `json:"hostPid"`
	ServiceAccount     string          `json:"serviceAccount"`
	AutomountToken     *bool           `json:"automountToken,omitempty"`
	Containers         []hashContainer `json:"containers"`
}

type hashContainer struct {
	Name            string   `json:"name"`
	Init            bool     `json:"init"`
	Image           string   `json:"image"`
	ImageID         string   `json:"imageId,omitempty"`
	PullPolicy      string   `json:"pullPolicy"`
	Digest          string   `json:"digest,omitempty"`
	DigestKind      string   `json:"digestKind"`
	Platform        string   `json:"platform,omitempty"`
	Privileged      bool     `json:"privileged"`
	RunAsNonRoot    *bool    `json:"runAsNonRoot,omitempty"`
	ReadOnlyRootFs  *bool    `json:"readOnlyRootFs,omitempty"`
	CapabilitiesAdd []string `json:"capabilitiesAdd,omitempty"`
	RequestsSet     bool     `json:"requestsSet"`
}

func (w wireWorkload) hashView() hashWorkload {
	h := hashWorkload{
		Namespace: w.Namespace, Kind: w.Kind, Name: w.Name, ControllerInferred: w.ControllerInferred,
		HostNetwork: w.HostNetwork, HostPid: w.HostPid, ServiceAccount: w.ServiceAccount, AutomountToken: w.AutomountToken,
		Containers: make([]hashContainer, 0, len(w.Containers)),
	}
	for _, c := range w.Containers {
		h.Containers = append(h.Containers, hashContainer{
			Name: c.Name, Init: c.Init, Image: c.Image, ImageID: c.ImageID, PullPolicy: c.PullPolicy, Digest: c.Digest,
			DigestKind: c.DigestKind, Platform: c.Platform, Privileged: c.Privileged, RunAsNonRoot: c.RunAsNonRoot,
			ReadOnlyRootFs: c.ReadOnlyRootFs, CapabilitiesAdd: c.CapabilitiesAdd, RequestsSet: c.RequestsSet,
		})
	}
	return h
}

// ---------------------------------------------------------------------------------------------------------------------
// Section results
// ---------------------------------------------------------------------------------------------------------------------

// sectionResult is what one collector returns. Exactly the slice matching the collector's Name() is non-nil.
type sectionResult struct {
	Status     string // ok | partial | forbidden | error | not_installed | disabled
	Reason     string // <= 200 chars, no object content
	Records    int    // number of records in the slice below
	Containers int    // workloads only: total containers in all workload records

	Nodes           []wireNode
	Namespaces      []wireNamespace
	NetworkPolicies []wireNetworkPolicy
	Workloads       []wireWorkload
	Ingresses       []wireIngress
	RBAC            []wireRBAC
	Argo            []wireArgo
}

// recordCount is the number of records currently held for the named section.
func (r *sectionResult) recordCount(name string) int {
	switch name {
	case secNodes:
		return len(r.Nodes)
	case secNamespaces:
		return len(r.Namespaces)
	case secNetworkPolicies:
		return len(r.NetworkPolicies)
	case secWorkloads:
		return len(r.Workloads)
	case secIngresses:
		return len(r.Ingresses)
	case secRBAC:
		return len(r.RBAC)
	case secArgo:
		return len(r.Argo)
	}
	return 0
}

// clearRecords drops every record (a section that is not ok/partial never sends one, whatever a collector returned).
func (r *sectionResult) clearRecords() {
	r.Nodes, r.Namespaces, r.NetworkPolicies, r.Workloads, r.Ingresses, r.RBAC, r.Argo = nil, nil, nil, nil, nil, nil, nil
	r.Records, r.Containers = 0, 0
}

// forEachRecord calls fn with every record of the named section as a value: the record itself, or for the hash view
// the workload without its pod counts.
func (r *sectionResult) forEachRecord(name string, hashView bool, fn func(rec any)) {
	switch name {
	case secNodes:
		for _, x := range r.Nodes {
			fn(x)
		}
	case secNamespaces:
		for _, x := range r.Namespaces {
			fn(x)
		}
	case secNetworkPolicies:
		for _, x := range r.NetworkPolicies {
			fn(x)
		}
	case secWorkloads:
		for _, x := range r.Workloads {
			if hashView {
				fn(x.hashView())
			} else {
				fn(x)
			}
		}
	case secIngresses:
		for _, x := range r.Ingresses {
			fn(x)
		}
	case secRBAC:
		for _, x := range r.RBAC {
			fn(x)
		}
	case secArgo:
		for _, x := range r.Argo {
			fn(x)
		}
	}
}

// computeContentHash is §4.6.3: SHA-256 over, per section in canonical order, the header line
// "<section> 0x1E <status> 0x1E <reason> 0x0A" and then each record's compact JSON (pod counts removed) plus 0x0A.
// A section whose records are not sent contributes only its header line.
func computeContentHash(results map[string]*sectionResult) (string, error) {
	h := sha256.New()
	for _, name := range inventorySectionOrder {
		r := results[name]
		if r == nil {
			r = &sectionResult{Status: invDisabled}
		}
		h.Write([]byte(name))
		h.Write([]byte{0x1e})
		h.Write([]byte(r.Status))
		h.Write([]byte{0x1e})
		h.Write([]byte(r.Reason))
		h.Write([]byte{0x0a})
		if !carriesRecords(r.Status) {
			continue
		}
		var firstErr error
		r.forEachRecord(name, true, func(rec any) {
			b, err := marshalCompact(rec)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			h.Write(b)
			h.Write([]byte{0x0a})
		})
		if firstErr != nil {
			return "", firstErr
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ---------------------------------------------------------------------------------------------------------------------
// Normalisation: nested ordering and non-nil slices
// ---------------------------------------------------------------------------------------------------------------------

// normalizeAndSort puts every record of the section in its canonical form and the section in its canonical order
// (sort keys of §4.6.3, bytewise). It is idempotent, so a collector may or may not have sorted already.
func (r *sectionResult) normalizeAndSort(name string) {
	switch name {
	case secNodes:
		sort.SliceStable(r.Nodes, func(i, j int) bool { return r.Nodes[i].Name < r.Nodes[j].Name })
	case secNamespaces:
		sort.SliceStable(r.Namespaces, func(i, j int) bool { return r.Namespaces[i].Name < r.Namespaces[j].Name })
	case secNetworkPolicies:
		sort.SliceStable(r.NetworkPolicies, func(i, j int) bool { return r.NetworkPolicies[i].Namespace < r.NetworkPolicies[j].Namespace })
	case secWorkloads:
		for i := range r.Workloads {
			sortContainers(r.Workloads[i].Containers)
			if r.Workloads[i].Containers == nil {
				r.Workloads[i].Containers = []wireContainer{}
			}
		}
		sort.SliceStable(r.Workloads, func(i, j int) bool {
			a, b := r.Workloads[i], r.Workloads[j]
			if a.Namespace != b.Namespace {
				return a.Namespace < b.Namespace
			}
			if a.Kind != b.Kind {
				return a.Kind < b.Kind
			}
			return a.Name < b.Name
		})
	case secIngresses:
		for i := range r.Ingresses {
			r.Ingresses[i].normalize()
		}
		sort.SliceStable(r.Ingresses, func(i, j int) bool {
			a, b := r.Ingresses[i], r.Ingresses[j]
			if a.Namespace != b.Namespace {
				return a.Namespace < b.Namespace
			}
			return a.Name < b.Name
		})
	case secRBAC:
		for i := range r.RBAC {
			r.RBAC[i].normalize()
		}
		sort.SliceStable(r.RBAC, func(i, j int) bool {
			a, b := r.RBAC[i], r.RBAC[j]
			if a.Scope != b.Scope {
				return a.Scope < b.Scope
			}
			if a.Namespace != b.Namespace {
				return a.Namespace < b.Namespace
			}
			return a.Name < b.Name
		})
	case secArgo:
		sort.SliceStable(r.Argo, func(i, j int) bool {
			a, b := r.Argo[i], r.Argo[j]
			if a.Namespace != b.Namespace {
				return a.Namespace < b.Namespace
			}
			return a.Name < b.Name
		})
	}
}

// sortContainers orders containers by (init=false first, name, platform); image and imageId are the final tie-breakers
// so two records of one merge key family can never swap places between cycles.
func sortContainers(cs []wireContainer) {
	sort.SliceStable(cs, func(i, j int) bool {
		a, b := cs[i], cs[j]
		if a.Init != b.Init {
			return !a.Init
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Platform != b.Platform {
			return a.Platform < b.Platform
		}
		if a.Image != b.Image {
			return a.Image < b.Image
		}
		return a.ImageID < b.ImageID
	})
}

// normalize sorts hosts and TLS entries and turns nil slices into empty ones (the wire has `[]`, never `null`).
func (w *wireIngress) normalize() {
	if w.Hosts == nil {
		w.Hosts = []string{}
	}
	sort.Strings(w.Hosts)
	if w.TLS == nil {
		w.TLS = []wireIngressTLS{}
	}
	for i := range w.TLS {
		if w.TLS[i].Hosts == nil {
			w.TLS[i].Hosts = []string{}
		}
		sort.Strings(w.TLS[i].Hosts)
	}
	sort.SliceStable(w.TLS, func(i, j int) bool {
		return strings.Join(w.TLS[i].Hosts, ",") < strings.Join(w.TLS[j].Hosts, ",")
	})
}

// normalize sorts risk tags and subjects (kind, namespace, name) and turns nil slices into empty ones.
func (w *wireRBAC) normalize() {
	if w.RoleRisks == nil {
		w.RoleRisks = []string{}
	}
	sort.Strings(w.RoleRisks)
	if w.Subjects == nil {
		w.Subjects = []wireSubject{}
	}
	sort.SliceStable(w.Subjects, func(i, j int) bool {
		a, b := w.Subjects[i], w.Subjects[j]
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
}

// ---------------------------------------------------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------------------------------------------------

// Reasons the agent gives for a partial section.
const (
	reasonTruncated        = "truncated"
	reasonRecordTooLong    = "record_too_long"
	reasonRecordInvalid    = "record_invalid"
	reasonTooManyContainer = "too_many_containers"
)

// strCheck accumulates the verdict of a record's string fields: the first problem wins.
type strCheck struct{ reason string }

// s checks one string against its maximum length and for control characters.
func (c *strCheck) s(v string, max int) {
	if c.reason != "" {
		return
	}
	switch {
	case len(v) > max:
		c.reason = reasonRecordTooLong
	case hasControlChars(v) || !utf8.ValidString(v):
		c.reason = reasonRecordInvalid
	}
}

// list checks every string of a list (and the list length against maxItems).
func (c *strCheck) list(vs []string, maxItems, maxLen int) {
	if c.reason != "" {
		return
	}
	if len(vs) > maxItems {
		c.reason = reasonRecordTooLong
		return
	}
	for _, v := range vs {
		c.s(v, maxLen)
	}
}

func hasControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

// invalidReason returns "" when the record respects every limit, else the reason it must be omitted.
func (n wireNode) invalidReason() string {
	var c strCheck
	c.s(n.Name, limName)
	c.s(n.OSImage, limOSImage)
	c.s(n.KernelVersion, limKernel)
	c.s(n.KubeletVersion, limKubelet)
	c.s(n.ContainerRuntime, limRuntime)
	c.s(n.Architecture, limKind)
	c.s(n.ProviderID, limProviderID)
	c.s(n.InternalIP, limIP)
	return c.reason
}

func (n wireNamespace) invalidReason() string {
	var c strCheck
	c.s(n.Name, limNamespace)
	return c.reason
}

func (n wireNetworkPolicy) invalidReason() string {
	var c strCheck
	c.s(n.Namespace, limNamespace)
	return c.reason
}

func (w wireWorkload) invalidReason() string {
	var c strCheck
	c.s(w.Namespace, limNamespace)
	c.s(w.Kind, limKind)
	c.s(w.Name, limName)
	c.s(w.ServiceAccount, limName)
	if c.reason == "" && len(w.Containers) > limitContainersPerWorkload {
		return reasonTooManyContainer
	}
	for _, ct := range w.Containers {
		c.s(ct.Name, limContainerName)
		c.s(ct.Image, limImage)
		c.s(ct.ImageID, limImageID)
		c.s(ct.Digest, limDigest)
		c.s(ct.Platform, limPlatform)
		c.list(ct.CapabilitiesAdd, limitCapabilitiesAdd, 32)
	}
	return c.reason
}

func (w wireIngress) invalidReason() string {
	var c strCheck
	c.s(w.Namespace, limNamespace)
	c.s(w.Name, limName)
	c.s(w.Class, limName)
	c.list(w.Hosts, limitIngressHosts, limName)
	if c.reason == "" && len(w.TLS) > limitIngressTLS {
		return reasonRecordTooLong
	}
	for _, t := range w.TLS {
		c.list(t.Hosts, limitIngressHosts, limName)
		c.s(t.SecretName, limName)
	}
	return c.reason
}

func (w wireRBAC) invalidReason() string {
	var c strCheck
	c.s(w.Scope, limKind)
	c.s(w.Namespace, limNamespace)
	c.s(w.Name, limName)
	c.s(w.RoleKind, limKind)
	c.s(w.RoleName, limName)
	c.list(w.RoleRisks, limitRBACRoleRisks, 64)
	if c.reason == "" && len(w.Subjects) > limitRBACSubjects {
		return reasonRecordTooLong
	}
	for _, s := range w.Subjects {
		c.s(s.Kind, limKind)
		c.s(s.Namespace, limName)
		c.s(s.Name, limName)
	}
	return c.reason
}

func (w wireArgo) invalidReason() string {
	var c strCheck
	c.s(w.Namespace, limNamespace)
	c.s(w.Name, limName)
	c.s(w.Project, limName)
	c.s(w.Sync, limKind)
	c.s(w.Health, limKind)
	c.s(w.Revision, limRevision)
	c.s(w.TargetRevision, limRevision)
	c.s(w.Repo, limRepo)
	c.s(w.Path, limPath)
	c.s(w.DestNamespace, limNamespace)
	return c.reason
}

// capBytes cuts s to at most max bytes without leaving a partial rune (unlike truncateText it never adds a marker, so
// the bound is exact).
func capBytes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return strings.ToValidUTF8(s[:max], "")
}

// addReason merges a partial-section reason into the existing one, within the 200 character cap.
func addReason(existing, add string) string {
	switch {
	case add == "" || existing == add || strings.Contains(existing, add):
		return existing
	case existing == "":
		return add
	}
	return capBytes(existing+"; "+add, limReason)
}

// filterRecords keeps the valid records of a slice and reports the reason of the first dropped one.
func filterRecords[T interface{ invalidReason() string }](in []T) (out []T, dropReason string) {
	out = make([]T, 0, len(in))
	for _, rec := range in {
		if r := rec.invalidReason(); r != "" {
			if dropReason == "" {
				dropReason = r
			}
			continue
		}
		out = append(out, rec)
	}
	return out, dropReason
}

// truncateTo cuts a sorted slice to its limit and reports whether anything was cut.
func truncateTo[T any](in []T, limit int) ([]T, bool) {
	if len(in) > limit {
		return in[:limit], true
	}
	return in, false
}

// applyLimits is the single place the §4.6.4 limits are enforced, for every section and every collector: invalid
// records are omitted (never shortened), an over-limit section keeps its deterministic sorted prefix, and a section
// that is not ok/partial sends no record at all. A section that lost anything becomes `partial` (not `ok`): the
// backend does not sweep a partial section, so a dropped record can never look like a fixed one.
func (r *sectionResult) applyLimits(name string) {
	if !carriesRecords(r.Status) {
		r.clearRecords()
		r.Reason = capBytes(r.Reason, limReason)
		return
	}
	var dropped string
	var cut bool
	switch name {
	case secNodes:
		r.Nodes, dropped = filterRecords(r.Nodes)
	case secNamespaces:
		r.Namespaces, dropped = filterRecords(r.Namespaces)
	case secNetworkPolicies:
		r.NetworkPolicies, dropped = filterRecords(r.NetworkPolicies)
	case secWorkloads:
		r.Workloads, dropped = filterRecords(r.Workloads)
	case secIngresses:
		r.Ingresses, dropped = filterRecords(r.Ingresses)
	case secRBAC:
		r.RBAC, dropped = filterRecords(r.RBAC)
	case secArgo:
		r.Argo, dropped = filterRecords(r.Argo)
	}
	r.normalizeAndSort(name)
	switch name {
	case secNodes:
		r.Nodes, cut = truncateTo(r.Nodes, limitNodes)
	case secNamespaces:
		r.Namespaces, cut = truncateTo(r.Namespaces, limitNamespaces)
	case secNetworkPolicies:
		r.NetworkPolicies, cut = truncateTo(r.NetworkPolicies, limitNetworkPolicies)
	case secWorkloads:
		r.Workloads, cut = truncateTo(r.Workloads, limitWorkloads)
		total := 0
		for i, w := range r.Workloads {
			if total+len(w.Containers) > limitContainersTotal {
				r.Workloads, cut = r.Workloads[:i], true
				break
			}
			total += len(w.Containers)
		}
	case secIngresses:
		r.Ingresses, cut = truncateTo(r.Ingresses, limitIngresses)
	case secRBAC:
		r.RBAC, cut = truncateTo(r.RBAC, limitRBAC)
	case secArgo:
		r.Argo, cut = truncateTo(r.Argo, limitArgo)
	}
	if dropped != "" || cut {
		r.Status = invPartial
		r.Reason = addReason(r.Reason, dropped)
		if cut {
			r.Reason = addReason(r.Reason, reasonTruncated)
		}
	}
	r.Reason = capBytes(r.Reason, limReason)
	r.recount(name)
}

// recount refreshes Records and Containers from the slices.
func (r *sectionResult) recount(name string) {
	r.Records = r.recordCount(name)
	r.Containers = 0
	for _, w := range r.Workloads {
		r.Containers += len(w.Containers)
	}
}

// truncateRecords keeps the first n records of the named section.
func (r *sectionResult) truncateRecords(name string, n int) {
	switch name {
	case secNodes:
		r.Nodes = r.Nodes[:n]
	case secNamespaces:
		r.Namespaces = r.Namespaces[:n]
	case secNetworkPolicies:
		r.NetworkPolicies = r.NetworkPolicies[:n]
	case secWorkloads:
		r.Workloads = r.Workloads[:n]
	case secIngresses:
		r.Ingresses = r.Ingresses[:n]
	case secRBAC:
		r.RBAC = r.RBAC[:n]
	case secArgo:
		r.Argo = r.Argo[:n]
	}
	r.recount(name)
}
