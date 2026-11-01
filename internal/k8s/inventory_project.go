package k8s

// Allowlist projection of the Kubernetes objects the inventory reads (cluster-inventory-design.md §4.4, decision D-02).
//
// A LIST of pods returns full Pod objects: env values, args, volumes, secret references, annotations (and with
// kubectl apply the whole applied manifest in kubectl.kubernetes.io/last-applied-configuration). The boundary that
// keeps all of that inside the cluster is this file: the API's JSON is decoded into the structs below, which have
// NO field for anything that is not on the allowlist. encoding/json skips what it has no field for, so an env value
// is never decoded, retained, serialised or logged, and a field somebody adds later cannot leak by accident: it has to
// be added here, in the wire golden and in the leak tests on purpose.
//
// Nothing in the inventory path uses corev1.Pod and friends (TestInventoryFilesDoNotImportCoreV1 enforces it).
//
// Honest limit, same as secretmeta.go: response pages pass through process memory in a buffer, and the JSON decoder
// scans every byte. The guarantee is about what is DECODED, RETAINED, SERIALISED and LOGGED, not about which bytes the
// process ever held.

import (
	"bytes"
	"encoding/json"
)

// closedLabelKeys is the package-level closed set of label keys the inventory ever keeps. Every other label (and its
// value) is discarded while the object is scanned. Changing this set is a reviewed change to what leaves the cluster.
var closedLabelKeys = map[string]bool{
	"pod-template-hash":                     true, // pods: Deployment inference only, never sent
	"node-role.kubernetes.io/control-plane": true, // nodes: control-plane flag only, the value is ignored
	"node-role.kubernetes.io/master":        true, // nodes: legacy spelling of the same
	"pod-security.kubernetes.io/enforce":    true, // namespaces: Pod Security Admission levels
	"pod-security.kubernetes.io/audit":      true,
	"pod-security.kubernetes.io/warn":       true,
}

const (
	labelPodTemplateHash = "pod-template-hash"
	labelNodeControl     = "node-role.kubernetes.io/control-plane"
	labelNodeMaster      = "node-role.kubernetes.io/master"
	labelPSAEnforce      = "pod-security.kubernetes.io/enforce"
	labelPSAAudit        = "pod-security.kubernetes.io/audit"
	labelPSAWarn         = "pod-security.kubernetes.io/warn"
)

// maxKeptLabelValue bounds a retained label value; Kubernetes limits them to 63 characters.
const maxKeptLabelValue = 253

// labelSubset decodes a labels object and keeps ONLY the keys of closedLabelKeys. The decoder walks the object token
// by token and skips every other value into a single reused buffer, so a canary label is never held beyond the moment
// it is scanned.
type labelSubset map[string]string

func (l *labelSubset) UnmarshalJSON(data []byte) error {
	*l = nil
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil // not an object: nothing to keep, never an error that would fail the whole page
	}
	var skip json.RawMessage
	out := map[string]string{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			break
		}
		key, _ := kt.(string)
		if !closedLabelKeys[key] {
			if err := dec.Decode(&skip); err != nil {
				break
			}
			continue
		}
		var v any
		if err := dec.Decode(&v); err != nil {
			break
		}
		if s, ok := v.(string); ok && len(s) <= maxKeptLabelValue {
			out[key] = s
		}
	}
	if len(out) > 0 {
		*l = out
	}
	return nil
}

// presenceKeys is the closed set presenceSet looks for: the resource names whose request presence matters.
var presenceKeys = map[string]bool{"cpu": true, "memory": true}

// presenceSet records which keys of presenceKeys exist in a JSON object and nothing else: values are never kept.
type presenceSet struct {
	CPU    bool
	Memory bool
}

func (p *presenceSet) UnmarshalJSON(data []byte) error {
	*p = presenceSet{}
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil
	}
	var skip json.RawMessage
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			break
		}
		switch key, _ := kt.(string); {
		case key == "cpu" && presenceKeys[key]:
			p.CPU = true
		case key == "memory" && presenceKeys[key]:
			p.Memory = true
		}
		if err := dec.Decode(&skip); err != nil {
			break
		}
	}
	return nil
}

// countOnly records the length of a JSON array and nothing of its elements.
type countOnly int

func (c *countOnly) UnmarshalJSON(data []byte) error {
	*c = 0
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return nil
	}
	var skip json.RawMessage
	n := 0
	for dec.More() {
		if err := dec.Decode(&skip); err != nil {
			break
		}
		n++
	}
	*c = countOnly(n)
	return nil
}

// ---------------------------------------------------------------------------------------------------------------------
// List envelope
// ---------------------------------------------------------------------------------------------------------------------

// listMeta is the only part of a list response the pager itself reads.
type listMeta struct {
	Metadata struct {
		Continue string `json:"continue"`
	} `json:"metadata"`
}

// decodeJSON decodes data into v. It exists so the inventory path has one decoding entry point; unknown fields are
// ignored on purpose (that is the projection).
func decodeJSON(data []byte, v any) error {
	return json.NewDecoder(bytes.NewReader(data)).Decode(v)
}

// ---------------------------------------------------------------------------------------------------------------------
// Pod
// ---------------------------------------------------------------------------------------------------------------------

type podList struct {
	Items []podProj `json:"items"`
}

// podProj is the Pod allowlist of §4.4: and only that. There is deliberately no field for env, envFrom, args, command,
// volumes, volumeMounts, imagePullSecrets, annotations, uid, podIP, hostIP, conditions, ports, probes, lifecycle,
// limits, ephemeralContainers or hostAliases.
type podProj struct {
	Metadata struct {
		Name            string         `json:"name"`
		Namespace       string         `json:"namespace"`
		Labels          labelSubset    `json:"labels"`
		OwnerReferences []ownerRefProj `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		ServiceAccountName           string `json:"serviceAccountName"`
		AutomountServiceAccountToken *bool  `json:"automountServiceAccountToken"`
		HostNetwork                  bool   `json:"hostNetwork"`
		HostPID                      bool   `json:"hostPID"`
		NodeName                     string `json:"nodeName"` // only to look the node's platform up; never stored in a record
		SecurityContext              struct {
			RunAsNonRoot *bool `json:"runAsNonRoot"`
		} `json:"securityContext"`
		Containers     []containerProj `json:"containers"`
		InitContainers []containerProj `json:"initContainers"`
	} `json:"spec"`
	Status struct {
		Phase                 string       `json:"phase"`
		ContainerStatuses     []statusProj `json:"containerStatuses"`
		InitContainerStatuses []statusProj `json:"initContainerStatuses"`
	} `json:"status"`
}

type ownerRefProj struct {
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	Controller *bool  `json:"controller"`
}

type containerProj struct {
	Name            string `json:"name"`
	Image           string `json:"image"`
	ImagePullPolicy string `json:"imagePullPolicy"`
	SecurityContext struct {
		Privileged             *bool `json:"privileged"`
		RunAsNonRoot           *bool `json:"runAsNonRoot"`
		ReadOnlyRootFilesystem *bool `json:"readOnlyRootFilesystem"`
		Capabilities           struct {
			Add []string `json:"add"`
		} `json:"capabilities"`
	} `json:"securityContext"`
	Resources struct {
		Requests presenceSet `json:"requests"`
	} `json:"resources"`
}

type statusProj struct {
	Name    string `json:"name"`
	ImageID string `json:"imageID"`
}

// ---------------------------------------------------------------------------------------------------------------------
// Node
// ---------------------------------------------------------------------------------------------------------------------

type nodeList struct {
	Items []nodeProj `json:"items"`
}

type nodeProj struct {
	Metadata struct {
		Name   string      `json:"name"`
		Labels labelSubset `json:"labels"`
	} `json:"metadata"`
	Spec struct {
		Unschedulable bool   `json:"unschedulable"`
		ProviderID    string `json:"providerID"`
	} `json:"spec"`
	Status struct {
		NodeInfo struct {
			OSImage                 string `json:"osImage"`
			KernelVersion           string `json:"kernelVersion"`
			KubeletVersion          string `json:"kubeletVersion"`
			ContainerRuntimeVersion string `json:"containerRuntimeVersion"`
			Architecture            string `json:"architecture"`
			// OperatingSystem only completes the image platform ("linux/amd64"); it is not part of a node record.
			OperatingSystem string `json:"operatingSystem"`
		} `json:"nodeInfo"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
		Addresses []struct {
			Type    string `json:"type"`
			Address string `json:"address"`
		} `json:"addresses"`
	} `json:"status"`
}

// ---------------------------------------------------------------------------------------------------------------------
// Namespace
// ---------------------------------------------------------------------------------------------------------------------

type namespaceList struct {
	Items []namespaceProj `json:"items"`
}

type namespaceProj struct {
	Metadata struct {
		Name   string      `json:"name"`
		Labels labelSubset `json:"labels"`
	} `json:"metadata"`
}

// namespaceUID is the single GET of namespace kube-system: only metadata.uid is decoded (§4.3).
type namespaceUID struct {
	Metadata struct {
		UID string `json:"uid"`
	} `json:"metadata"`
}

// psaLevel returns a Pod Security Admission level when v is one of the three known ones, else "".
func psaLevel(v string) string {
	switch v {
	case "privileged", "baseline", "restricted":
		return v
	}
	return ""
}

// validClusterUID accepts what a Kubernetes UID looks like (the backend stores 64 characters at most).
func validClusterUID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' || c == '-') {
			return false
		}
	}
	return true
}
