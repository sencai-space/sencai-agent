package k8s

import (
	"context"
	"errors"
	"log"
)

// collectNodes is the `nodes` section: the facts needed to join a cluster node to a host-agent host (name, versions,
// providerId, first InternalIP), nothing else. Allowlist: Node row of cluster-inventory contract §4.4.
type collectNodes struct{}

func (collectNodes) Name() string { return secNodes }

func (collectNodes) Collect(ctx context.Context, kr kubeReader, _ nsFilter, _ *cycleFacts, _ *log.Logger) sectionResult {
	var recs []wireNode
	err := listAll(ctx, kr, "/api/v1/nodes", nil, pageSizeNodes, func() { recs = nil }, func(page []byte) error {
		var l nodeList
		if err := decodeJSON(page, &l); err != nil {
			return errors.New("unparseable node list")
		}
		for i := range l.Items {
			if rec, ok := nodeRecord(&l.Items[i]); ok {
				recs = append(recs, rec)
			}
		}
		return nil
	})
	if err != nil {
		return kubeErrorResult("nodes", err)
	}
	res := sectionResult{Status: invOK, Nodes: recs}
	res.normalizeAndSort(secNodes)
	return res
}

// nodeRecord projects one node. A node without a name is not a record.
func nodeRecord(n *nodeProj) (wireNode, bool) {
	if n.Metadata.Name == "" {
		return wireNode{}, false
	}
	rec := wireNode{
		Name:             n.Metadata.Name,
		OSImage:          n.Status.NodeInfo.OSImage,
		KernelVersion:    n.Status.NodeInfo.KernelVersion,
		KubeletVersion:   n.Status.NodeInfo.KubeletVersion,
		ContainerRuntime: n.Status.NodeInfo.ContainerRuntimeVersion,
		Architecture:     n.Status.NodeInfo.Architecture,
		Unschedulable:    n.Spec.Unschedulable,
		ProviderID:       n.Spec.ProviderID,
	}
	_, cp := n.Metadata.Labels[labelNodeControl]
	_, master := n.Metadata.Labels[labelNodeMaster]
	rec.ControlPlane = cp || master
	for _, c := range n.Status.Conditions {
		if c.Type != "Ready" {
			continue
		}
		switch c.Status {
		case "True":
			t := true
			rec.Ready = &t
		case "False":
			f := false
			rec.Ready = &f
		}
		break
	}
	for _, a := range n.Status.Addresses {
		if a.Type == "InternalIP" && a.Address != "" {
			rec.InternalIP = a.Address
			break
		}
	}
	return rec, true
}

// nodePlatform is "os/architecture" of a node (e.g. linux/amd64), "" when either is unknown.
func nodePlatform(n *nodeProj) string {
	os, arch := n.Status.NodeInfo.OperatingSystem, n.Status.NodeInfo.Architecture
	if os == "" || arch == "" || len(os) > 16 || len(arch) > 16 {
		return ""
	}
	return os + "/" + arch
}

// readNodePlatforms maps node name -> platform. It is best effort: a failed read leaves the map empty and containers
// simply carry no platform (§4.1). Nothing from it is sent unless the nodes section is enabled.
func readNodePlatforms(ctx context.Context, kr kubeReader) map[string]string {
	out := map[string]string{}
	_ = listAll(ctx, kr, "/api/v1/nodes", nil, pageSizeNodes, func() { out = map[string]string{} }, func(page []byte) error {
		var l nodeList
		if err := decodeJSON(page, &l); err != nil {
			return errors.New("unparseable node list")
		}
		for i := range l.Items {
			if name, p := l.Items[i].Metadata.Name, nodePlatform(&l.Items[i]); name != "" && p != "" {
				out[name] = p
			}
		}
		return nil
	})
	return out
}
