package fleetsig

import "testing"

// The two k8s traffic kinds belong to their own profile (CLOUD-36): a k8s verifier accepts only them,
// a host verifier refuses them, and neither accepts the other's kinds.
func TestK8sProfileAcceptsOnlyK8sKinds(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	e.opts.Profile = ProfileK8s
	e.restart()
	e.mustAccept(spec{kind: KindK8sTrafficSwitch})
	e.mustAccept(spec{kind: KindK8sTrafficRollback})
	for _, k := range []string{KindExec, KindScan, KindRevoke, KindUpdate} {
		e.mustReject(spec{kind: k}, BadPayload)
	}
}

func TestHostProfileRefusesK8sKinds(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	e.mustReject(spec{kind: KindK8sTrafficSwitch}, BadPayload)
	e.mustReject(spec{kind: KindK8sTrafficRollback}, BadPayload)
	e.mustAccept(spec{kind: KindScan})
}

func TestK8sTrafficBoundToAgentAndReplayRefused(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	e.opts.Profile = ProfileK8s
	e.restart()
	e.mustReject(spec{kind: KindK8sTrafficSwitch, aid: "ffffffffffffffffffffffffffffffff"}, WrongAgent)
	s := spec{kind: KindK8sTrafficSwitch, jti: newJTI()}
	e.mustAccept(s)
	e.mustReject(s, Replay)
	// same command id under a fresh jti is a replay too (single-use command id)
	e.mustReject(spec{kind: KindK8sTrafficSwitch, cid: "cid-" + s.jti}, Replay)
}

func TestK8sTrafficArgsAreStrict(t *testing.T) {
	e := newTestEnv(t, ModeRequired)
	e.opts.Profile = ProfileK8s
	e.restart()
	ok := `{"deployment":"` + tOrg + `","namespace":"shop","object_kind":"TraefikService","object_name":"api"`
	for name, args := range map[string]string{
		"weight above 100": ok + `,"green_weight":101}`,
		"negative weight":  ok + `,"green_weight":-1}`,
		"unknown member":   ok + `,"green_weight":5,"extra":1}`,
		"missing weight":   ok + `}`,
		"bad kind":         `{"deployment":"` + tOrg + `","namespace":"shop","object_kind":"Secret","object_name":"api","green_weight":5}`,
		"namespace escape": `{"deployment":"` + tOrg + `","namespace":"../x","object_kind":"Service","object_name":"api","green_weight":5}`,
		"uppercase object": `{"deployment":"` + tOrg + `","namespace":"shop","object_kind":"Service","object_name":"API","green_weight":5}`,
	} {
		t.Run(name, func(t *testing.T) { e.mustReject(spec{kind: KindK8sTrafficSwitch, args: args}, BadPayload) })
	}
	// a rollback carries no weight
	e.mustReject(spec{kind: KindK8sTrafficRollback, args: ok + `,"green_weight":5}`}, BadPayload)
}
