package k8s

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

const (
	trAgent = "a1b2c3d4e5f60718293a4b5c6d7e8f90"
	trOrg   = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"
	trDep   = "d1b2c3d4e5f60718293a4b5c6d7e8f91"
	trNS    = "shop"
)

var trJTI atomic.Int64

type trHarness struct {
	t    *testing.T
	key  *ecdsa.PrivateKey
	kid  string
	d    Deps
	dyn  *dynfake.FakeDynamicClient
	logs *bytes.Buffer
	now  time.Time
}

func newTrHarness(t *testing.T, allow string, endpoints bool) *trHarness {
	t.Helper()
	pk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&pk.PublicKey)
	kid := fleetsig.KIDOf(der)
	ks, err := fleetsig.NewKeySetFromKeys(&fleetsig.Key{KID: kid, Role: fleetsig.RoleCommand, Pub: &pk.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	h := &trHarness{t: t, key: pk, kid: kid, logs: &bytes.Buffer{}, now: time.Now()}
	svc := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "traefik.io/v1alpha1", "kind": "TraefikService",
		"metadata": map[string]any{"name": "api", "namespace": trNS},
		"spec": map[string]any{"weighted": map[string]any{"services": []any{
			map[string]any{"name": "api-blue", "port": int64(80), "weight": int64(100)},
			map[string]any{"name": "api-green", "port": int64(80), "weight": int64(0)},
		}}},
	}}
	scheme := runtime.NewScheme()
	h.dyn = dynfake.NewSimpleDynamicClientWithCustomListKinds(scheme, map[schema.GroupVersionResource]string{{Group: "traefik.io", Version: "v1alpha1", Resource: "traefikservices"}: "TraefikServiceList"}, svc)
	cs := fake.NewSimpleClientset()
	if endpoints {
		ready := true
		for _, name := range []string{"api-green", "api-blue"} {
			_, _ = cs.DiscoveryV1().EndpointSlices(trNS).Create(context.Background(), &discoveryv1.EndpointSlice{
				ObjectMeta:  metav1.ObjectMeta{Name: name + "-x", Namespace: trNS, Labels: map[string]string{"kubernetes.io/service-name": name}},
				AddressType: discoveryv1.AddressTypeIPv4,
				Endpoints:   []discoveryv1.Endpoint{{Addresses: []string{"10.0.0.5"}, Conditions: discoveryv1.EndpointConditions{Ready: &ready}}},
			}, metav1.CreateOptions{})
		}
	}
	h.d = Deps{
		Config:    &Config{Namespace: "sencai-system", Traffic: parseTrafficConfig("true", allow, "sencai-system")},
		Clientset: cs, Dynamic: h.dyn, AgentVersion: "t", Logger: log.New(h.logs, "", 0),
		trafficVerifiers: &trafficVerifiers{make: func(id string) *fleetsig.Verifier {
			return fleetsig.New(fleetsig.Options{AgentID: id, Mode: fleetsig.ModeRequired, Keys: ks, Store: &fleetsig.MemStore{}, Profile: fleetsig.ProfileK8s,
				Now: func() time.Time { return h.now }})
		}},
	}
	return h
}

// envelope signs one k8s traffic command exactly as sencai-backend's signer does.
func (h *trHarness) envelope(kind, cid, args string, mut func(map[string]any)) json.RawMessage {
	h.t.Helper()
	jti := fmt.Sprintf("%032x", trJTI.Add(1))
	iat := h.now.Unix()
	body := map[string]any{
		"v": 1, "kind": kind, "kid": h.kid, "aid": trAgent, "oid": trOrg, "cid": cid, "jti": jti, "iat": iat, "exp": iat + 300,
		"by": map[string]any{"act": "user", "sub": "u1", "req": "r1"}, "why": "test", "args": json.RawMessage(args),
	}
	if mut != nil {
		mut(body)
	}
	payload, _ := json.Marshal(body)
	dgst := sha256.Sum256(append([]byte(fleetsig.DomCmd), payload...))
	sig, err := ecdsa.SignASN1(rand.Reader, h.key, dgst[:])
	if err != nil {
		h.t.Fatal(err)
	}
	f, _ := json.Marshal(map[string]any{"type": "signed_command", "v": 1, "kid": h.kid,
		"payload": base64.RawURLEncoding.EncodeToString(payload), "sig": base64.RawURLEncoding.EncodeToString(sig)})
	return f
}

func swArgs(w int) string {
	return fmt.Sprintf(`{"deployment":"%s","namespace":"%s","object_kind":"TraefikService","object_name":"api","green_weight":%d}`, trDep, trNS, w)
}

func rbArgs() string {
	return fmt.Sprintf(`{"deployment":"%s","namespace":"%s","object_kind":"TraefikService","object_name":"api"}`, trDep, trNS)
}

func (h *trHarness) run(cmd AgentCommand) (string, string) {
	return h.d.runOneCommand(context.Background(), commandSession{AgentID: trAgent, ConnectionToken: "tok"}, cmd)
}

func (h *trHarness) weights() (int64, int64, map[string]string) {
	o, err := h.dyn.Resource(traefikServiceGVR).Namespace(trNS).Get(context.Background(), "api", metav1.GetOptions{})
	if err != nil {
		h.t.Fatal(err)
	}
	s, _, _ := unstructured.NestedSlice(o.Object, "spec", "weighted", "services")
	b, _ := toInt64(s[0].(map[string]any)["weight"])
	g, _ := toInt64(s[1].(map[string]any)["weight"])
	return b, g, o.GetAnnotations()
}

func TestTrafficSwitchAndRollback(t *testing.T) {
	h := newTrHarness(t, trNS+"/TraefikService/api", true)
	status, msg := h.run(AgentCommand{ID: "cmd1", Type: commandTypeK8sTrafficSwitch, Signed: h.envelope(fleetsig.KindK8sTrafficSwitch, "cmd1", swArgs(100), nil)})
	if status != commandResultCompleted || !strings.HasPrefix(msg, trafficCodeSwitched) {
		t.Fatalf("switch: %s %s", status, msg)
	}
	b, g, ann := h.weights()
	if b != 0 || g != 100 || ann[annotationPreviousWeights] == "" || ann[annotationLastDeployment] != trDep {
		t.Fatalf("weights %d/%d, annotations %v", b, g, ann)
	}
	status, msg = h.run(AgentCommand{ID: "cmd2", Type: commandTypeK8sTrafficSwitch, Signed: h.envelope(fleetsig.KindK8sTrafficSwitch, "cmd2", swArgs(100), nil)})
	if status != commandResultCompleted || !strings.HasPrefix(msg, trafficCodeAlreadyCurrent) {
		t.Fatalf("second switch must be a no-op: %s %s", status, msg)
	}
	status, msg = h.run(AgentCommand{ID: "cmd3", Type: commandTypeK8sTrafficRollback, Signed: h.envelope(fleetsig.KindK8sTrafficRollback, "cmd3", rbArgs(), nil)})
	if status != commandResultCompleted || !strings.HasPrefix(msg, trafficCodeRolledBack) {
		t.Fatalf("rollback: %s %s", status, msg)
	}
	b, g, ann = h.weights()
	if b != 100 || g != 0 || ann[annotationPreviousWeights] != "" {
		t.Fatalf("after rollback %d/%d %v", b, g, ann)
	}
	status, msg = h.run(AgentCommand{ID: "cmd4", Type: commandTypeK8sTrafficRollback, Signed: h.envelope(fleetsig.KindK8sTrafficRollback, "cmd4", rbArgs(), nil)})
	if status != commandResultFailed || !strings.HasPrefix(msg, trafficCodeNoPrevious) {
		t.Fatalf("rollback with nothing recorded: %s %s", status, msg)
	}
}

func TestTrafficSwitchRestoresWeightsWhenGreenHasNoReadyEndpoint(t *testing.T) {
	h := newTrHarness(t, trNS+"/TraefikService/api", false)
	status, msg := h.run(AgentCommand{ID: "c1", Type: commandTypeK8sTrafficSwitch, Signed: h.envelope(fleetsig.KindK8sTrafficSwitch, "c1", swArgs(50), nil)})
	if status != commandResultFailed || !strings.HasPrefix(msg, trafficCodeHealthFailed) {
		t.Fatalf("%s %s", status, msg)
	}
	if b, g, ann := h.weights(); b != 100 || g != 0 || ann[annotationPreviousWeights] != "" {
		t.Fatalf("weights not restored: %d/%d %v", b, g, ann)
	}
}

func TestTrafficRefusals(t *testing.T) {
	h := newTrHarness(t, trNS+"/TraefikService/api", true)
	cases := map[string]struct {
		cmd  AgentCommand
		want string
	}{
		"unsigned":        {AgentCommand{ID: "u1", Type: commandTypeK8sTrafficSwitch, Payload: json.RawMessage(swArgs(100))}, trafficCodeRefusedUnsigned},
		"garbage":         {AgentCommand{ID: "g1", Type: commandTypeK8sTrafficSwitch, Signed: json.RawMessage(`{"type":"signed_command"}`)}, trafficCodeRefusedSignature},
		"other command":   {AgentCommand{ID: "other", Type: commandTypeK8sTrafficSwitch, Signed: h.envelope(fleetsig.KindK8sTrafficSwitch, "different-id", swArgs(100), nil)}, trafficCodeRefusedBinding},
		"wrong kind":      {AgentCommand{ID: "k1", Type: commandTypeK8sTrafficSwitch, Signed: h.envelope(fleetsig.KindK8sTrafficRollback, "k1", rbArgs(), nil)}, trafficCodeRefusedBinding},
		"wrong agent":     {AgentCommand{ID: "w1", Type: commandTypeK8sTrafficSwitch, Signed: h.envelope(fleetsig.KindK8sTrafficSwitch, "w1", swArgs(100), func(m map[string]any) { m["aid"] = "ffffffffffffffffffffffffffffffff" })}, trafficCodeRefusedSignature},
		"expired":         {AgentCommand{ID: "e1", Type: commandTypeK8sTrafficSwitch, Signed: h.envelope(fleetsig.KindK8sTrafficSwitch, "e1", swArgs(100), func(m map[string]any) { m["iat"] = h.now.Unix() - 900; m["exp"] = h.now.Unix() - 600 })}, trafficCodeRefusedSignature},
		"not on the list": {AgentCommand{ID: "n1", Type: commandTypeK8sTrafficSwitch, Signed: h.envelope(fleetsig.KindK8sTrafficSwitch, "n1", strings.Replace(swArgs(100), `"api"`, `"other"`, 1), nil)}, trafficCodeRefusedNotAllowed},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			status, msg := h.run(c.cmd)
			if status != commandResultFailed || !strings.HasPrefix(msg, c.want) {
				t.Fatalf("want %s, got %s %s", c.want, status, msg)
			}
		})
	}
	if b, g, _ := h.weights(); b != 100 || g != 0 {
		t.Fatalf("a refused command changed the object: %d/%d", b, g)
	}
}

func TestTrafficReplayAndDisabled(t *testing.T) {
	h := newTrHarness(t, trNS+"/TraefikService/api", true)
	env := h.envelope(fleetsig.KindK8sTrafficSwitch, "r1", swArgs(100), nil)
	if s, m := h.run(AgentCommand{ID: "r1", Type: commandTypeK8sTrafficSwitch, Signed: env}); s != commandResultCompleted {
		t.Fatalf("%s %s", s, m)
	}
	if s, m := h.run(AgentCommand{ID: "r1", Type: commandTypeK8sTrafficSwitch, Signed: env}); s != commandResultFailed || !strings.HasPrefix(m, trafficCodeRefusedSignature) {
		t.Fatalf("replay must be refused: %s %s", s, m)
	}
	off := newTrHarness(t, "", true)
	off.d.Config.Traffic = TrafficConfig{}
	if s, m := off.run(AgentCommand{ID: "d1", Type: commandTypeK8sTrafficSwitch, Signed: off.envelope(fleetsig.KindK8sTrafficSwitch, "d1", swArgs(100), nil)}); s != commandResultFailed || !strings.HasPrefix(m, trafficCodeRefusedDisabled) {
		t.Fatalf("%s %s", s, m)
	}
}

func TestParseTrafficConfig(t *testing.T) {
	for raw, wantErr := range map[string]bool{"shop/TraefikService/api": false, "shop/Secret/api": true, "shop/api": true, "kube-system/Service/x": true, "sencai-system/Service/x": true} {
		c := parseTrafficConfig("true", raw, "sencai-system")
		if (c.ConfigError != "") != wantErr || (!wantErr && !c.Enabled) {
			t.Errorf("%q: %+v", raw, c)
		}
	}
	if c := parseTrafficConfig("true", "", "x"); c.Enabled || c.ConfigError == "" {
		t.Errorf("enabled without a list must be a config error: %+v", c)
	}
	if c := parseTrafficConfig("", "", "x"); c.Enabled || c.ConfigError != "" {
		t.Errorf("unset is plain off: %+v", c)
	}
}

func TestTrafficReportCarriesTheAllowlistOnlyWhenEnabled(t *testing.T) {
	on := parseTrafficConfig("true", "shop/TraefikService/api", "sencai-agent").Report()
	if !on.Enabled || len(on.Objects) != 1 || on.Objects[0] != (TrafficObjectReport{Namespace: "shop", Kind: "TraefikService", Name: "api"}) {
		t.Fatalf("%+v", on)
	}
	off := TrafficConfig{}.Report()
	if off.Enabled || len(off.Objects) != 0 || off.Protocol != TrafficReportProtocol {
		t.Fatalf("%+v", off)
	}
	bad := parseTrafficConfig("maybe", "", "x").Report()
	if bad.Enabled || bad.ConfigError == "" {
		t.Fatalf("%+v", bad)
	}
}

func (h *trHarness) setServices(blue, green any) {
	h.t.Helper()
	res := h.dyn.Resource(traefikServiceGVR).Namespace(trNS)
	o, err := res.Get(context.Background(), "api", metav1.GetOptions{})
	if err != nil {
		h.t.Fatal(err)
	}
	mk := func(name string, w any) map[string]any {
		m := map[string]any{"name": name, "port": int64(80)}
		if w != nil {
			m["weight"] = w
		}
		return m
	}
	_ = unstructured.SetNestedSlice(o.Object, []any{mk("api-blue", blue), mk("api-green", green)}, "spec", "weighted", "services")
	if _, err := res.Update(context.Background(), o, metav1.UpdateOptions{}); err != nil {
		h.t.Fatal(err)
	}
}

// CLOUD-36 review M3: a service without a weight is refused, never read as 0.
func TestTrafficSwitchRefusesAMissingWeight(t *testing.T) {
	h := newTrHarness(t, trNS+"/TraefikService/api", true)
	h.setServices(nil, nil)
	status, msg := h.run(AgentCommand{ID: "m1", Type: commandTypeK8sTrafficSwitch, Signed: h.envelope(fleetsig.KindK8sTrafficSwitch, "m1", swArgs(100), nil)})
	if status != commandResultFailed || !strings.HasPrefix(msg, trafficCodeRefusedShape) {
		t.Fatalf("%s %s", status, msg)
	}
	if _, _, ann := h.weights(); ann[annotationPreviousWeights] != "" {
		t.Fatalf("nothing may be recorded: %v", ann)
	}
}

// CLOUD-36 review M3: weights are not percentages; a rollback restores whatever was there, also above 100.
func TestTrafficRollbackRestoresWeightsAbove100(t *testing.T) {
	h := newTrHarness(t, trNS+"/TraefikService/api", true)
	h.setServices(int64(200), int64(0))
	if status, msg := h.run(AgentCommand{ID: "w1", Type: commandTypeK8sTrafficSwitch, Signed: h.envelope(fleetsig.KindK8sTrafficSwitch, "w1", swArgs(100), nil)}); status != commandResultCompleted {
		t.Fatalf("%s %s", status, msg)
	}
	if status, msg := h.run(AgentCommand{ID: "w2", Type: commandTypeK8sTrafficRollback, Signed: h.envelope(fleetsig.KindK8sTrafficRollback, "w2", rbArgs(), nil)}); status != commandResultCompleted {
		t.Fatalf("%s %s", status, msg)
	}
	if b, g, _ := h.weights(); b != 200 || g != 0 {
		t.Fatalf("restored %d/%d", b, g)
	}
}

// CLOUD-36 review M1: a rollback signed for another deployment must not undo this deployment's switch.
func TestTrafficRollbackOfAnotherDeploymentIsRefused(t *testing.T) {
	h := newTrHarness(t, trNS+"/TraefikService/api", true)
	if status, msg := h.run(AgentCommand{ID: "d1", Type: commandTypeK8sTrafficSwitch, Signed: h.envelope(fleetsig.KindK8sTrafficSwitch, "d1", swArgs(100), nil)}); status != commandResultCompleted {
		t.Fatalf("%s %s", status, msg)
	}
	other := strings.Replace(rbArgs(), trDep, "someotherdeployment0000000000000", 1)
	status, msg := h.run(AgentCommand{ID: "d2", Type: commandTypeK8sTrafficRollback, Signed: h.envelope(fleetsig.KindK8sTrafficRollback, "d2", other, nil)})
	if status != commandResultFailed || !strings.HasPrefix(msg, trafficCodeRefusedBinding) {
		t.Fatalf("%s %s", status, msg)
	}
	if b, g, _ := h.weights(); b != 0 || g != 100 {
		t.Fatalf("the switch must stay: %d/%d", b, g)
	}
}

// CLOUD-36 review L4/L5: a switch back to blue checks blue, and a failed check restores the annotations too.
func TestTrafficSwitchChecksTheServiceThatGetsTraffic(t *testing.T) {
	h := newTrHarness(t, trNS+"/TraefikService/api", true)
	_ = h.d.Clientset.DiscoveryV1().EndpointSlices(trNS).Delete(context.Background(), "api-blue-x", metav1.DeleteOptions{})
	h.setServices(int64(0), int64(100))
	status, msg := h.run(AgentCommand{ID: "b1", Type: commandTypeK8sTrafficSwitch, Signed: h.envelope(fleetsig.KindK8sTrafficSwitch, "b1", swArgs(0), nil)})
	if status != commandResultFailed || !strings.HasPrefix(msg, trafficCodeHealthFailed) {
		t.Fatalf("%s %s", status, msg)
	}
	if b, g, ann := h.weights(); b != 0 || g != 100 || ann[annotationPreviousWeights] != "" || ann[annotationLastDeployment] != "" {
		t.Fatalf("not restored: %d/%d %v", b, g, ann)
	}
}
