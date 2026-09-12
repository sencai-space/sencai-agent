package k8s

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	authorizationv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

// fakeTokenSignature stands in for the part of a ServiceAccount JWT that
// makes it a credential; the tests assert it never reaches a log.
const fakeTokenSignature = "c2lnbmF0dXJlLXRoYXQtaXMtdGhlLWNyZWRlbnRpYWw"

// withServiceAccountToken writes a JWT-shaped token whose sub claim is sub
// and points serviceAccountTokenPath at it for the duration of the test.
func withServiceAccountToken(t *testing.T, sub string) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"test"}`))
	claims := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"iss":"https://kubernetes.default.svc","sub":%q}`, sub)))
	token := header + "." + claims + "." + fakeTokenSignature
	path := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(token+"\n"), 0o600); err != nil {
		t.Fatalf("write token: %v", err)
	}
	orig := serviceAccountTokenPath
	serviceAccountTokenPath = path
	t.Cleanup(func() { serviceAccountTokenPath = orig })
	return token
}

func namespaceObjects(names ...string) []runtime.Object {
	var out []runtime.Object
	for _, n := range names {
		out = append(out, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: n}})
	}
	return out
}

// reviewReactor answers SelfSubjectAccessReviews from allow(namespace, verb)
// and counts them.
func reviewReactor(cs *fake.Clientset, calls *int32, allow func(ns, verb string) bool) {
	cs.PrependReactor("create", "selfsubjectaccessreviews", func(a k8stesting.Action) (bool, runtime.Object, error) {
		atomic.AddInt32(calls, 1)
		review := a.(k8stesting.CreateAction).GetObject().(*authorizationv1.SelfSubjectAccessReview)
		attrs := review.Spec.ResourceAttributes
		out := review.DeepCopy()
		if attrs == nil || attrs.Resource != "secrets" || attrs.Group != "" {
			out.Status.Allowed = false
			return true, out, nil
		}
		out.Status.Allowed = allow(attrs.Namespace, attrs.Verb)
		return true, out, nil
	})
}

func enabledState(t *testing.T, namespaces ...string) *secretInjectionState {
	t.Helper()
	withServiceAccountToken(t, siWriter)
	cfg := &Config{
		Namespace:       "sencai-system",
		APIURL:          "https://backend.example",
		SecretInjection: SecretInjectionConfig{Enabled: true, Namespaces: namespaces},
	}
	s := newSecretInjectionState(cfg, quietLogger())
	if !s.enabled() {
		t.Fatalf("state is not enabled: %q", s.configErrorLocked())
	}
	return s
}

func TestCapabilityReport_AllVerbsAllowed(t *testing.T) {
	s := enabledState(t, "app-a", "app-b")
	cs := fake.NewSimpleClientset(namespaceObjects("app-a", "app-b")...)
	var calls int32
	var verbs []string
	reviewReactor(cs, &calls, func(_, verb string) bool { verbs = append(verbs, verb); return true })

	rep := s.Report(context.Background(), cs)
	if rep.Protocol != 1 || !rep.Enabled || rep.RBACSelfCheck != rbacSelfCheckOK || rep.ConfigError != "" {
		t.Fatalf("report = %+v", rep)
	}
	if len(rep.Namespaces) != 2 || !rep.Namespaces[0].Ready || !rep.Namespaces[1].Ready {
		t.Fatalf("namespaces = %+v", rep.Namespaces)
	}
	if calls != 8 {
		t.Errorf("%d reviews for 2 namespaces, want 8 (get, create, update, delete each)", calls)
	}
	for _, v := range verbs {
		if v != "get" && v != "create" && v != "update" && v != "delete" {
			t.Errorf("reviewed verb %q — the agent must only ever need get/create/update/delete", v)
		}
	}
}

func TestCapabilityReport_PartialRBAC(t *testing.T) {
	s := enabledState(t, "app-a", "app-b")
	cs := fake.NewSimpleClientset(namespaceObjects("app-a", "app-b")...)
	var calls int32
	reviewReactor(cs, &calls, func(ns, verb string) bool { return !(ns == "app-b" && verb == "delete") })

	rep := s.Report(context.Background(), cs)
	if rep.RBACSelfCheck != rbacSelfCheckPartial {
		t.Fatalf("rbacSelfCheck = %q, want partial", rep.RBACSelfCheck)
	}
	byName := map[string]NamespaceReadiness{}
	for _, n := range rep.Namespaces {
		byName[n.Name] = n
	}
	if !byName["app-a"].Ready {
		t.Errorf("app-a = %+v, want ready", byName["app-a"])
	}
	if byName["app-b"].Ready || !strings.Contains(byName["app-b"].Reason, "delete") {
		t.Errorf("app-b = %+v, want not ready naming the missing verb", byName["app-b"])
	}
}

// TestCapabilityReport_ReviewUnavailable — a hardened cluster that forbids
// SelfSubjectAccessReview: fail open, but say so (unavailable + unverified),
// and stop asking after the first refusal.
func TestCapabilityReport_ReviewUnavailable(t *testing.T) {
	s := enabledState(t, "app-a", "app-b", "gone")
	cs := fake.NewSimpleClientset(namespaceObjects("app-a", "app-b")...)
	var calls int32
	cs.PrependReactor("create", "selfsubjectaccessreviews", func(k8stesting.Action) (bool, runtime.Object, error) {
		atomic.AddInt32(&calls, 1)
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "authorization.k8s.io", Resource: "selfsubjectaccessreviews"}, "", errors.New("hardened"))
	})

	rep := s.Report(context.Background(), cs)
	if rep.RBACSelfCheck != rbacSelfCheckUnavailable {
		t.Fatalf("rbacSelfCheck = %q, want unavailable", rep.RBACSelfCheck)
	}
	for _, n := range rep.Namespaces {
		switch n.Name {
		case "gone":
			if n.Ready || n.Reason != reasonNamespaceMissing {
				t.Errorf("a namespace the API says does not exist must never be ready: %+v", n)
			}
		default:
			if !n.Ready || !strings.HasPrefix(n.Reason, "unverified") {
				t.Errorf("%s = %+v, want ready with an unverified reason", n.Name, n)
			}
		}
	}
	if calls != 1 {
		t.Errorf("%d reviews after the first was refused, want exactly 1", calls)
	}
}

func TestCapabilityReport_NamespaceMissing(t *testing.T) {
	s := enabledState(t, "app-a")
	cs := fake.NewSimpleClientset()
	var calls int32
	reviewReactor(cs, &calls, func(string, string) bool { return true })

	rep := s.Report(context.Background(), cs)
	if rep.Namespaces[0].Ready || rep.Namespaces[0].Reason != reasonNamespaceMissing {
		t.Errorf("namespaces = %+v", rep.Namespaces)
	}
	if rep.RBACSelfCheck != rbacSelfCheckPartial {
		t.Errorf("rbacSelfCheck = %q, want partial", rep.RBACSelfCheck)
	}
}

// TestCapabilityReport_DisabledMakesNoAPICalls — the default state. The
// report is still sent (that is how the backend tells "disabled" from "too
// old to know"), with an empty list rather than null.
func TestCapabilityReport_DisabledMakesNoAPICalls(t *testing.T) {
	s := newSecretInjectionState(&Config{Namespace: "sencai-system"}, quietLogger())
	cs := fake.NewSimpleClientset()

	rep := s.Report(context.Background(), cs)
	if rep == nil || rep.Protocol != 1 || rep.Enabled || rep.ConfigError != "" {
		t.Fatalf("report = %+v", rep)
	}
	raw, _ := json.Marshal(rep)
	if !strings.Contains(string(raw), `"namespaces":[]`) {
		t.Errorf("namespaces must serialise as [] not null: %s", raw)
	}
	if n := len(cs.Actions()); n != 0 {
		t.Errorf("%d API calls while disabled: %v", n, cs.Actions())
	}
}

func TestCapabilityReport_IsCachedForTheRefreshInterval(t *testing.T) {
	s := enabledState(t, "app-a")
	now := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time { return now }
	cs := fake.NewSimpleClientset(namespaceObjects("app-a")...)
	var calls int32
	reviewReactor(cs, &calls, func(string, string) bool { return true })

	s.Report(context.Background(), cs)
	first := atomic.LoadInt32(&calls)
	now = now.Add(capabilityRefreshInterval - time.Second)
	s.Report(context.Background(), cs)
	if got := atomic.LoadInt32(&calls); got != first {
		t.Errorf("a report inside the refresh interval made %d new reviews", got-first)
	}
	now = now.Add(2 * time.Second)
	s.Report(context.Background(), cs)
	if got := atomic.LoadInt32(&calls); got == first {
		t.Error("a stale report was not refreshed")
	}
}

// TestCapabilityReport_ResumesWhereTheBudgetStopped — a namespace list too
// long for one budget must converge over later refreshes instead of
// starting from the top every time and never reaching the tail.
func TestCapabilityReport_ResumesWhereTheBudgetStopped(t *testing.T) {
	orig := capabilityRefreshBudget
	capabilityRefreshBudget = 30 * time.Millisecond
	t.Cleanup(func() { capabilityRefreshBudget = orig })

	s := enabledState(t, "ns-a", "ns-b", "ns-c")
	now := time.Unix(1_700_000_000, 0)
	s.now = func() time.Time { return now }
	cs := fake.NewSimpleClientset(namespaceObjects("ns-a", "ns-b", "ns-c")...)
	var calls int32
	reviewReactor(cs, &calls, func(string, string) bool {
		time.Sleep(10 * time.Millisecond) // 4 reviews ≈ 40ms > the 30ms budget
		return true
	})

	rep := s.Report(context.Background(), cs)
	if rep.RBACSelfCheck == rbacSelfCheckOK {
		t.Fatalf("one budget covered all three namespaces; the test's timing assumption failed: %+v", rep)
	}
	for i := 0; i < 5 && rep.RBACSelfCheck != rbacSelfCheckOK; i++ {
		now = now.Add(capabilityRetryInterval)
		rep = s.Report(context.Background(), cs)
	}
	if rep.RBACSelfCheck != rbacSelfCheckOK {
		t.Fatalf("the report never converged: %+v", rep)
	}
	for _, n := range rep.Namespaces {
		if !n.Ready {
			t.Errorf("%s never became ready: %+v", n.Name, n)
		}
	}
}

func TestReadServiceAccountSubject(t *testing.T) {
	t.Run("valid token", func(t *testing.T) {
		withServiceAccountToken(t, siWriter)
		sub, err := readServiceAccountSubject(serviceAccountTokenPath)
		if err != nil || sub != siWriter {
			t.Fatalf("sub = %q, err = %v", sub, err)
		}
	})
	for name, content := range map[string]string{
		"not a JWT":          "just-a-string",
		"claims not base64":  "aGVhZGVy.!!!." + fakeTokenSignature,
		"claims not JSON":    "aGVhZGVy." + base64.RawURLEncoding.EncodeToString([]byte("nope")) + "." + fakeTokenSignature,
		"no sub claim":       "aGVhZGVy." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"x"}`)) + "." + fakeTokenSignature,
		"too many segments":  "a.b.c.d",
		"empty file content": "",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "token")
			_ = os.WriteFile(path, []byte(content), 0o600)
			_, err := readServiceAccountSubject(path)
			if err == nil {
				t.Fatal("want an error")
			}
			if strings.Contains(err.Error(), fakeTokenSignature) || (content != "" && strings.Contains(err.Error(), content)) {
				t.Errorf("the error quotes the token: %v", err)
			}
		})
	}
	t.Run("missing file", func(t *testing.T) {
		if _, err := readServiceAccountSubject(filepath.Join(t.TempDir(), "absent")); err == nil {
			t.Fatal("want an error")
		}
	})
}

func TestValidateWriterSubject(t *testing.T) {
	for sub, wantOK := range map[string]bool{
		"system:serviceaccount:sencai-system:sencai-agent": true,
		"system:serviceaccount:other-ns:sencai-agent":      false,
		"system:serviceaccount:sencai-system:":             false,
		"system:serviceaccount:sencai-system":              false,
		"system:serviceaccount:sencai-system:a:b":          false,
		"system:serviceaccount:sencai-system:Bad_Name":     false,
		"kubernetes-admin":                                 false,
		"":                                                 false,
	} {
		err := validateWriterSubject(sub, "sencai-system")
		if (err == nil) != wantOK {
			t.Errorf("validateWriterSubject(%q) err = %v, want ok=%v", sub, err, wantOK)
		}
	}
}

// TestSecretInjectionState_WriterMismatchDisablesAndIsReported — a pod
// whose ServiceAccount is not in its configured namespace must not write
// Secrets under an ownership record that would be false; it says why in
// the report and in the log, and never logs the token.
func TestSecretInjectionState_WriterMismatchDisablesAndIsReported(t *testing.T) {
	token := withServiceAccountToken(t, "system:serviceaccount:elsewhere:sencai-agent")
	var logBuf bytes.Buffer
	cfg := &Config{Namespace: "sencai-system", SecretInjection: SecretInjectionConfig{Enabled: true, Namespaces: []string{"app-a"}}}
	s := newSecretInjectionState(cfg, log.New(&logBuf, "", 0))

	rep := s.Report(context.Background(), fake.NewSimpleClientset())
	if rep.Enabled {
		t.Fatal("enabled with a mismatched ServiceAccount")
	}
	if !strings.Contains(rep.ConfigError, "elsewhere") {
		t.Errorf("configError = %q, want it to name the mismatch", rep.ConfigError)
	}
	if o := s.gate("app-a", false); o == nil || o.code != codeRefusedDisabled {
		t.Errorf("gate = %+v, want refused_disabled", o)
	}
	if !strings.Contains(logBuf.String(), "ERROR") {
		t.Errorf("the refusal was not logged as an ERROR:\n%s", logBuf.String())
	}
	if strings.Contains(logBuf.String(), fakeTokenSignature) || strings.Contains(logBuf.String(), token) {
		t.Errorf("the ServiceAccount token reached the log:\n%s", logBuf.String())
	}
}

func TestSecretInjectionState_LogsConfigErrorOnce(t *testing.T) {
	var logBuf bytes.Buffer
	cfg := &Config{Namespace: "sencai-system", SecretInjection: SecretInjectionConfig{ConfigError: "SENCAI_SECRET_INJECTION_ENABLED=\"yes please\" is not a boolean"}}
	s := newSecretInjectionState(cfg, log.New(&logBuf, "", 0))
	s.Report(context.Background(), fake.NewSimpleClientset())
	s.Report(context.Background(), fake.NewSimpleClientset())
	if c := strings.Count(logBuf.String(), "ERROR"); c != 1 {
		t.Errorf("config error logged %d times, want once:\n%s", c, logBuf.String())
	}
}

func TestSecretInjectionState_WarnsAboutAnInsecureAPIURL(t *testing.T) {
	withServiceAccountToken(t, siWriter)
	var logBuf bytes.Buffer
	cfg := &Config{
		Namespace:       "sencai-system",
		APIURL:          "http://user:hunter2@backend.example.com",
		SecretInjection: SecretInjectionConfig{Enabled: true, Namespaces: []string{"app-a"}},
	}
	newSecretInjectionState(cfg, log.New(&logBuf, "", 0))
	if !strings.Contains(logBuf.String(), "refused_insecure_transport") {
		t.Errorf("no warning about plain http:// material transport:\n%s", logBuf.String())
	}
	if strings.Contains(logBuf.String(), "hunter2") {
		t.Errorf("the API URL password reached the log:\n%s", logBuf.String())
	}
}

// TestRun_SecretInjectionConfigErrorKeepsHeartbeating — an invalid opt-in
// disables the feature, not the agent: heartbeats keep flowing and carry
// the error for the platform UI.
func TestRun_SecretInjectionConfigErrorKeepsHeartbeating(t *testing.T) {
	b := newSIBackend(t)
	srv := httptest.NewServer(b)
	defer srv.Close()

	cfg := &Config{
		APIURL: srv.URL, ClusterName: "c", RegistrationToken: "reg", Namespace: "sencai-system",
		IdentitySecretName: testIdentitySecretName, HeartbeatInterval: 10 * time.Millisecond,
		SecretInjection: parseSecretInjectionConfig("true", "kube-system", "sencai-system"),
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	err := Run(ctx, Deps{Config: cfg, Backend: NewBackendClient(srv.URL, nil, "t"), Clientset: fake.NewSimpleClientset(),
		AgentVersion: "t", Logger: quietLogger()})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.heartbeats) < 2 {
		t.Fatalf("%d heartbeats, want the loop to keep running", len(b.heartbeats))
	}
	var rep SecretInjectionReport
	if err := json.Unmarshal(b.heartbeats[0]["secretInjection"], &rep); err != nil {
		t.Fatalf("heartbeat has no decodable secretInjection: %v (%s)", err, b.heartbeats[0]["secretInjection"])
	}
	if rep.Enabled || !strings.Contains(rep.ConfigError, "kube-system") || rep.Protocol != 1 {
		t.Errorf("report = %+v", rep)
	}
}

// TestRun_DeliversASecretEndToEnd drives the real loop: the heartbeat
// carries the capability report, the response carries an apply command,
// the agent fetches the sealed value, writes the Secret and reports — and
// the value appears nowhere in the log.
func TestRun_DeliversASecretEndToEnd(t *testing.T) {
	withServiceAccountToken(t, siWriter)
	b := newSIBackend(t)
	srv := httptest.NewServer(b)
	defer srv.Close()

	p := basicApplyPayload()
	raw, _ := json.Marshal(p)
	b.payloads["cmd-e2e"] = p
	b.heartbeatReplies = [][]AgentCommand{{{ID: "cmd-e2e", Type: commandTypeK8sSecretApply, Payload: raw}}}

	cs := fake.NewSimpleClientset(namespaceObjects("app-a")...)
	var calls int32
	reviewReactor(cs, &calls, func(string, string) bool { return true })

	cfg := &Config{
		APIURL: srv.URL, ClusterName: "c", RegistrationToken: "reg", Namespace: "sencai-system",
		IdentitySecretName: testIdentitySecretName, HeartbeatInterval: 10 * time.Millisecond,
		SecretInjection: parseSecretInjectionConfig("true", "app-a", "sencai-system"),
	}
	var logBuf bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	err := Run(ctx, Deps{
		Config: cfg, Backend: NewBackendClient(srv.URL, nil, "t"), Clientset: cs, AgentVersion: "t",
		Logger: log.New(&logBuf, "", 0), SecretMetadata: trackerMetadataReader{tracker: cs.Tracker()},
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	b.mu.Lock()
	res, reported := b.results["cmd-e2e"]
	var rep SecretInjectionReport
	if len(b.heartbeats) > 0 {
		_ = json.Unmarshal(b.heartbeats[0]["secretInjection"], &rep)
	}
	b.mu.Unlock()

	if !reported || res.Status != commandResultCompleted || !strings.HasPrefix(res.Message, codeAppliedCreated+": ") {
		t.Fatalf("result = %+v (reported=%v)\nlog:\n%s", res, reported, logBuf.String())
	}
	obj, err := cs.Tracker().Get(secretsResource, "app-a", "app-secret")
	if err != nil {
		t.Fatalf("the Secret was not created: %v", err)
	}
	if string(obj.(*corev1.Secret).Data["API_KEY"]) != siValue {
		t.Error("the Secret does not hold the injected value")
	}
	if !rep.Enabled || rep.RBACSelfCheck != rbacSelfCheckOK || len(rep.Namespaces) != 1 || !rep.Namespaces[0].Ready {
		t.Errorf("heartbeat capability report = %+v", rep)
	}
	for what, needle := range map[string]string{
		"value":            siValue,
		"base64 value":     base64.StdEncoding.EncodeToString([]byte(siValue)),
		"connection token": siToken,
		"SA token":         fakeTokenSignature,
	} {
		if strings.Contains(logBuf.String(), needle) {
			t.Errorf("the log carries the %s:\n%s", what, logBuf.String())
		}
	}
}
