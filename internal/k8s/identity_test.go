package k8s

import (
	"context"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

const testIdentitySecretName = "sencai-agent-identity"

func TestLoadIdentity_NoSecretReturnsNilNil(t *testing.T) {
	cs := fake.NewSimpleClientset()
	identity, err := LoadIdentity(context.Background(), cs, "sencai-system", testIdentitySecretName)
	if err != nil {
		t.Fatalf("LoadIdentity() unexpected error: %v", err)
	}
	if identity != nil {
		t.Fatalf("LoadIdentity() = %+v, want nil (no Secret exists yet)", identity)
	}
}

func TestLoadIdentity_ValidSecretReturnsIdentity(t *testing.T) {
	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: testIdentitySecretName, Namespace: "sencai-system"},
		Data: map[string][]byte{
			secretKeyAgentID:         []byte("agent-doc-id"),
			secretKeyConnectionToken: []byte("conn-tok-abc"),
		},
	})

	identity, err := LoadIdentity(context.Background(), cs, "sencai-system", testIdentitySecretName)
	if err != nil {
		t.Fatalf("LoadIdentity() unexpected error: %v", err)
	}
	if identity == nil {
		t.Fatal("LoadIdentity() = nil, want a valid identity")
	}
	if identity.AgentID != "agent-doc-id" {
		t.Errorf("AgentID = %q, want agent-doc-id", identity.AgentID)
	}
	if identity.ConnectionToken != "conn-tok-abc" {
		t.Errorf("ConnectionToken = %q, want conn-tok-abc", identity.ConnectionToken)
	}
}

func TestLoadIdentity_PartialSecretTreatedAsMissing(t *testing.T) {
	tests := []struct {
		name string
		data map[string][]byte
	}{
		{"missing connectionToken", map[string][]byte{secretKeyAgentID: []byte("agent-doc-id")}},
		{"missing agentId", map[string][]byte{secretKeyConnectionToken: []byte("conn-tok-abc")}},
		{"both empty strings", map[string][]byte{secretKeyAgentID: []byte(""), secretKeyConnectionToken: []byte("")}},
		{"no data at all", map[string][]byte{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cs := fake.NewSimpleClientset(&corev1.Secret{
				ObjectMeta: metav1.ObjectMeta{Name: testIdentitySecretName, Namespace: "sencai-system"},
				Data:       tt.data,
			})
			identity, err := LoadIdentity(context.Background(), cs, "sencai-system", testIdentitySecretName)
			if err != nil {
				t.Fatalf("LoadIdentity() unexpected error: %v", err)
			}
			if identity != nil {
				t.Fatalf("LoadIdentity() = %+v, want nil (a partial/corrupted secret must be treated as no identity)", identity)
			}
		})
	}
}

func TestLoadIdentity_WrongNamespaceNeverFound(t *testing.T) {
	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: testIdentitySecretName, Namespace: "some-other-namespace"},
		Data: map[string][]byte{
			secretKeyAgentID:         []byte("agent-doc-id"),
			secretKeyConnectionToken: []byte("conn-tok-abc"),
		},
	})
	identity, err := LoadIdentity(context.Background(), cs, "sencai-system", testIdentitySecretName)
	if err != nil {
		t.Fatalf("LoadIdentity() unexpected error: %v", err)
	}
	if identity != nil {
		t.Fatalf("LoadIdentity() = %+v, want nil (secret lives in a different namespace)", identity)
	}
}

func TestSaveIdentity_CreatesSecretWithCorrectContent(t *testing.T) {
	cs := fake.NewSimpleClientset()
	err := SaveIdentity(context.Background(), cs, "sencai-system", testIdentitySecretName, Identity{
		AgentID:         "agent-doc-id",
		ConnectionToken: "conn-tok-abc",
	})
	if err != nil {
		t.Fatalf("SaveIdentity() unexpected error: %v", err)
	}

	secret, err := cs.CoreV1().Secrets("sencai-system").Get(context.Background(), testIdentitySecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get() after SaveIdentity: unexpected error: %v", err)
	}
	if got := string(secret.Data[secretKeyAgentID]); got != "agent-doc-id" {
		t.Errorf("secret.Data[%q] = %q, want agent-doc-id", secretKeyAgentID, got)
	}
	if got := string(secret.Data[secretKeyConnectionToken]); got != "conn-tok-abc" {
		t.Errorf("secret.Data[%q] = %q, want conn-tok-abc", secretKeyConnectionToken, got)
	}
	if secret.Type != corev1.SecretTypeOpaque {
		t.Errorf("secret.Type = %q, want Opaque", secret.Type)
	}
}

func TestSaveIdentity_OverwritesExistingSecret(t *testing.T) {
	cs := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: testIdentitySecretName, Namespace: "sencai-system"},
		Data: map[string][]byte{
			secretKeyAgentID:         []byte("old-agent-id"),
			secretKeyConnectionToken: []byte("old-token"),
		},
	})

	err := SaveIdentity(context.Background(), cs, "sencai-system", testIdentitySecretName, Identity{
		AgentID:         "new-agent-id",
		ConnectionToken: "new-token",
	})
	if err != nil {
		t.Fatalf("SaveIdentity() unexpected error: %v", err)
	}

	secret, err := cs.CoreV1().Secrets("sencai-system").Get(context.Background(), testIdentitySecretName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("Get() after SaveIdentity: unexpected error: %v", err)
	}
	if got := string(secret.Data[secretKeyAgentID]); got != "new-agent-id" {
		t.Errorf("secret.Data[%q] = %q, want new-agent-id (overwrite)", secretKeyAgentID, got)
	}
	if got := string(secret.Data[secretKeyConnectionToken]); got != "new-token" {
		t.Errorf("secret.Data[%q] = %q, want new-token (overwrite)", secretKeyConnectionToken, got)
	}

	// Round-trip through LoadIdentity too, not just a raw Get.
	identity, err := LoadIdentity(context.Background(), cs, "sencai-system", testIdentitySecretName)
	if err != nil {
		t.Fatalf("LoadIdentity() after overwrite: unexpected error: %v", err)
	}
	if identity == nil || identity.AgentID != "new-agent-id" || identity.ConnectionToken != "new-token" {
		t.Errorf("LoadIdentity() after overwrite = %+v, want {new-agent-id new-token}", identity)
	}
}

func TestNamespaceOrDefault(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"explicit namespace", "custom-ns", "custom-ns"},
		{"empty falls back to default", "", "sencai-system"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := namespaceOrDefault(tt.in); got != tt.want {
				t.Errorf("namespaceOrDefault(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}
