package cmd

import (
	"strings"
	"testing"
)

func TestValidateGatewayURL(t *testing.T) {
	bad := []string{
		"https://agent-gateway:4400",
		"https://agent-gateway.sencai.svc.cluster.local:4400",
		"https://agent-gateway.sencai.svc:4400",
		"https://x.cluster.local",
		"https://agent.sencai.space",
		"https://agent.sencai.space:4400",
		"fleet.sencai.space:4400",
		"http://fleet.sencai.space:4400",
		"https://agent-gateway.sencai:4400",
		"",
	}
	for _, g := range bad {
		if err := validateGatewayURL(g); err == nil {
			t.Errorf("validateGatewayURL(%q) = nil, want error", g)
		}
	}
	good := []string{
		"https://fleet.sencai.space:4400",
		"https://fleet.dev.sencai.space:4400",
		"https://127.0.0.1:4400",
		"https://gw.customer.example:4400",
	}
	for _, g := range good {
		if err := validateGatewayURL(g); err != nil {
			t.Errorf("validateGatewayURL(%q) = %v, want nil", g, err)
		}
	}
}

func TestRunEnrollValidatesGatewayFirst(t *testing.T) {
	old := enrollGateway
	defer func() { enrollGateway = old }()
	enrollGateway = "https://agent-gateway:4400"
	err := runEnroll(nil, nil)
	if err == nil || !strings.Contains(err.Error(), "cluster-internal") {
		t.Fatalf("runEnroll = %v, want cluster-internal rejection before any dial", err)
	}
	t.Setenv("SENCAI_ALLOW_INTERNAL_GATEWAY", "1")
	if err := validateGatewayURL("https://agent-gateway:4400"); err != nil {
		t.Errorf("override should allow internal gateway: %v", err)
	}
}
