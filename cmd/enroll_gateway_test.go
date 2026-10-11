package cmd

import "testing"

func TestValidateGatewayURL(t *testing.T) {
	bad := []string{
		"https://agent-gateway:4400",
		"https://agent-gateway.sencai.svc.cluster.local:4400",
		"https://agent-gateway.sencai.svc:4400",
		"https://x.cluster.local",
		"https://agent.sencai.space",
		"https://agent.sencai.space:4400",
		"fleet.sencai.space:4400",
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
