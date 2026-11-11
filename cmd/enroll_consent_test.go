package cmd

import (
	"strings"
	"testing"
)

func TestConsentRequiredMessage(t *testing.T) {
	body := []byte(`{"error":"x","code":"root_agent_consent_required","state":"none","accept_page":"https://app.example.test/gravity/environments/e?rootAgentConsent=1","environment":{"documentId":"e","name":"Prod\nuction"}}`)
	got := consentRequiredMessage(409, body)
	for _, want := range []string{"environment Production", "is missing", "https://app.example.test/gravity/environments/e?rootAgentConsent=1", "this host is not enrolled"} {
		if !strings.Contains(got, want) {
			t.Errorf("message lacks %q: %s", want, got)
		}
	}
	if strings.ContainsAny(got, "\n\r") {
		t.Errorf("control characters reached the terminal: %q", got)
	}
	if m := consentRequiredMessage(409, []byte(`{"code":"root_agent_consent_required","state":"withdrawn","accept_page":"javascript:x"}`)); !strings.Contains(m, "was withdrawn") || strings.Contains(m, "javascript") || !strings.Contains(m, "Ask an owner or admin") {
		t.Errorf("a withdrawn consent with no usable link: %s", m)
	}
	for _, c := range []struct {
		status int
		body   string
	}{{409, `{"code":"other"}`}, {502, `{"code":"root_agent_consent_required"}`}, {409, `not json`}} {
		if consentRequiredMessage(c.status, []byte(c.body)) != "" {
			t.Errorf("%d %s must fall through to the generic message", c.status, c.body)
		}
	}
}
