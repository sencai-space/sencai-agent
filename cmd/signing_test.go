package cmd

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sencai/sencai-agent/internal/config"
	"github.com/sencai/sencai-agent/internal/fleetsig"
)

func certFor(t *testing.T, cn string) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestCertMustBeForTheReportedAgent(t *testing.T) {
	if err := certMatchesAgent(certFor(t, "agent-1"), "agent-1"); err != nil {
		t.Fatalf("matching cert refused: %v", err)
	}
	if err := certMatchesAgent(certFor(t, "agent-1"), "agent-2"); err == nil || !strings.Contains(err.Error(), "agent-2") {
		t.Fatalf("a certificate for another agent must be refused, got %v", err)
	}
	if err := certMatchesAgent("not pem", "agent-1"); err == nil {
		t.Fatal("garbage must be refused")
	}
}

func TestEnrollKeepsTheSigningModeAndTheSettingsTheResponseDoesNotCarry(t *testing.T) {
	prev := &config.Config{
		GatewayURL: "https://old", AgentID: "old-agent", CommandSigning: "required",
		LogShippingEnabled: true, LokiURL: "http://loki", OrgID: "org1", DockerSocketPath: "/x.sock",
	}
	mode, err := resolveCommandSigning("", prev)
	if err != nil || mode != "required" {
		t.Fatalf("an existing mode must survive a re-enrollment: %q %v", mode, err)
	}
	dst := &config.Config{AgentID: "new-agent", CommandSigning: mode}
	carryOverSettings(dst, prev)
	if dst.CommandSigning != "required" || !dst.LogShippingEnabled || dst.LokiURL != "http://loki" || dst.OrgID != "org1" || dst.DockerSocketPath != "/x.sock" {
		t.Fatalf("settings were dropped: %+v", dst)
	}
	if dst.AgentID != "new-agent" {
		t.Fatal("fields from the response must not be overwritten")
	}
}

func TestResolveCommandSigning(t *testing.T) {
	if m, err := resolveCommandSigning("auto", &config.Config{CommandSigning: "required"}); err != nil || m != "auto" {
		t.Fatalf("an explicit flag wins: %q %v", m, err)
	}
	if _, err := resolveCommandSigning("off", nil); err == nil {
		t.Fatal(`there is no "off"`)
	}
	m, err := resolveCommandSigning("", nil)
	want := fleetsig.ModeRequired
	if fleetsig.EmbeddedHasTestKeys() {
		want = fleetsig.ModeAuto // a development build cannot verify anything with test keys
	}
	if err != nil || m != want {
		t.Fatalf("default = %q, want %q", m, want)
	}
}

func TestSigningResetKeepsTheTrustStateAndTheLatch(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("signing reset needs root")
	}
	dir := t.TempDir()
	oldConfig := configPath
	configPath = filepath.Join(dir, "config.yaml")
	signingResetYes, signingResetUnlock = true, false
	t.Cleanup(func() { configPath = oldConfig; signingResetYes, signingResetUnlock = false, false })

	store := fleetsig.NewFileStore(dir)
	st, _, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	st.Seen["jti"] = 1
	st.HW["caps"] = 5
	st.Fence = 99
	st.Trust = fleetsig.Trust{Epoch: 3, Revoked: []string{"deadbeef"}}
	st.OID = "org-pin"
	st.MinVersion = "v1.2.3"
	if err := store.Save(st); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateLock(); err != nil {
		t.Fatal(err)
	}
	_ = store.Close()

	if err := runSigningReset(nil, nil); err != nil {
		t.Fatal(err)
	}
	s2 := fleetsig.NewFileStore(dir)
	got, _, err := s2.Load()
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	if len(got.Seen) != 0 || len(got.HW) != 0 || got.Fence != 0 {
		t.Fatalf("not cleared: %+v", got)
	}
	if got.Trust.Epoch != 3 || len(got.Trust.Revoked) != 1 || got.OID != "org-pin" || got.MinVersion != "v1.2.3" {
		t.Fatalf("reset must keep the revocations, epoch, org pin and min_version: %+v", got)
	}
	if ok, _ := s2.LockExists(); !ok {
		t.Fatal("reset without --unlock must keep the latch")
	}

	signingResetUnlock = true
	_ = s2.Close()
	if err := runSigningReset(nil, nil); err != nil {
		t.Fatal(err)
	}
	if ok, _ := fleetsig.NewFileStore(dir).LockExists(); ok {
		t.Fatal("--unlock must remove the latch")
	}
}

func TestSigningResetRefusesWhileTheAgentRuns(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("signing reset needs root")
	}
	dir := t.TempDir()
	oldConfig := configPath
	configPath = filepath.Join(dir, "config.yaml")
	signingResetYes = true
	t.Cleanup(func() { configPath = oldConfig; signingResetYes = false })
	release, err := fleetsig.NewFileStore(dir).LockProcess()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if err := runSigningReset(nil, nil); err == nil || !strings.Contains(err.Error(), "stop the agent") {
		t.Fatalf("reset must not run next to a live agent: %v", err)
	}
}

func TestLocalCapabilitiesFollowTheEnforcement(t *testing.T) {
	dir := t.TempDir()
	oldConfig, oldCfg := configPath, cfg
	configPath = filepath.Join(dir, "config.yaml")
	cfg = &config.Config{Capabilities: []string{"agent:update", "exec"}, CommandSigning: "auto"}
	t.Cleanup(func() { configPath, cfg = oldConfig, oldCfg })

	if got := localCapabilities(); len(got) != 2 {
		t.Fatalf("auto, unlatched: the legacy list applies, got %v", got)
	}
	cfg.CommandSigning = "required"
	got := localCapabilities()
	if len(got) != 1 || got[0] != "monitor" {
		t.Fatalf("required with no verified set: only monitor, got %v", got)
	}
}
