package quarantine

import (
	"errors"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sencai/sencai-agent/internal/netproxy"
	"github.com/sencai/sencai-agent/internal/netproxy/proxytest"
)

// TestMain makes every test hermetic: whatever HTTPS_PROXY the machine running the
// tests has must not decide how these rules are built. A test that needs a proxy
// says so itself (proxytest.UseEnv plus t.Setenv).
func TestMain(m *testing.M) {
	netproxy.FromEnvironment = func(*http.Request) (*url.URL, error) { return nil, nil }
	os.Exit(m.Run())
}

// writeFakeIptables writes a tiny shell script standing in for the real
// `iptables` binary and points iptablesBin at it for the duration of the
// test. Restores the original value on cleanup.
func writeFakeIptables(t *testing.T, script string) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "fake-iptables")
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake iptables script: %v", err)
	}
	orig := iptablesBin
	iptablesBin = path
	t.Cleanup(func() { iptablesBin = orig })
}

func setGOOS(t *testing.T, value string) {
	t.Helper()
	orig := goos
	goos = value
	t.Cleanup(func() { goos = orig })
}

// stubLookupIP makes lookupIP deterministic for the duration of the test,
// so resolveGatewayIP tests never depend on the sandbox's real resolver or
// network reachability.
func stubLookupIP(t *testing.T, fn func(host string) ([]net.IP, error)) {
	t.Helper()
	orig := lookupIP
	lookupIP = fn
	t.Cleanup(func() { lookupIP = orig })
}

const scriptHeader = "#!/bin/sh\n"

// loggingIptablesHeader is prefixed to a fake iptables script so every
// invocation's full argument list is appended (one call per line) to
// logFile, letting tests assert not just whether a rule was inserted but
// in what ORDER relative to other invocations.
func loggingIptablesHeader(logFile string) string {
	return scriptHeader + `LOG_FILE="` + logFile + `"
echo "$@" >> "$LOG_FILE"
`
}

func readCallLog(t *testing.T, logFile string) []string {
	t.Helper()
	data, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read call log: %v", err)
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

func TestSetQuarantine_NonLinux(t *testing.T) {
	setGOOS(t, "windows")
	err := SetQuarantine("agent-1", "https://agent-gateway:4400")
	if err == nil {
		t.Fatal("expected error on non-Linux platform")
	}
	if !strings.Contains(err.Error(), "Linux") || !strings.Contains(err.Error(), "windows") {
		t.Errorf("error %q does not explain the platform mismatch", err.Error())
	}
}

func TestReleaseQuarantine_NonLinux(t *testing.T) {
	setGOOS(t, "darwin")
	err := ReleaseQuarantine("agent-1")
	if err == nil {
		t.Fatal("expected error on non-Linux platform")
	}
	if !strings.Contains(err.Error(), "Linux") {
		t.Errorf("error %q does not mention Linux", err.Error())
	}
}

func TestSetQuarantine_EmptyAgentID(t *testing.T) {
	setGOOS(t, "linux")
	if err := SetQuarantine("", "https://agent-gateway:4400"); err == nil {
		t.Fatal("expected error for empty agentID")
	}
}

func TestReleaseQuarantine_EmptyAgentID(t *testing.T) {
	setGOOS(t, "linux")
	if err := ReleaseQuarantine(""); err == nil {
		t.Fatal("expected error for empty agentID")
	}
}

func TestSetQuarantine_InsertsRuleWhenAbsent(t *testing.T) {
	setGOOS(t, "linux")
	writeFakeIptables(t, scriptHeader+`
case "$1" in
  -S) echo '-P OUTPUT ACCEPT'; exit 0 ;;
  -I) exit 0 ;;
esac
exit 1
`)
	if err := SetQuarantine("agent-42", "https://10.0.0.1:4400"); err != nil {
		t.Fatalf("SetQuarantine: unexpected error: %v", err)
	}
}

func TestSetQuarantine_IdempotentWhenBothRulesPresent(t *testing.T) {
	setGOOS(t, "linux")
	// -I is made to fail loudly if invoked at all, proving SetQuarantine
	// took the idempotent no-op path instead of trying to insert again.
	writeFakeIptables(t, scriptHeader+`
case "$1" in
  -S)
    echo '-A OUTPUT -j DROP -m comment --comment "sencai-quarantine-agent-42"'
    echo '-A OUTPUT -d 10.9.9.9/32 -j ACCEPT -m comment --comment "sencai-quarantine-gateway-agent-42"'
    exit 0 ;;
  -I) echo "should not be called" >&2; exit 9 ;;
esac
exit 1
`)
	if err := SetQuarantine("agent-42", "https://10.9.9.9:4400"); err != nil {
		t.Fatalf("SetQuarantine: expected idempotent no-op, got error: %v", err)
	}
}

// TestSetQuarantine_InsertsGatewayExceptionBeforeDropRule is the core B13
// regression test: the gateway ACCEPT rule must be the LAST of the two -I
// invocations, since `iptables -I OUTPUT` with no rule number always
// inserts at the top of the chain — the rule inserted last is the one
// evaluated first once both are in place.
func TestSetQuarantine_InsertsGatewayExceptionBeforeDropRule(t *testing.T) {
	setGOOS(t, "linux")
	dir := t.TempDir()
	logFile := filepath.Join(dir, "calls.log")
	writeFakeIptables(t, loggingIptablesHeader(logFile)+`
case "$1" in
  -S) echo '-P OUTPUT ACCEPT'; exit 0 ;;
  -I) exit 0 ;;
esac
exit 1
`)

	if err := SetQuarantine("agent-1", "https://10.1.2.3:4400"); err != nil {
		t.Fatalf("SetQuarantine: unexpected error: %v", err)
	}

	calls := readCallLog(t, logFile)
	acceptIdx, dropIdx := -1, -1
	for i, line := range calls {
		if strings.Contains(line, "-j ACCEPT") {
			acceptIdx = i
		}
		if strings.Contains(line, "-j DROP") {
			dropIdx = i
		}
	}
	if acceptIdx == -1 {
		t.Fatalf("gateway ACCEPT rule was never inserted (calls: %v)", calls)
	}
	if dropIdx == -1 {
		t.Fatalf("DROP rule was never inserted (calls: %v)", calls)
	}
	if acceptIdx >= dropIdx {
		t.Fatalf("ACCEPT inserted at call #%d, DROP at call #%d — the gateway exception must be inserted "+
			"BEFORE the DROP rule so the control channel survives once DROP takes effect (calls: %v)",
			acceptIdx, dropIdx, calls)
	}
	// The ACCEPT rule must target the resolved gateway address, and DROP
	// must be inserted at an explicit position below it (not bare -I,
	// which would land back on top and undo the ordering above).
	if !strings.Contains(calls[acceptIdx], "-d 10.1.2.3") {
		t.Errorf("ACCEPT call %q does not target the resolved gateway IP", calls[acceptIdx])
	}
	if !strings.Contains(calls[dropIdx], "OUTPUT 2") {
		t.Errorf("DROP call %q was not inserted at explicit position 2 (below the gateway exception)", calls[dropIdx])
	}
}

// TestSetQuarantine_SelfHealsPreB13QuarantinedHost covers a host that was
// isolated by an agent binary predating B13 (DROP present, no gateway
// exception) — SetQuarantine must add only the missing exception, never
// re-attempt the DROP insert.
func TestSetQuarantine_SelfHealsPreB13QuarantinedHost(t *testing.T) {
	setGOOS(t, "linux")
	dir := t.TempDir()
	logFile := filepath.Join(dir, "calls.log")
	writeFakeIptables(t, loggingIptablesHeader(logFile)+`
case "$1" in
  -S) echo '-A OUTPUT -j DROP -m comment --comment "sencai-quarantine-agent-9"'; exit 0 ;;
  -I) exit 0 ;;
esac
exit 1
`)

	if err := SetQuarantine("agent-9", "https://10.5.5.5:4400"); err != nil {
		t.Fatalf("SetQuarantine: unexpected error: %v", err)
	}

	var insertCalls []string
	for _, c := range readCallLog(t, logFile) {
		if strings.HasPrefix(c, "-I") {
			insertCalls = append(insertCalls, c)
		}
	}
	if len(insertCalls) != 1 {
		t.Fatalf("expected exactly 1 -I invocation (gateway exception only, DROP already present), got %d: %v",
			len(insertCalls), insertCalls)
	}
	if !strings.Contains(insertCalls[0], "-j ACCEPT") {
		t.Errorf("the one insert should be the gateway ACCEPT rule, got: %q", insertCalls[0])
	}
}

// TestSetQuarantine_UnresolvableGatewayRefusesToIsolate proves the
// fail-closed contract: if the gateway host cannot be resolved, the DROP
// rule must never be inserted at all (a host isolated with no gateway
// exception it can reach would be stranded forever).
func TestSetQuarantine_UnresolvableGatewayRefusesToIsolate(t *testing.T) {
	setGOOS(t, "linux")
	stubLookupIP(t, func(host string) ([]net.IP, error) {
		return nil, errors.New("no such host")
	})
	writeFakeIptables(t, scriptHeader+`
case "$1" in
  -S) echo '-P OUTPUT ACCEPT'; exit 0 ;;
  -I) echo "should not be called" >&2; exit 9 ;;
esac
exit 1
`)

	err := SetQuarantine("agent-1", "https://unresolvable-gateway.invalid:4400")
	if err == nil {
		t.Fatal("expected error when the gateway host cannot be resolved")
	}
	if !strings.Contains(err.Error(), "resolve gateway host") {
		t.Errorf("error %q does not explain the resolution failure", err.Error())
	}
}

func TestResolveGatewayIP_LiteralIPNeedsNoLookup(t *testing.T) {
	setGOOS(t, "linux")
	stubLookupIP(t, func(host string) ([]net.IP, error) {
		t.Fatalf("lookupIP should not be called for a literal IP host (host=%q)", host)
		return nil, nil
	})
	ip, err := resolveGatewayIP("https://10.20.30.40:4400")
	if err != nil {
		t.Fatalf("resolveGatewayIP: unexpected error: %v", err)
	}
	if ip != "10.20.30.40" {
		t.Errorf("ip = %q, want 10.20.30.40", ip)
	}
}

func TestResolveGatewayIP_ResolvesHostnamePreferringIPv4(t *testing.T) {
	setGOOS(t, "linux")
	stubLookupIP(t, func(host string) ([]net.IP, error) {
		if host != "agent-gateway" {
			t.Fatalf("lookupIP called with host=%q, want agent-gateway", host)
		}
		return []net.IP{net.ParseIP("::1"), net.ParseIP("192.0.2.7")}, nil
	})
	ip, err := resolveGatewayIP("https://agent-gateway:4400")
	if err != nil {
		t.Fatalf("resolveGatewayIP: unexpected error: %v", err)
	}
	if ip != "192.0.2.7" {
		t.Errorf("ip = %q, want the IPv4 address 192.0.2.7", ip)
	}
}

func TestResolveGatewayIP_PlainHostPortWithoutScheme(t *testing.T) {
	setGOOS(t, "linux")
	ip, err := resolveGatewayIP("10.7.7.7:4400")
	if err != nil {
		t.Fatalf("resolveGatewayIP: unexpected error: %v", err)
	}
	if ip != "10.7.7.7" {
		t.Errorf("ip = %q, want 10.7.7.7", ip)
	}
}

func TestReleaseQuarantine_RemovesRuleWhenPresent(t *testing.T) {
	setGOOS(t, "linux")
	writeFakeIptables(t, scriptHeader+`
case "$1" in
  -S) echo '-A OUTPUT -j DROP -m comment --comment "sencai-quarantine-agent-7"'; exit 0 ;;
  -D) exit 0 ;;
esac
exit 1
`)
	if err := ReleaseQuarantine("agent-7"); err != nil {
		t.Fatalf("ReleaseQuarantine: unexpected error: %v", err)
	}
}

// TestReleaseQuarantine_RemovesBothDropAndGatewayRules verifies the
// gateway exception's destination is read back from the live `iptables -S
// OUTPUT` listing (not re-resolved) and used verbatim in the -D command.
func TestReleaseQuarantine_RemovesBothDropAndGatewayRules(t *testing.T) {
	setGOOS(t, "linux")
	dir := t.TempDir()
	logFile := filepath.Join(dir, "calls.log")
	writeFakeIptables(t, loggingIptablesHeader(logFile)+`
case "$1" in
  -S)
    echo '-A OUTPUT -j DROP -m comment --comment "sencai-quarantine-agent-7"'
    echo '-A OUTPUT -d 10.2.2.2/32 -j ACCEPT -m comment --comment "sencai-quarantine-gateway-agent-7"'
    exit 0 ;;
  -D) exit 0 ;;
esac
exit 1
`)
	if err := ReleaseQuarantine("agent-7"); err != nil {
		t.Fatalf("ReleaseQuarantine: unexpected error: %v", err)
	}

	var deleteCalls []string
	for _, c := range readCallLog(t, logFile) {
		if strings.HasPrefix(c, "-D") {
			deleteCalls = append(deleteCalls, c)
		}
	}
	if len(deleteCalls) != 2 {
		t.Fatalf("expected exactly 2 -D invocations (DROP + gateway exception), got %d: %v", len(deleteCalls), deleteCalls)
	}
	foundDrop, foundGateway := false, false
	for _, c := range deleteCalls {
		if strings.Contains(c, "-j DROP") {
			foundDrop = true
		}
		if strings.Contains(c, "-j ACCEPT") && strings.Contains(c, "10.2.2.2/32") {
			foundGateway = true
		}
	}
	if !foundDrop {
		t.Errorf("DROP rule was not deleted: %v", deleteCalls)
	}
	if !foundGateway {
		t.Errorf("gateway ACCEPT rule (with the exact -d value read back from -S) was not deleted: %v", deleteCalls)
	}
}

// TestReleaseQuarantine_IdempotentWhenAbsent is the key idempotency
// requirement: releasing an agent that was never (or is no longer)
// quarantined must succeed, not error — and must not even attempt -D.
func TestReleaseQuarantine_IdempotentWhenAbsent(t *testing.T) {
	setGOOS(t, "linux")
	writeFakeIptables(t, scriptHeader+`
case "$1" in
  -S) echo '-P OUTPUT ACCEPT'; exit 0 ;;
  -D) echo "should not be called" >&2; exit 9 ;;
esac
exit 1
`)
	if err := ReleaseQuarantine("agent-7"); err != nil {
		t.Fatalf("ReleaseQuarantine: expected idempotent no-op, got error: %v", err)
	}
}

func TestReleaseQuarantine_DoubleReleaseIsIdempotent(t *testing.T) {
	setGOOS(t, "linux")
	// A stateful fake: first -S reports the rule present, -D removes it,
	// second -S reports it gone. Simulated via a state file since each
	// invocation is a fresh process.
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "state")
	if err := os.WriteFile(stateFile, []byte("present"), 0o644); err != nil {
		t.Fatalf("write state file: %v", err)
	}
	writeFakeIptables(t, scriptHeader+`
STATE_FILE="`+stateFile+`"
case "$1" in
  -S)
    if [ -f "$STATE_FILE" ]; then
      echo '-A OUTPUT -m comment --comment "sencai-quarantine-agent-9" -j DROP'
    else
      echo '-P OUTPUT ACCEPT'
    fi
    exit 0 ;;
  -D)
    rm -f "$STATE_FILE"
    exit 0 ;;
esac
exit 1
`)
	if err := ReleaseQuarantine("agent-9"); err != nil {
		t.Fatalf("first ReleaseQuarantine: unexpected error: %v", err)
	}
	if _, err := os.Stat(stateFile); !os.IsNotExist(err) {
		t.Fatalf("expected state file removed after first release")
	}
	// Second release: rule is now absent — must still succeed (idempotent).
	if err := ReleaseQuarantine("agent-9"); err != nil {
		t.Fatalf("second ReleaseQuarantine: expected idempotent success, got error: %v", err)
	}
}

func TestSetQuarantine_IptablesNotFound(t *testing.T) {
	setGOOS(t, "linux")
	orig := iptablesBin
	iptablesBin = filepath.Join(t.TempDir(), "does-not-exist-iptables")
	t.Cleanup(func() { iptablesBin = orig })

	err := SetQuarantine("agent-1", "https://agent-gateway:4400")
	if err == nil {
		t.Fatal("expected error when iptables binary is missing")
	}
}

func TestSetQuarantine_PermissionDeniedIsReportedNotSwallowed(t *testing.T) {
	setGOOS(t, "linux")
	writeFakeIptables(t, scriptHeader+`
case "$1" in
  -S) echo "iptables: Permission denied (you must be root)" >&2; exit 4 ;;
esac
exit 1
`)
	err := SetQuarantine("agent-1", "https://agent-gateway:4400")
	if err == nil {
		t.Fatal("expected error to be surfaced, not silently treated as success")
	}
	if !strings.Contains(err.Error(), "Permission denied") {
		t.Errorf("error %q does not surface the underlying permission failure", err.Error())
	}
}

func TestReleaseQuarantine_PermissionDeniedIsReportedNotSwallowed(t *testing.T) {
	setGOOS(t, "linux")
	writeFakeIptables(t, scriptHeader+`
case "$1" in
  -S) echo "iptables: Permission denied (you must be root)" >&2; exit 4 ;;
esac
exit 1
`)
	err := ReleaseQuarantine("agent-1")
	if err == nil {
		t.Fatal("expected error to be surfaced, not silently treated as idempotent success")
	}
	if !strings.Contains(err.Error(), "Permission denied") {
		t.Errorf("error %q does not surface the underlying permission failure", err.Error())
	}
}

func TestSetQuarantine_InsertFailureIsReported(t *testing.T) {
	setGOOS(t, "linux")
	writeFakeIptables(t, scriptHeader+`
case "$1" in
  -S) echo '-P OUTPUT ACCEPT'; exit 0 ;;
  -I) echo "iptables: some insert failure" >&2; exit 1 ;;
esac
exit 1
`)
	err := SetQuarantine("agent-1", "https://10.0.0.9:4400")
	if err == nil {
		t.Fatal("expected insert failure to be surfaced")
	}
	if !strings.Contains(err.Error(), "INSERT failed") {
		t.Errorf("error %q does not describe an insert failure", err.Error())
	}
}

func TestReleaseQuarantine_DeleteFailureIsReported(t *testing.T) {
	setGOOS(t, "linux")
	writeFakeIptables(t, scriptHeader+`
case "$1" in
  -S) echo '-A OUTPUT -j DROP -m comment --comment "sencai-quarantine-agent-1"'; exit 0 ;;
  -D) echo "iptables: some delete failure" >&2; exit 1 ;;
esac
exit 1
`)
	err := ReleaseQuarantine("agent-1")
	if err == nil {
		t.Fatal("expected delete failure to be surfaced")
	}
	if !strings.Contains(err.Error(), "DELETE failed") {
		t.Errorf("error %q does not describe a delete failure", err.Error())
	}
}

// ── VULN-57: the proxy the gateway link goes through ────────────────────────

// proxiedHost makes the environment name an HTTP proxy (like HTTPS_PROXY does in the service unit) and gives the
// names the tests use deterministic addresses.
func proxiedHost(t *testing.T, proxy, noProxy string) {
	t.Helper()
	proxytest.UseEnv(t)
	t.Setenv("HTTPS_PROXY", proxy)
	t.Setenv("https_proxy", proxy)
	t.Setenv("NO_PROXY", noProxy)
	t.Setenv("no_proxy", noProxy)
	stubLookupIP(t, func(host string) ([]net.IP, error) {
		switch host {
		case "gateway.test":
			return []net.IP{net.ParseIP("10.1.1.1")}, nil
		case "proxy.corp":
			return []net.IP{net.ParseIP("10.7.7.7")}, nil
		}
		return nil, errors.New("no such host: " + host)
	})
}

func loggedCalls(t *testing.T, script string) (logFile string) {
	t.Helper()
	logFile = filepath.Join(t.TempDir(), "calls.log")
	writeFakeIptables(t, loggingIptablesHeader(logFile)+script)
	return logFile
}

func insertCalls(calls []string) []string {
	var out []string
	for _, c := range calls {
		if strings.HasPrefix(c, "-I") {
			out = append(out, c)
		}
	}
	return out
}

const emptyChain = `
case "$1" in
  -S) echo '-P OUTPUT ACCEPT'; exit 0 ;;
  -I) exit 0 ;;
esac
exit 1
`

// A host whose gateway link goes through a proxy keeps the control channel alive: the proxy's address and port are excepted
// as well, and DROP goes below BOTH exception rules.
func TestSetQuarantine_ExceptsTheProxyTheGatewayLinkGoesThrough(t *testing.T) {
	setGOOS(t, "linux")
	proxiedHost(t, "http://proxy.corp:3128", "")
	log := loggedCalls(t, emptyChain)
	if err := SetQuarantine("agent-1", "https://gateway.test:4400"); err != nil {
		t.Fatalf("SetQuarantine: %v", err)
	}
	ins := insertCalls(readCallLog(t, log))
	if len(ins) != 3 {
		t.Fatalf("expected 3 inserts (gateway, proxy, DROP), got %d: %v", len(ins), ins)
	}
	if !strings.Contains(ins[0], "-d 10.1.1.1") || !strings.Contains(ins[0], "-j ACCEPT") {
		t.Errorf("first insert should be the gateway exception: %q", ins[0])
	}
	if !strings.Contains(ins[1], "-d 10.7.7.7 -p tcp --dport 3128 -j ACCEPT") || !strings.Contains(ins[1], "sencai-quarantine-proxy-agent-1") {
		t.Errorf("second insert should be the proxy exception limited to its TCP port, tagged with its own comment: %q", ins[1])
	}
	if !strings.Contains(ins[2], "OUTPUT 3") || !strings.Contains(ins[2], "-j DROP") {
		t.Errorf("DROP must be inserted at position 3, below both exceptions: %q", ins[2])
	}
}

func TestSetQuarantine_ProxyWithoutAPortUsesTheDefaultHTTPPort(t *testing.T) {
	setGOOS(t, "linux")
	proxiedHost(t, "http://proxy.corp", "")
	log := loggedCalls(t, emptyChain)
	if err := SetQuarantine("agent-1", "https://gateway.test:4400"); err != nil {
		t.Fatal(err)
	}
	if ins := insertCalls(readCallLog(t, log)); len(ins) != 3 || !strings.Contains(ins[1], "--dport 80 ") {
		t.Fatalf("a proxy URL without a port must be excepted on 80: %v", ins)
	}
}

// NO_PROXY decides like it does for the real connection: a gateway the agent reaches directly needs no proxy rule.
func TestSetQuarantine_NoProxyRuleWhenNoProxyCoversTheGateway(t *testing.T) {
	setGOOS(t, "linux")
	proxiedHost(t, "http://proxy.corp:3128", "gateway.test")
	log := loggedCalls(t, emptyChain)
	if err := SetQuarantine("agent-1", "https://gateway.test:4400"); err != nil {
		t.Fatal(err)
	}
	ins := insertCalls(readCallLog(t, log))
	if len(ins) != 2 || strings.Contains(strings.Join(ins, "\n"), "proxy") || !strings.Contains(ins[1], "OUTPUT 2") {
		t.Fatalf("a direct link must keep the two-rule layout (gateway, DROP at 2): %v", ins)
	}
}

func TestSetQuarantine_NoProxyConfiguredKeepsTheTwoRuleLayout(t *testing.T) {
	setGOOS(t, "linux")
	stubLookupIP(t, func(string) ([]net.IP, error) { return []net.IP{net.ParseIP("10.1.1.1")}, nil })
	log := loggedCalls(t, emptyChain)
	if err := SetQuarantine("agent-1", "https://gateway.test:4400"); err != nil {
		t.Fatal(err)
	}
	if ins := insertCalls(readCallLog(t, log)); len(ins) != 2 || !strings.Contains(ins[1], "OUTPUT 2") {
		t.Fatalf("without a proxy nothing changes: %v", ins)
	}
}

// An https:// proxy is not supported by the agent's own link (netproxy refuses it), so there is no proxied link to keep alive.
func TestSetQuarantine_AnUnsupportedProxySchemeAddsNoRule(t *testing.T) {
	setGOOS(t, "linux")
	proxiedHost(t, "https://proxy.corp:3128", "")
	log := loggedCalls(t, emptyChain)
	if err := SetQuarantine("agent-1", "https://gateway.test:4400"); err != nil {
		t.Fatal(err)
	}
	if ins := insertCalls(readCallLog(t, log)); len(ins) != 2 {
		t.Fatalf("an unsupported proxy URL must not add a rule: %v", ins)
	}
}

// Same refusal as for an unresolvable gateway: isolating a host that cannot be reached back would defeat the exception. Nothing is
// inserted and the proxy's credentials never reach the error.
func TestSetQuarantine_UnresolvableProxyRefusesToIsolateAndLeaksNoCredentials(t *testing.T) {
	setGOOS(t, "linux")
	proxiedHost(t, "http://svcuser:s3cr3t@nowhere.corp:3128", "")
	log := loggedCalls(t, emptyChain)
	err := SetQuarantine("agent-1", "https://gateway.test:4400")
	if err == nil {
		t.Fatal("expected a refusal")
	}
	if strings.Contains(err.Error(), "s3cr3t") || strings.Contains(err.Error(), "svcuser") {
		t.Errorf("the proxy's credentials reached the error: %v", err)
	}
	if ins := insertCalls(readCallLog(t, log)); len(ins) != 0 {
		t.Fatalf("nothing may be inserted when the proxy cannot be resolved: %v", ins)
	}
}

func TestSetQuarantine_ProxyCredentialsNeverReachIptables(t *testing.T) {
	setGOOS(t, "linux")
	proxiedHost(t, "http://svcuser:s3cr3t@proxy.corp:3128", "")
	log := loggedCalls(t, emptyChain)
	if err := SetQuarantine("agent-1", "https://gateway.test:4400"); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(readCallLog(t, log), "\n")
	if strings.Contains(all, "s3cr3t") || strings.Contains(all, "svcuser") {
		t.Fatalf("credentials reached an iptables argument: %s", all)
	}
}

// A host isolated by an earlier build (DROP and the gateway exception, no proxy exception) gets only the missing proxy exception, on top.
func TestSetQuarantine_AddsOnlyTheMissingProxyExceptionToAnIsolatedHost(t *testing.T) {
	setGOOS(t, "linux")
	proxiedHost(t, "http://proxy.corp:3128", "")
	log := loggedCalls(t, `
case "$1" in
  -S)
    echo '-A OUTPUT -d 10.1.1.1/32 -j ACCEPT -m comment --comment "sencai-quarantine-gateway-agent-1"'
    echo '-A OUTPUT -j DROP -m comment --comment "sencai-quarantine-agent-1"'
    exit 0 ;;
  -I) exit 0 ;;
esac
exit 1
`)
	if err := SetQuarantine("agent-1", "https://gateway.test:4400"); err != nil {
		t.Fatal(err)
	}
	ins := insertCalls(readCallLog(t, log))
	if len(ins) != 1 || !strings.Contains(ins[0], "--dport 3128") || strings.Contains(ins[0], "-j DROP") {
		t.Fatalf("only the proxy exception should be added: %v", ins)
	}
}

func TestSetQuarantine_IdempotentWhenAllThreeRulesArePresent(t *testing.T) {
	setGOOS(t, "linux")
	proxiedHost(t, "http://proxy.corp:3128", "")
	writeFakeIptables(t, scriptHeader+`
case "$1" in
  -S)
    echo '-A OUTPUT -d 10.7.7.7/32 -p tcp -m tcp --dport 3128 -j ACCEPT -m comment --comment "sencai-quarantine-proxy-agent-1"'
    echo '-A OUTPUT -d 10.1.1.1/32 -j ACCEPT -m comment --comment "sencai-quarantine-gateway-agent-1"'
    echo '-A OUTPUT -j DROP -m comment --comment "sencai-quarantine-agent-1"'
    exit 0 ;;
  -I) echo "should not be called" >&2; exit 9 ;;
esac
exit 1
`)
	if err := SetQuarantine("agent-1", "https://gateway.test:4400"); err != nil {
		t.Fatalf("expected an idempotent no-op: %v", err)
	}
}

// Release removes the proxy exception with the address and port that were inserted (read back from the chain), not whatever the
// environment names now.
func TestReleaseQuarantine_RemovesTheProxyExceptionReadBackFromTheChain(t *testing.T) {
	setGOOS(t, "linux")
	log := loggedCalls(t, `
case "$1" in
  -S)
    echo '-A OUTPUT -d 10.7.7.7/32 -p tcp -m tcp --dport 3128 -j ACCEPT -m comment --comment "sencai-quarantine-proxy-agent-7"'
    echo '-A OUTPUT -d 10.2.2.2/32 -j ACCEPT -m comment --comment "sencai-quarantine-gateway-agent-7"'
    echo '-A OUTPUT -j DROP -m comment --comment "sencai-quarantine-agent-7"'
    exit 0 ;;
  -D) exit 0 ;;
esac
exit 1
`)
	if err := ReleaseQuarantine("agent-7"); err != nil {
		t.Fatal(err)
	}
	var dels []string
	for _, c := range readCallLog(t, log) {
		if strings.HasPrefix(c, "-D") {
			dels = append(dels, c)
		}
	}
	if len(dels) != 3 {
		t.Fatalf("expected DROP, proxy and gateway deleted: %v", dels)
	}
	found := false
	for _, c := range dels {
		if strings.Contains(c, "-d 10.7.7.7/32 -p tcp --dport 3128 -j ACCEPT") && strings.Contains(c, "sencai-quarantine-proxy-agent-7") {
			found = true
		}
	}
	if !found {
		t.Errorf("the proxy rule was not deleted with its recorded address and port: %v", dels)
	}
}

// A release that finds ONLY a leftover proxy rule (the DROP already gone) still removes it.
func TestReleaseQuarantine_RemovesALeftoverProxyRuleOnItsOwn(t *testing.T) {
	setGOOS(t, "linux")
	log := loggedCalls(t, `
case "$1" in
  -S) echo '-A OUTPUT -d 10.7.7.7/32 -p tcp -m tcp --dport 3128 -j ACCEPT -m comment --comment "sencai-quarantine-proxy-agent-7"'; exit 0 ;;
  -D) exit 0 ;;
esac
exit 1
`)
	if err := ReleaseQuarantine("agent-7"); err != nil {
		t.Fatal(err)
	}
	dels := 0
	for _, c := range readCallLog(t, log) {
		if strings.HasPrefix(c, "-D") {
			dels++
		}
	}
	if dels != 1 {
		t.Fatalf("expected exactly one delete (the proxy rule), got %d", dels)
	}
}

func TestReleaseQuarantine_AnUnparsableProxyRuleIsReported(t *testing.T) {
	setGOOS(t, "linux")
	writeFakeIptables(t, scriptHeader+`
case "$1" in
  -S) echo '-A OUTPUT -j ACCEPT -m comment --comment "sencai-quarantine-proxy-agent-7"'; exit 0 ;;
esac
exit 1
`)
	if err := ReleaseQuarantine("agent-7"); err == nil || !strings.Contains(err.Error(), "proxy-exception") {
		t.Fatalf("expected a parse error naming the proxy exception, got %v", err)
	}
}
