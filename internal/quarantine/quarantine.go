// Package quarantine implements network isolation of THIS agent's own host
// (F2.FLEET.08), by inserting/removing a tagged iptables OUTPUT DROP rule.
//
// Provenance: the mechanism (iptables OUTPUT DROP + per-agent comment tag
// used to unambiguously find the rule again) was originally written in
// agent-gateway's internal/quarantine package, but that copy has zero
// callers and — more importantly — runs the commands on the GATEWAY's own
// host, which can only ever isolate the gateway itself, never a compromised
// customer fleet host (see agent-gateway's SEC-168 comment on why its
// bridge() read-loop treats an agent-originated "quarantine"/
// "quarantine_release" frame as informational-only and refuses to act on
// it locally). Real host isolation has to run on the host being isolated —
// this agent — so the mechanism is reimplemented here, invoked from the
// agent's own WS server-push handler instead.
//
// Gateway exception (F6.FLEET.01 B13): a blanket "-j DROP" on OUTPUT with
// no exception also cuts off the agent's own control-channel connection to
// agent-gateway — once that happens, the server can never deliver the
// quarantine_release message that would undo it, and the host is isolated
// forever until someone reaches it out-of-band (console access, a manual
// SSH-adjacent fix, etc.). SetQuarantine therefore always inserts an
// ACCEPT rule for the agent-gateway host ABOVE the DROP rule first — see
// SetQuarantine's own doc comment for exactly how the insertion order is
// made safe.
//
// Proxy exception (VULN-57): an agent that reaches the gateway through an HTTP
// proxy (HTTPS_PROXY / NO_PROXY of the process, see internal/netproxy) never
// connects to the gateway's address: its TCP connection goes to the PROXY and the
// gateway is only named inside the CONNECT. An exception for the gateway address
// alone therefore cut the control channel of such a host at the moment of
// isolation, and quarantine_release could never arrive. SetQuarantine now asks
// netproxy which proxy the gateway link would use (the same decision the
// WebSocket dialer makes, NO_PROXY included) and adds a second ACCEPT rule for
// that proxy's address, limited to the proxy's TCP port, tagged
// "sencai-quarantine-proxy-<agentID>". ⚠️ Residual risk, by nature of an HTTP
// proxy: an isolated host can still use the proxy, so what it may still reach is
// whatever the proxy allows. The proxy's own access list (gateway only) is the
// control that closes this; the rule here is as narrow as the firewall can make it.
//
// Security model:
//   - Only supported on Linux. Non-Linux platforms return an explanatory
//     error without attempting any system modification.
//   - Both SetQuarantine and ReleaseQuarantine run `iptables` directly (no
//     `sudo` wrapper — unlike agent-gateway's copy, sencai-agent's systemd
//     unit already runs the whole process as root with CAP_NET_ADMIN, see
//     systemd/sencai-agent.service and this repo's CLAUDE.md "Runs as
//     root"). If iptables is missing or the invocation fails (including
//     permission errors, e.g. if the process is ever run as non-root), the
//     error is returned to the caller — never silently swallowed into a
//     false "success".
//   - Both functions are idempotent: they first inspect the live OUTPUT
//     chain and no-op if the desired state (rule present / rule absent) is
//     already reached. This matters more than it looks — iptables -I would
//     happily insert a second identical DROP rule on a repeated
//     SetQuarantine call, and a single ReleaseQuarantine only ever removes
//     ONE matching rule per invocation (`-D` behaviour), so without the
//     idempotency check here two quarantine calls followed by one release
//     call would leave the host silently still isolated.
//   - Existence is determined by listing the real live chain (`iptables -S
//     OUTPUT`) and searching for the comment tag verbatim, NOT by relying
//     on `iptables -C`'s exit code. `-C`'s exit status does not reliably
//     distinguish "rule absent" from "some other error" (bad syntax,
//     permission denied) across iptables versions/distros — a failure to
//     list the chain at all is always surfaced as an error, never silently
//     read as "not quarantined".
//   - The comment tag "sencai-quarantine-<agentID>" is the sole identifier
//     used to find/remove the DROP rule; a second, distinct tag
//     "sencai-quarantine-gateway-<agentID>" identifies the gateway
//     exception ACCEPT rule (deliberately a different tag, not a shared
//     one, so SetQuarantine/ReleaseQuarantine can reason about the two
//     rules' presence independently — see SetQuarantine's own doc comment
//     on why that independence matters for a host quarantined by a
//     pre-B13 agent binary). agentID is this agent's own sencai-backend
//     documentId (from config.Config.AgentID).
package quarantine

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/sencai/sencai-agent/internal/netproxy"
)

// cmdTimeout bounds every individual iptables invocation.
const cmdTimeout = 10 * time.Second

// iptablesBin is the executable invoked for every iptables operation.
// Overridable in tests (same package) to stand in a fake script for the
// real binary, so tests never depend on the actual host having iptables,
// root, or NET_ADMIN.
var iptablesBin = "iptables"

// goos is runtime.GOOS, indirected so tests can simulate a non-Linux
// platform without needing OS-specific build tags.
var goos = runtime.GOOS

// lookupIP resolves a hostname to its IP addresses. Indirected (like
// iptablesBin/goos above) so tests can simulate DNS success/failure
// deterministically without depending on the sandbox's real resolver or
// network reachability.
var lookupIP = net.LookupIP

func commentTag(agentID string) string {
	return "sencai-quarantine-" + agentID
}

// gatewayCommentTag identifies the OUTPUT ACCEPT rule that keeps this
// agent's own control-channel connection to agent-gateway alive while the
// rest of outbound traffic is dropped (F6.FLEET.01 B13).
func gatewayCommentTag(agentID string) string {
	return "sencai-quarantine-gateway-" + agentID
}

// proxyCommentTag identifies the OUTPUT ACCEPT rule for the HTTP proxy the
// gateway link goes through (VULN-57). Deliberately a third tag, not the gateway
// one, so Set/Release reason about the three rules independently.
func proxyCommentTag(agentID string) string {
	return "sencai-quarantine-proxy-" + agentID
}

func checkLinux() error {
	if goos != "linux" {
		return fmt.Errorf("quarantine: only supported on Linux, current OS=%s", goos)
	}
	return nil
}

// listOutputRules returns the raw `iptables -S OUTPUT` listing (one rule
// per line, in chain order). A non-nil error means the current state could
// not be determined at all (missing binary, permission denied, ...) —
// callers must treat that as a hard failure, never as "chain empty".
func listOutputRules(ctx context.Context) (string, error) {
	cmd := exec.CommandContext(ctx, iptablesBin, "-S", "OUTPUT")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("iptables -S OUTPUT failed: %w (stderr: %s)",
			err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

// findRuleLine returns the full "-A OUTPUT ..." line of the rule tagged
// with tag, if any, plus whether it was found. A non-nil error means the
// current state could not be determined at all — same hard-failure
// contract as listOutputRules.
func findRuleLine(ctx context.Context, tag string) (string, bool, error) {
	rules, err := listOutputRules(ctx)
	if err != nil {
		return "", false, err
	}
	for _, line := range strings.Split(rules, "\n") {
		if strings.Contains(line, tag) {
			return line, true, nil
		}
	}
	return "", false, nil
}

// ruleExists is findRuleLine without the line content, for callers that
// only need a presence check (the tagged rule spec has no variable fields
// to extract).
func ruleExists(ctx context.Context, tag string) (bool, error) {
	_, found, err := findRuleLine(ctx, tag)
	return found, err
}

// extractFlagValue returns the value following flag (e.g. "-d") in a
// space-separated iptables -S rule line, and whether it was found. Used to
// read back the exact destination ReleaseQuarantine must delete — see its
// own doc comment for why this is read from the live chain rather than
// re-derived from a fresh DNS lookup.
func extractFlagValue(line, flag string) (string, bool) {
	fields := strings.Fields(line)
	for i, f := range fields {
		if f == flag && i+1 < len(fields) {
			return fields[i+1], true
		}
	}
	return "", false
}

// execIptables invokes iptablesBin with the given arguments, bounded by its
// own fresh cmdTimeout context, and returns combined stdout+stderr for
// error reporting (matching the existing insert/delete error-reporting
// style in this package).
func execIptables(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, iptablesBin, args...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// extractGatewayHost pulls the bare host (no scheme, no port) out of a
// gateway URL value. Accepts a full URL ("https://agent-gateway:4400", the
// documented shape of config.Config.GatewayURL), a bare "host:port", or a
// bare hostname/IP — deliberately lenient since nothing about
// SetQuarantine's contract depends on which shape it is given.
func extractGatewayHost(gatewayURL string) (string, error) {
	if gatewayURL == "" {
		return "", errors.New("gateway URL must not be empty")
	}
	if u, err := url.Parse(gatewayURL); err == nil && u.Hostname() != "" {
		return u.Hostname(), nil
	}
	if host, _, err := net.SplitHostPort(gatewayURL); err == nil && host != "" {
		return host, nil
	}
	return gatewayURL, nil
}

// resolveGatewayIP extracts the host from gatewayURL (the same value the
// agent already carries in config.Config.GatewayURL) and resolves it to a
// single IPv4 address suitable for an iptables -d match.
//
// This MUST run — and does, see SetQuarantine — before any OUTPUT rule is
// touched. A DNS lookup is itself outbound network traffic, and once the
// blanket DROP rule is in place it would block that lookup too (the exact
// chicken-and-egg failure B13 exists to avoid). Doing the resolution here,
// entirely in Go, before either iptables INSERT runs, sidesteps the
// problem for the normal path (an agent that is not yet quarantined). It
// cannot fully rescue the rarer self-heal path (a host already isolated by
// a pre-B13 agent binary — DROP present with no exception yet) if the
// gateway host needs a *fresh* DNS lookup at that point: that lookup would
// itself be blocked by the very rule this function exists to add an
// exception for, and no amount of in-process cleverness gets around a
// firewall rule that is already active without a resolver result cached
// from before it went into effect. A literal IP address in GatewayURL (or
// a host the local resolver can still answer from cache/NSS) has no such
// problem either way.
func resolveGatewayIP(gatewayURL string) (string, error) {
	host, err := extractGatewayHost(gatewayURL)
	if err != nil {
		return "", err
	}

	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}

	ips, err := lookupIP(host)
	if err != nil {
		return "", fmt.Errorf("resolve gateway host %q: %w", host, err)
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return v4.String(), nil
		}
	}
	if len(ips) > 0 {
		return ips[0].String(), nil
	}
	return "", fmt.Errorf("no addresses found for gateway host %q", host)
}

// proxyEndpoint is the proxy the gateway link goes through, resolved for an
// iptables match: IPv4 address and TCP port.
type proxyEndpoint struct {
	ip   string
	port string
}

// proxyForGateway returns the proxy the agent would use to reach gatewayURL, nil
// for a direct connection. It asks netproxy.ForRequest about the https form of the
// gateway URL, the question the WebSocket dialer asks, so HTTPS_PROXY, NO_PROXY and
// Go's loopback rule decide exactly as they do for the real connection. A proxy
// configuration the agent cannot use (an https:// proxy, an unparsable value) means
// the agent has no working proxied link either, so there is nothing to except and
// it returns nil.
func proxyForGateway(gatewayURL string) *url.URL {
	host, err := extractGatewayHost(gatewayURL)
	if err != nil {
		return nil
	}
	u := &url.URL{Scheme: "https", Host: host}
	if parsed, perr := url.Parse(gatewayURL); perr == nil && parsed.Host != "" {
		u.Host = parsed.Host
	}
	req := &http.Request{Method: http.MethodGet, URL: u, Host: u.Host, Header: make(http.Header)}
	p, err := netproxy.ForRequest(req)
	if err != nil || p == nil {
		return nil
	}
	return p
}

// resolveProxy turns a proxy URL into an IPv4 address and a TCP port. Like
// resolveGatewayIP it must run BEFORE any OUTPUT rule is touched (a DNS lookup is
// outbound traffic the DROP would block). The port is the one in the URL, 80 when
// the URL names none (what net/http dials for an http:// proxy).
func resolveProxy(p *url.URL) (proxyEndpoint, error) {
	host := p.Hostname()
	if host == "" {
		return proxyEndpoint{}, fmt.Errorf("proxy URL has no host")
	}
	port := p.Port()
	if port == "" {
		port = "80"
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return proxyEndpoint{}, fmt.Errorf("proxy port %q is not a TCP port", port)
	}
	if ip := net.ParseIP(host); ip != nil {
		return proxyEndpoint{ip: ip.String(), port: port}, nil
	}
	ips, err := lookupIP(host)
	if err != nil {
		return proxyEndpoint{}, fmt.Errorf("resolve proxy host %q: %w", host, err)
	}
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			return proxyEndpoint{ip: v4.String(), port: port}, nil
		}
	}
	if len(ips) > 0 {
		return proxyEndpoint{ip: ips[0].String(), port: port}, nil
	}
	return proxyEndpoint{}, fmt.Errorf("no addresses found for proxy host %q", host)
}

// SetQuarantine activates network isolation of this host by inserting an
// iptables OUTPUT DROP rule tagged with agentID's comment, with an
// exception for the agent-gateway host (gatewayURL — pass
// config.Config.GatewayURL, the same value the agent's own WS client
// already dials) so the control channel that could later deliver a
// quarantine_release message survives the isolation (F6.FLEET.01 B13).
//
// Insertion order is the crux of the fix and is deliberately NOT "insert
// DROP, then insert the exception": `iptables -I OUTPUT` with no rule
// number always inserts at chain position 1 (top), so whichever rule is
// inserted LAST ends up evaluated FIRST. Inserting the exception before
// the DROP rule — as this function does — means:
//   - if the exception insert fails, SetQuarantine returns before ever
//     touching DROP, so a failed attempt never isolates the host at all
//     (safe: nothing to undo, no gateway to reach);
//   - once the exception is inserted, DROP is added at explicit chain
//     position 2, i.e. immediately BELOW it — guaranteed correct because
//     this package is the sole manager of these two tagged OUTPUT rules
//     (nothing else in this codebase inserts into this agent's own OUTPUT
//     chain), so position 1 is always either the exception this call just
//     inserted, or one already sitting there from an earlier call.
//
// Idempotent and self-healing: a repeat call while both rules are already
// present is a no-op. If the DROP rule already exists but the gateway
// exception does not (a host quarantined by a pre-B13 agent binary,
// upgraded and re-quarantined), only the missing exception is inserted —
// via a bare `-I OUTPUT`, which always lands at position 1 regardless of
// what already occupies it, correctly re-ordering an existing DROP rule
// down to position 2 without needing to know its current position.
//
// Returns an error if the platform is not Linux, agentID is empty, the
// current chain state cannot be determined, the gateway host cannot be
// resolved (isolating a host with no way to reach it back would defeat
// the whole point of this exception — refused rather than attempted), or
// either iptables invocation fails for any reason.
func SetQuarantine(agentID, gatewayURL string) error {
	if err := checkLinux(); err != nil {
		return err
	}
	if agentID == "" {
		return errors.New("quarantine: agentID must not be empty")
	}

	listCtx, listCancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer listCancel()

	dropExists, err := ruleExists(listCtx, commentTag(agentID))
	if err != nil {
		return fmt.Errorf("quarantine: unable to determine current state for agent %s: %w", agentID, err)
	}
	gatewayExists, err := ruleExists(listCtx, gatewayCommentTag(agentID))
	if err != nil {
		return fmt.Errorf("quarantine: unable to determine current state for agent %s: %w", agentID, err)
	}
	proxyLineExists, err := ruleExists(listCtx, proxyCommentTag(agentID))
	if err != nil {
		return fmt.Errorf("quarantine: unable to determine current state for agent %s: %w", agentID, err)
	}

	// VULN-57: the proxy the gateway link goes through, if any, resolved before any rule changes.
	var proxy *proxyEndpoint
	if p := proxyForGateway(gatewayURL); p != nil && !proxyLineExists {
		ep, err := resolveProxy(p)
		if err != nil {
			return fmt.Errorf("quarantine: refusing to isolate agent %s without a resolvable exception for the proxy %s the gateway link goes through: %w",
				agentID, netproxy.Describe(p), err)
		}
		proxy = &ep
	}
	proxyNeeded := proxy != nil || proxyLineExists

	if dropExists && gatewayExists && (proxy == nil) {
		return nil
	}

	if !gatewayExists {
		gatewayIP, err := resolveGatewayIP(gatewayURL)
		if err != nil {
			return fmt.Errorf("quarantine: refusing to isolate agent %s without a resolvable gateway exception: %w", agentID, err)
		}

		out, err := execIptables(
			"-I", "OUTPUT",
			"-d", gatewayIP,
			"-j", "ACCEPT",
			"-m", "comment",
			"--comment", gatewayCommentTag(agentID),
		)
		if err != nil {
			return fmt.Errorf("quarantine: iptables INSERT failed (gateway exception) for agent %s: %w (output: %s)",
				agentID, err, out)
		}
	}

	if proxy != nil {
		out, err := execIptables(
			"-I", "OUTPUT",
			"-d", proxy.ip,
			"-p", "tcp", "--dport", proxy.port,
			"-j", "ACCEPT",
			"-m", "comment",
			"--comment", proxyCommentTag(agentID),
		)
		if err != nil {
			return fmt.Errorf("quarantine: iptables INSERT failed (proxy exception) for agent %s: %w (output: %s)",
				agentID, err, out)
		}
	}

	if !dropExists {
		// DROP goes directly below every exception rule: the gateway's and, when the
		// link goes through a proxy, the proxy's (each `-I OUTPUT` landed on top).
		dropPos := "2"
		if proxyNeeded {
			dropPos = "3"
		}
		out, err := execIptables(
			"-I", "OUTPUT", dropPos,
			"-j", "DROP",
			"-m", "comment",
			"--comment", commentTag(agentID),
		)
		if err != nil {
			return fmt.Errorf("quarantine: iptables INSERT failed (DROP) for agent %s: %w (output: %s)",
				agentID, err, out)
		}
	}

	return nil
}

// ReleaseQuarantine removes the iptables OUTPUT DROP rule and its paired
// gateway-exception ACCEPT rule previously added by SetQuarantine.
// Idempotent: if neither rule currently exists (already released, or never
// quarantined), this is a no-op success, not an error — a caller retrying
// a release (e.g. after a dropped WS connection) must never see a spurious
// failure. Removing DROP first restores full connectivity immediately;
// the gateway-exception rule is then removed too since it is no longer
// needed once DROP is gone (not itself a connectivity requirement — its
// removal succeeding or failing doesn't change whether the host is
// isolated, only whether a harmless leftover ACCEPT rule remains).
//
// The gateway rule's destination is read back from the live `iptables -S
// OUTPUT` listing (extractFlagValue on the "-d" field) rather than
// re-resolved via a fresh DNS lookup of gatewayURL — deliberately, so a
// release always matches whatever address was actually inserted even if
// the gateway's DNS record has since changed, and so ReleaseQuarantine
// never needs to accept a gatewayURL parameter at all.
//
// Returns an error if the platform is not Linux, agentID is empty, the
// current chain state cannot be determined, the gateway rule's line
// cannot be parsed, or either iptables invocation fails for any reason
// other than the corresponding rule already being gone.
func ReleaseQuarantine(agentID string) error {
	if err := checkLinux(); err != nil {
		return err
	}
	if agentID == "" {
		return errors.New("quarantine: agentID must not be empty")
	}

	listCtx, listCancel := context.WithTimeout(context.Background(), cmdTimeout)
	defer listCancel()

	dropExists, err := ruleExists(listCtx, commentTag(agentID))
	if err != nil {
		return fmt.Errorf("quarantine: unable to determine current state for agent %s: %w", agentID, err)
	}
	gatewayLine, gatewayExists, err := findRuleLine(listCtx, gatewayCommentTag(agentID))
	if err != nil {
		return fmt.Errorf("quarantine: unable to determine current state for agent %s: %w", agentID, err)
	}
	proxyLine, proxyExists, err := findRuleLine(listCtx, proxyCommentTag(agentID))
	if err != nil {
		return fmt.Errorf("quarantine: unable to determine current state for agent %s: %w", agentID, err)
	}
	if !dropExists && !gatewayExists && !proxyExists {
		return nil
	}

	if dropExists {
		out, err := execIptables(
			"-D", "OUTPUT",
			"-j", "DROP",
			"-m", "comment",
			"--comment", commentTag(agentID),
		)
		if err != nil {
			return fmt.Errorf("quarantine: iptables DELETE failed (DROP) for agent %s: %w (output: %s)",
				agentID, err, out)
		}
	}

	// The proxy exception is read back from the live chain exactly like the gateway's: the address and port
	// that were inserted, never a fresh lookup (the proxy's DNS may have changed, and the environment of this
	// process may no longer name the same proxy).
	if proxyExists {
		proxyIP, ok1 := extractFlagValue(proxyLine, "-d")
		proxyPort, ok2 := extractFlagValue(proxyLine, "--dport")
		if !ok1 || !ok2 {
			return fmt.Errorf("quarantine: could not parse destination and port from proxy-exception rule for agent %s (rule: %q)",
				agentID, proxyLine)
		}
		out, err := execIptables(
			"-D", "OUTPUT",
			"-d", proxyIP,
			"-p", "tcp", "--dport", proxyPort,
			"-j", "ACCEPT",
			"-m", "comment",
			"--comment", proxyCommentTag(agentID),
		)
		if err != nil {
			return fmt.Errorf("quarantine: iptables DELETE failed (proxy exception) for agent %s: %w (output: %s)",
				agentID, err, out)
		}
	}

	if gatewayExists {
		gatewayIP, ok := extractFlagValue(gatewayLine, "-d")
		if !ok {
			return fmt.Errorf("quarantine: could not parse destination from gateway-exception rule for agent %s (rule: %q)",
				agentID, gatewayLine)
		}

		out, err := execIptables(
			"-D", "OUTPUT",
			"-d", gatewayIP,
			"-j", "ACCEPT",
			"-m", "comment",
			"--comment", gatewayCommentTag(agentID),
		)
		if err != nil {
			return fmt.Errorf("quarantine: iptables DELETE failed (gateway exception) for agent %s: %w (output: %s)",
				agentID, err, out)
		}
	}

	return nil
}
