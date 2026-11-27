package fleetsig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"sort"
	"strings"
)

// The gateway_ca frame (VULN-61): the set of certificate authorities this agent trusts for the TLS certificate of agent-gateway.
//
// Why a signed frame and not the renewal answer. The agent learns its gateway CA at enrolment and trusts nothing else afterwards. A CA
// has to be replaceable, and the replacement must not depend on the thing being replaced: a CA that is stolen (the very reason to
// rotate) could otherwise hand the agent its own successor through the channel that CA authenticates. The set is therefore signed by the
// offline trust roots, exactly like a trust_update, and travels the same two ways: from the gateway at connect and from the release
// mirror (internal/trustpull). Where it comes from decides nothing; the signature does.
//
// Payload: {v, kind:"gateway_ca", kid, epoch, iat, why, args:{ca_set:[PEM, ...]}}. ca_set is the COMPLETE set of trusted gateway CAs after the
// update; it replaces the previous set. The epoch only goes up; the same epoch with other content is refused, the very same update is
// accepted again and changes nothing (the caller still reconciles ca.pem with it, so a crash between the decision and the file write heals).
//
// Rules:
//   - a set that contains a CA this agent does not trust yet WIDENS what it trusts: it needs min(2, n) different roots, like a change that
//     widens the power of trust_update. A set that only removes CAs needs one root. An empty set is never valid.
//   - the set must keep the agent connected: it has to contain the root that verified the agent's last successful connection to the gateway
//     (would_lose_gateway otherwise). While the agent has never connected, it has to share a CA with what it trusts now. That is the rule that
//     makes the retirement of the old CA safe: the frame that drops it is accepted only by an agent that has already talked to the gateway
//     through the new one.
//   - every entry is one PEM CERTIFICATE block holding a self-signed CA (basicConstraints CA, valid now, RSA >= 2048 or ECDSA P-256/P-384).
//     At most four entries, no duplicates.
const KindGatewayCA = "gateway_ca"

const (
	maxGatewayCAs     = 4
	maxGatewayCAPEM   = 16 * 1024
	minGatewayRSABits = 2048
)

// GatewayCAState is the persisted result of the accepted gateway_ca frames.
type GatewayCAState struct {
	Epoch int64    `json:"epoch"`
	Hash  string   `json:"hash"`
	Set   []string `json:"set"`
	// LastRoot is the SHA-256 (hex) of the certificate authority that verified the last successful TLS handshake with the gateway.
	LastRoot string `json:"last_root"`
}

// GatewayCAResult is what the caller does with an accepted gateway_ca frame: make ca.pem hold exactly PEMs.
type GatewayCAResult struct {
	PEMs    []string
	Epoch   int64
	Applied bool // false for the very same update repeated
}

// CAFingerprint is the SHA-256 of the certificate's DER bytes in lower-case hex: the fingerprint agent-gateway records and logs.
func CAFingerprint(der []byte) string {
	h := sha256.Sum256(der)
	return hex.EncodeToString(h[:])
}

// ParseCAPEM reads exactly one PEM CERTIFICATE block holding a usable self-signed CA at time now (unix seconds) and returns the
// normalised PEM, the DER and the certificate. ok is false with a short reason for anything else.
func ParseCAPEM(s string, now int64) (normPEM string, der []byte, c *x509.Certificate, reason string) {
	blk, rest := pem.Decode([]byte(s))
	if blk == nil || blk.Type != "CERTIFICATE" || len(blk.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return "", nil, nil, "not exactly one CERTIFICATE block"
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return "", nil, nil, "unparsable certificate"
	}
	if !cert.BasicConstraintsValid || !cert.IsCA {
		return "", nil, nil, "not a CA certificate"
	}
	if cert.CheckSignatureFrom(cert) != nil {
		return "", nil, nil, "not self-signed"
	}
	switch pk := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if pk.N.BitLen() < minGatewayRSABits {
			return "", nil, nil, "RSA key too short"
		}
	case *ecdsa.PublicKey:
		if pk.Curve != elliptic.P256() && pk.Curve != elliptic.P384() {
			return "", nil, nil, "unsupported curve"
		}
	default:
		return "", nil, nil, "unsupported key type"
	}
	if now+skewFuture < cert.NotBefore.Unix() {
		return "", nil, nil, "not valid yet"
	}
	if now > cert.NotAfter.Unix() {
		return "", nil, nil, "expired"
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})), cert.Raw, cert, ""
}

// CertificatePEM reads one PEM CERTIFICATE block (a certificate that parses, nothing else) WITHOUT judging its validity or its kind: for
// reading what a ca.pem file already holds, where an expired or odd entry is still an entry. ok is false for anything that is not one.
func CertificatePEM(s string) (normPEM string, der []byte, ok bool) {
	blk, rest := pem.Decode([]byte(s))
	if blk == nil || blk.Type != "CERTIFICATE" || len(blk.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return "", nil, false
	}
	if _, err := x509.ParseCertificate(blk.Bytes); err != nil {
		return "", nil, false
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: blk.Bytes})), blk.Bytes, true
}

func (g GatewayCAState) clone() GatewayCAState {
	g.Set = append([]string(nil), g.Set...)
	return g
}

func fpSet(fps []string) map[string]bool {
	m := make(map[string]bool, len(fps))
	for _, f := range fps {
		m[f] = true
	}
	return m
}

// processGatewayCA applies a verified gateway_ca body. The signatures have been verified by the caller; nsig is the number of distinct
// root signatures.
func (v *Verifier) processGatewayCA(a *attempt, pm map[string]json.RawMessage, payload []byte, kid string, k *Key, nsig int, nowEff int64) Result {
	if k.Role != RoleRoot {
		return v.reject(a, KindNotAllowedForKey)
	}
	if !exactKeys(pm, []string{"v", "kind", "kid", "epoch", "iat", "why", "args"}) {
		return v.reject(a, BadPayload)
	}
	pkid, c1 := gStr(pm["kid"])
	epoch, c2 := gInt(pm["epoch"])
	tiat, c3 := gInt(pm["iat"])
	why, c4 := gStr(pm["why"])
	if !c1 || !c2 || !c3 || !c4 || pkid != kid || epoch < 1 || len(why) > 256 || !noCtl(why) {
		return v.reject(a, BadPayload)
	}
	if tiat > nowEff+skewFuture {
		a.skew = tiat - nowEff
		return v.reject(a, NotYetValid)
	}
	am, err := parseObject(pm["args"])
	if err != nil || !exactKeys(am, []string{"ca_set"}) {
		return v.reject(a, BadPayload)
	}
	var raw []string
	if len(am["ca_set"]) == 0 || am["ca_set"][0] != '[' || json.Unmarshal(am["ca_set"], &raw) != nil || len(raw) == 0 || len(raw) > maxGatewayCAs {
		return v.reject(a, BadCASet)
	}
	total := 0
	var pems, fps []string
	seen := map[string]bool{}
	for _, s := range raw {
		total += len(s)
		if total > maxGatewayCAPEM {
			return v.reject(a, BadCASet)
		}
		norm, der, _, reason := ParseCAPEM(s, nowEff)
		if reason != "" {
			v.logf("fleetsig: gateway_ca entry refused: %s", reason)
			return v.reject(a, BadCASet)
		}
		fp := CAFingerprint(der)
		if seen[fp] {
			return v.reject(a, BadCASet)
		}
		seen[fp] = true
		pems = append(pems, norm)
		fps = append(fps, fp)
	}

	h := sha256.Sum256(payload)
	hh := hex.EncodeToString(h[:])
	st := v.st
	if epoch < st.GatewayCA.Epoch {
		return v.reject(a, StaleEpoch)
	}
	if epoch == st.GatewayCA.Epoch {
		if st.GatewayCA.Hash == hh {
			return Result{Accepted: true, Kind: KindGatewayCA, KID: kid,
				GatewayCA: &GatewayCAResult{PEMs: append([]string(nil), st.GatewayCA.Set...), Epoch: epoch, Applied: false}}
		}
		return v.reject(a, StaleEpoch)
	}

	// What this agent trusts now: the CAs in its ca.pem (the caller knows them), which after an accepted frame are that frame's set.
	var current []string
	if v.curCAs != nil {
		current = v.curCAs()
	}
	cur := fpSet(current)
	widens := false
	for _, fp := range fps {
		if !cur[fp] {
			widens = true
		}
	}
	required := 1
	if widens {
		required = 2
		if len(v.rootsOf(st.Trust.Extra, st.Trust.Revoked)) < 2 {
			required = 1
		}
	}
	if nsig < required {
		return v.reject(a, InsufficientSignatures)
	}

	// The new set must keep the agent connected.
	if lr := st.GatewayCA.LastRoot; lr != "" {
		if !seen[lr] {
			return v.reject(a, WouldLoseGateway)
		}
	} else if len(cur) > 0 {
		shared := false
		for _, fp := range fps {
			if cur[fp] {
				shared = true
			}
		}
		if !shared {
			return v.reject(a, WouldLoseGateway)
		}
	}

	ns := st.clone()
	ns.GatewayCA = GatewayCAState{Epoch: epoch, Hash: hh, Set: pems, LastRoot: st.GatewayCA.LastRoot}
	if err := v.store.Save(ns); err != nil {
		v.logf("ERROR fleetsig: cannot persist the gateway CA state: %v", err)
		return v.reject(a, StateUnavailable)
	}
	v.degraded = false
	v.st = ns
	return Result{Accepted: true, Kind: KindGatewayCA, KID: kid, GatewayCA: &GatewayCAResult{PEMs: pems, Epoch: epoch, Applied: true}}
}

// NoteGatewayRoot records the CA that verified the last successful handshake with the gateway (fingerprint, hex). It is what the no-brick
// rule of gateway_ca compares against. A failure to write is logged and never degrades the verifier: the rule then falls back to the older
// value, which only makes a later frame harder to accept, never easier.
func (v *Verifier) NoteGatewayRoot(fp string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if fp == "" || v.st.GatewayCA.LastRoot == fp || v.degraded {
		return
	}
	ns := v.st.clone()
	ns.GatewayCA.LastRoot = fp
	if err := v.store.Save(ns); err != nil {
		v.logf("fleetsig: cannot persist the gateway root: %v", err)
		return
	}
	v.st = ns
}

// GatewayCA reports the epoch of the last accepted gateway_ca frame, its PEMs (what ca.pem must hold) and the last root fingerprint.
func (v *Verifier) GatewayCA() (epoch int64, pems []string, lastRoot string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.st.GatewayCA.Epoch, append([]string(nil), v.st.GatewayCA.Set...), v.st.GatewayCA.LastRoot
}

// gatewayCAFingerprints are the short (16 hex) fingerprints of the CAs in ca.pem, sorted, for command_status.
func (v *Verifier) gatewayCAFingerprints() []string {
	if v.curCAs == nil {
		return nil
	}
	var out []string
	for _, fp := range v.curCAs() {
		if len(fp) >= 16 {
			out = append(out, strings.ToLower(fp[:16]))
		}
	}
	sort.Strings(out)
	if len(out) > maxGatewayCAs {
		out = out[:maxGatewayCAs]
	}
	return out
}
