package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

// ca-build: the gateway_ca frame (VULN-61), the COMPLETE set of certificate authorities an agent trusts for the gateway's TLS certificate.
// It is signed by the same offline roots with the same `sign` and checked by the same `verify` as a trust_update; only the payload differs.

type caArgs struct {
	CASet []string `json:"ca_set"`
}

// caBody is the body of a gateway_ca frame.
type caBody struct {
	V     int    `json:"v"`
	Kind  string `json:"kind"`
	Kid   string `json:"kid"`
	Epoch int64  `json:"epoch"`
	Iat   int64  `json:"iat"`
	Why   string `json:"why"`
	Args  caArgs `json:"args"`
}

const maxCAFile = 16 << 10

// kindOf says which kind the payload of the document is, "" when it is not JSON with a kind.
func (d *doc) kindOf() string {
	var h struct {
		Kind string `json:"kind"`
	}
	if json.Unmarshal(d.payload, &h) != nil {
		return ""
	}
	return h.Kind
}

// caBody decodes the payload of a gateway_ca document.
func (d *doc) caBody() (*caBody, error) {
	var b caBody
	if err := json.Unmarshal(d.payload, &b); err != nil {
		return nil, errors.New("the payload is not a gateway_ca body")
	}
	if b.Kind != fleetsig.KindGatewayCA || b.V != 1 {
		return nil, fmt.Errorf("the payload is not a gateway_ca (kind %q)", blockTypeText(b.Kind))
	}
	if b.Kid != d.primaryKid {
		return nil, errors.New("the payload names another primary key than the document does")
	}
	return &b, nil
}

func marshalCABody(b caBody) ([]byte, error) {
	if b.Args.CASet == nil {
		b.Args.CASet = []string{}
	}
	return json.Marshal(b)
}

// describeCA gives the lines that identify a CA certificate so the people who sign can compare them with the CA they expect.
func describeCA(pemText string) (fp, subject, notAfter string) {
	_, der, ok := fleetsig.CertificatePEM(pemText)
	if !ok {
		return "", "(not a certificate)", ""
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return "", "(not a certificate)", ""
	}
	return fleetsig.CAFingerprint(der), c.Subject.String(), c.NotAfter.UTC().Format(time.RFC3339)
}

func printCASet(w io.Writer, b caBody) {
	fmt.Fprintf(w, "  ca_set         %d certificate authority(ies), the COMPLETE set an agent trusts for the gateway after this update\n", len(b.Args.CASet))
	for _, p := range b.Args.CASet {
		fp, subj, na := describeCA(p)
		fmt.Fprintf(w, "    ca sha256 %s\n        subject %s, valid until %s\n", fp, subj, na)
	}
}

func cmdCABuild(args []string, e *env) int {
	fs := newFlags("ca-build", e)
	var (
		out, primary, rootsPath, why, iatS string
		epoch                              int64
		force, allowUnknown                bool
		cas                                multiFlag
	)
	fs.StringVar(&out, "out", "", "file to write (the partial document)")
	fs.BoolVar(&force, "force", false, "replace --out when it exists")
	fs.StringVar(&primary, "primary-root", "", "PEM public key of the root that makes the primary signature (signs first)")
	fs.StringVar(&rootsPath, "roots", "", "PEM file with the trusted root public keys (default: the roots compiled into this build)")
	fs.BoolVar(&allowUnknown, "allow-unknown-root", false, "accept a primary root that is not among the trusted roots")
	fs.Int64Var(&epoch, "epoch", 0, "epoch of this set; it must be greater than the epoch of the last applied gateway_ca frame (>= 1)")
	fs.StringVar(&why, "why", "", "free text of at most 256 characters, signed with the frame")
	fs.StringVar(&iatS, "iat", "", "issue time (unix seconds or RFC 3339); default: now")
	fs.Var(&cas, "ca", "PEM file with ONE CA certificate of the set; repeatable. The set is the COMPLETE list after the update")
	if code, stop := parseFlags(fs, args); stop {
		return code
	}
	if out == "" || primary == "" || len(cas) == 0 {
		return usageErr(e, "ca-build needs --out, --primary-root and at least one --ca")
	}
	if epoch < 1 {
		return usageErr(e, "--epoch must be 1 or more")
	}
	ks, rootsLabel, err := loadKeySet(rootsPath)
	if err != nil {
		return failErr(e, err)
	}
	pk, err := readPublicKey("--primary-root", primary)
	if err != nil {
		return failErr(e, err)
	}
	if !isRoot(ks, pk.KID) && !allowUnknown {
		return failErr(e, fmt.Errorf("--primary-root %s (kid %s) is not one of the trusted roots (%s); wrong file? (--allow-unknown-root overrides)",
			quoteArg(primary), pk.KID, rootsLabel))
	}
	iat := e.now().Unix()
	if iatS != "" {
		if iat, err = parseTime(iatS); err != nil {
			return usageErr(e, "--iat: %v", err)
		}
	}
	if len(why) > maxWhy || hasControl(why) {
		return failErr(e, fmt.Errorf("--why must be at most %d characters without control characters", maxWhy))
	}
	var set []string
	for _, p := range cas {
		if err := checkPathArg("--ca", p); err != nil {
			return failErr(e, err)
		}
		data, err := readSmallFile(p, maxCAFile)
		if err != nil {
			return failErr(e, err)
		}
		norm, _, _, reason := fleetsig.ParseCAPEM(string(data), iat)
		if reason != "" {
			return failErr(e, fmt.Errorf("--ca %s: %s", quoteArg(p), reason))
		}
		set = append(set, norm)
	}
	body := caBody{V: 1, Kind: fleetsig.KindGatewayCA, Kid: pk.KID, Epoch: epoch, Iat: iat, Why: why, Args: caArgs{CASet: set}}
	if err := caPreflight(body, e.now()); err != nil {
		return failErr(e, err)
	}
	payload, err := marshalCABody(body)
	if err != nil {
		return failErr(e, err)
	}
	d := &doc{primaryKid: pk.KID, payload: payload}
	data, _, err := d.marshal()
	if err != nil {
		return failErr(e, err)
	}
	if err := writeFile(out, data, force); err != nil {
		return failErr(e, err)
	}
	w := e.stdout
	fmt.Fprintf(w, "Wrote the partial gateway_ca frame to %s (not signed yet).\n", quoteArg(out))
	fmt.Fprintf(w, "  epoch          %d\n  issued         %s\n  primary root   %s (signs first)\n", epoch, fmtUnix(iat), pk.KID)
	printCASet(w, body)
	fmt.Fprintf(w, "  payload sha256 %s\n", d.payloadSHA256())
	fmt.Fprintf(w, "\nAn agent that applies this trusts EXACTLY these certificate authorities for the gateway (it replaces what it trusted before).\n")
	fmt.Fprintf(w, "A set with a CA the agent does not trust yet needs two different roots; a set that only removes CAs needs one. The agent also refuses a set\n")
	fmt.Fprintf(w, "that does not contain the CA through which it last reached the gateway (would_lose_gateway); `verify --current-ca/--last-root` shows that check.\n")
	fmt.Fprintf(w, "\nNext: each root holder runs `fleet-trust sign --in FILE --key ROOT.key --expect-sha256 HASH`, then `fleet-trust verify --in FILE`.\n")
	return exitOK
}

// caPreflight runs the body through the agent's own verifier with two throwaway roots that sign it, so a body the agent would refuse for its
// CONTENT (shape, an unusable CA) is never written. The agent state-dependent rules (widening, would_lose_gateway) are `verify`'s job.
func caPreflight(b caBody, now time.Time) error {
	var keys []*fleetsig.Key
	var privs []*ecdsa.PrivateKey
	for i := 0; i < 2; i++ {
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return errors.New("cannot generate the throwaway keys of the preflight")
		}
		der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if err != nil {
			return errors.New("cannot encode the throwaway keys of the preflight")
		}
		keys = append(keys, &fleetsig.Key{KID: fleetsig.KIDOf(der), Role: fleetsig.RoleRoot, Pub: &priv.PublicKey})
		privs = append(privs, priv)
	}
	ks, err := fleetsig.NewKeySetFromKeys(keys...)
	if err != nil {
		return err
	}
	b.Kid = keys[0].KID
	payload, err := marshalCABody(b)
	if err != nil {
		return err
	}
	d := &doc{primaryKid: keys[0].KID, payload: payload}
	dg := signingDigest(payload)
	for i, priv := range privs {
		sig, err := ecdsa.SignASN1(rand.Reader, priv, dg[:])
		if err != nil {
			return errors.New("the preflight could not sign")
		}
		d.sigs = append(d.sigs, sigEntry{KID: keys[i].KID, Sig: b64u(sig)})
	}
	frame, _, err := d.marshal()
	if err != nil {
		return err
	}
	var ownFps []string
	for _, p := range b.Args.CASet {
		if _, der, ok := fleetsig.CertificatePEM(p); ok {
			ownFps = append(ownFps, fleetsig.CAFingerprint(der))
		}
	}
	v := fleetsig.New(fleetsig.Options{AgentID: "preflight", Mode: "required", Keys: ks, Store: &fleetsig.MemStore{},
		Now: func() time.Time { return now }, CurrentGatewayCAs: func() []string { return ownFps }})
	if res := v.Process(frame); !res.Accepted {
		return fmt.Errorf("the agent would refuse this content (reason %s); nothing was written. %s", res.Reason, explainReason(res.Reason))
	}
	return nil
}

func showCA(w io.Writer, d *doc, b *caBody, rootsLabel string) {
	fmt.Fprintf(w, "  epoch           %d\n  issued (iat)    %s\n  why             %q\n", b.Epoch, fmtUnix(b.Iat), b.Why)
	fmt.Fprintf(w, "  primary root    %s\n", d.primaryKid)
	printCASet(w, *b)
	_ = strings.TrimSpace
}
