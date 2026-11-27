package main

import (
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

// explainReason says what a rejection code of the agent means for this tool's users.
func explainReason(r fleetsig.Reason) string {
	switch r {
	case fleetsig.InsufficientSignatures:
		return "An update that adds a key (anything but revocations and short quarantine-only keys) needs two different roots."
	case fleetsig.BadSignature:
		return "A signature does not match the payload and the key it names: the content was changed after signing, or the wrong key signed."
	case fleetsig.UnknownKID:
		return "A signing key is not a root this agent trusts (check --roots; without it the roots compiled into this build are used)."
	case fleetsig.StaleEpoch:
		return "The epoch is not greater than the epoch the agent already applied (an update is never rolled back or repeated with other content)."
	case fleetsig.WouldOrphanRoots:
		return "After this update no valid root would remain."
	case fleetsig.BadPayload:
		return "The payload has a shape the agent does not accept."
	case fleetsig.BadFrame:
		return "The frame has a shape the agent does not accept (members, encoding or size)."
	case fleetsig.KIDMismatch, fleetsig.KindNotAllowedForKey:
		return "The key that signed is not a root."
	case fleetsig.KeyRevoked:
		return "A signing key was revoked by an earlier update."
	case fleetsig.KeyNotYetValid, fleetsig.KeyExpired:
		return "A signing key is outside its validity at the checked time (see --at)."
	case fleetsig.BadCASet:
		return "The set is empty, has more than four entries, repeats a CA, or holds something that is not a valid self-signed CA certificate (RSA >= 2048 or ECDSA P-256/P-384, valid now)."
	case fleetsig.WouldLoseGateway:
		return "The set does not contain the CA through which the agent last reached the gateway (--last-root), or, before its first connection, shares no CA with what it trusts now (--current-ca). Add the new CA first, drop the old one only after the gateway serves the new one."
	case fleetsig.StateUnavailable:
		return "The verification state could not be kept."
	}
	return ""
}

func cmdVerify(args []string, e *env) int {
	fs := newFlags("verify", e)
	var (
		in, rootsPath, atS  string
		currentEpoch        int64
		currentCA, lastRoot string
		after               multiFlag
	)
	fs.StringVar(&in, "in", "", "the finished frame (trust-update.json)")
	fs.StringVar(&rootsPath, "roots", "", "PEM file with the root public keys the agent trusts (default: the roots compiled into this build)")
	fs.Int64Var(&currentEpoch, "current-epoch", 0, "pretend the agent has already applied an update with this epoch (anti-rollback check)")
	fs.StringVar(&currentCA, "current-ca", "", "gateway_ca: PEM file with the CA certificates the agent trusts now (its ca.pem); without it the agent is assumed to trust none")
	fs.StringVar(&lastRoot, "last-root", "", "gateway_ca: SHA-256 (hex) of the CA through which the agent last reached the gateway")
	fs.Var(&after, "after", "an earlier frame the agent has applied first; repeatable, applied in the order given")
	fs.StringVar(&atS, "at", "", "check at this time (unix seconds or RFC 3339); default: now")
	if code, stop := parseFlags(fs, args); stop {
		return code
	}
	if in == "" {
		return usageErr(e, "verify needs --in")
	}
	now := e.now()
	if atS != "" {
		n, err := parseTime(atS)
		if err != nil {
			return usageErr(e, "--at: %v", err)
		}
		now = time.Unix(n, 0)
	}

	ks, rootsLabel, err := loadKeySet(rootsPath)
	if err != nil {
		return failErr(e, err)
	}
	target, err := frameBytes("--in", in)
	if err != nil {
		return failErr(e, err)
	}
	var earlier [][]byte
	var earlierNames []string
	for _, p := range after {
		b, err := frameBytes("--after", p)
		if err != nil {
			return failErr(e, err)
		}
		earlier = append(earlier, b)
		earlierNames = append(earlierNames, p)
	}

	var curFps []string
	if currentCA != "" {
		if err := checkPathArg("--current-ca", currentCA); err != nil {
			return failErr(e, err)
		}
		data, err := readSmallFile(currentCA, maxCAFile*4)
		if err != nil {
			return failErr(e, err)
		}
		rest := data
		for {
			blk, r := pem.Decode(rest)
			if blk == nil {
				break
			}
			rest = r
			if blk.Type == "CERTIFICATE" {
				curFps = append(curFps, fleetsig.CAFingerprint(blk.Bytes))
			}
		}
		if len(curFps) == 0 {
			return failErr(e, fmt.Errorf("--current-ca %s holds no certificate", quoteArg(currentCA)))
		}
	}
	store := &fleetsig.MemStore{}
	if currentEpoch > 0 || lastRoot != "" {
		st := &fleetsig.State{V: 1, AgentID: "fleet-trust", Trust: fleetsig.Trust{Epoch: currentEpoch}}
		st.GatewayCA.LastRoot = strings.ToLower(strings.TrimSpace(lastRoot))
		if err := store.Save(st); err != nil {
			return failErr(e, err)
		}
	}
	v := fleetsig.New(fleetsig.Options{AgentID: "fleet-trust", Mode: "required", Keys: ks, Store: store,
		Now: func() time.Time { return now }, CurrentGatewayCAs: func() []string { return curFps }})
	for i, fb := range earlier {
		if res := v.Process(fb); !res.Accepted {
			return failErr(e, fmt.Errorf("the earlier update %s is not accepted by itself (reason %s); fix the --after chain first. %s",
				quoteArg(earlierNames[i]), res.Reason, explainReason(res.Reason)))
		}
	}

	d, _ := readDoc("--in", in) // already parsed once by frameBytes
	res := v.Process(target)
	w := e.stdout
	if !res.Accepted {
		fmt.Fprintf(w, "REFUSED: an agent that trusts %s would refuse this update.\n  reason: %s\n", rootsLabel, res.Reason)
		if s := explainReason(res.Reason); s != "" {
			fmt.Fprintf(w, "  %s\n", s)
		}
		return exitFail
	}
	isCA := d.kindOf() == fleetsig.KindGatewayCA
	if res.Applied {
		fmt.Fprintf(w, "ACCEPTED: an agent that trusts %s would apply this update.\n", rootsLabel)
	} else {
		fmt.Fprintf(w, "ACCEPTED: an agent that trusts %s has already applied this update (idempotent, nothing new to apply).\n", rootsLabel)
	}
	if isCA {
		cb, _ := d.caBody()
		fmt.Fprintf(w, "  gateway_ca epoch %d, signed by %d root(s): %s\n", cb.Epoch, len(d.sigs), kidList(d.sigs))
		fmt.Fprintf(w, "  the agent trusts exactly %d certificate authority(ies) for the gateway afterwards\n", len(cb.Args.CASet))
	} else {
		body, _ := d.body()
		fmt.Fprintf(w, "  epoch %d, signed by %d root(s): %s\n", body.Epoch, len(d.sigs), kidList(d.sigs))
		fmt.Fprintf(w, "  revokes %d key(s), adds %d key(s)\n", len(body.Args.RevokeKids), len(body.Args.AddKeys))
	}
	if currentEpoch > 0 || len(earlier) > 0 {
		fmt.Fprintf(w, "  checked on top of: epoch %d%s\n", currentEpoch, afterNote(earlierNames))
	}
	fmt.Fprintf(w, "  checked at %s with the agent's own verifier (internal/fleetsig)\n", now.UTC().Format(time.RFC3339))
	return exitOK
}

func afterNote(names []string) string {
	if len(names) == 0 {
		return ""
	}
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = quoteArg(n)
	}
	return ", earlier update(s) " + strings.Join(q, ", ")
}

func kidList(sigs []sigEntry) string {
	var k []string
	for _, s := range sigs {
		k = append(k, s.KID[:16])
	}
	return strings.Join(k, ", ")
}

// frameBytes returns the bytes an agent would receive: a finished frame verbatim, or the frame
// assembled from a partial document that already has its primary signature.
func frameBytes(flagName, path string) ([]byte, error) {
	d, err := readDoc(flagName, path)
	if err != nil {
		return nil, err
	}
	if d.frame != nil {
		return d.frame, nil
	}
	if !d.primarySigned() {
		return nil, fmt.Errorf("%s %s has no signature of its primary root (kid %s) yet; it is not a frame an agent can receive", flagName, quoteArg(path), d.primaryKid)
	}
	b, _, err := d.marshal()
	return b, err
}
