package main

import (
	"crypto/ecdsa"
	"fmt"
	"strings"
	"time"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

func cmdShow(args []string, e *env) int {
	fs := newFlags("show", e)
	var in, rootsPath string
	fs.StringVar(&in, "in", "", "the trust-update file (frame or partial)")
	fs.StringVar(&rootsPath, "roots", "", "PEM file with the root public keys to check the signatures against (default: the roots compiled into this build)")
	if code, stop := parseFlags(fs, args); stop {
		return code
	}
	if in == "" {
		return usageErr(e, "show needs --in")
	}
	d, err := readDoc("--in", in)
	if err != nil {
		return failErr(e, err)
	}
	var body *trustBody
	var caB *caBody
	if d.kindOf() == fleetsig.KindGatewayCA {
		caB, err = d.caBody()
	} else {
		body, err = d.body()
	}
	if err != nil {
		return failErr(e, fmt.Errorf("--in %s: %v", quoteArg(in), err))
	}
	ks, rootsLabel, err := loadKeySet(rootsPath)
	if err != nil {
		return failErr(e, err)
	}

	w := e.stdout
	kind := "partial document (the primary root has not signed; not yet a frame)"
	if d.frame != nil {
		kind = "finished frame (signed_command)"
	} else if d.primarySigned() {
		kind = "partial document that already has the primary signature"
	}
	if caB != nil {
		fmt.Fprintf(w, "gateway_ca, %s\n", kind)
		fmt.Fprintf(w, "  payload sha256  %s\n", d.payloadSHA256())
		showCA(w, d, caB, rootsLabel)
	} else {
		fmt.Fprintf(w, "trust_update, %s\n", kind)
		fmt.Fprintf(w, "  payload sha256  %s\n", d.payloadSHA256())
		fmt.Fprintf(w, "  epoch           %d\n  issued (iat)    %s\n  why             %q\n", body.Epoch, fmtUnix(body.Iat), body.Why)
		fmt.Fprintf(w, "  primary root    %s\n", d.primaryKid)
		fmt.Fprintf(w, "  revokes         %d key(s)\n", len(body.Args.RevokeKids))
		for _, r := range body.Args.RevokeKids {
			fmt.Fprintf(w, "    revoke %s\n", r)
		}
		fmt.Fprintf(w, "  adds            %d key(s)", len(body.Args.AddKeys))
		if len(body.Args.AddKeys) > 0 {
			fmt.Fprintf(w, " (the complete added set an agent holds after this update)")
		}
		fmt.Fprintln(w)
		for _, a := range body.Args.AddKeys {
			fmt.Fprintf(w, "    add %s\n        role %s, valid from %s, until %s, limited to %s\n", a.Kid, a.Role,
				orDash(a.Nbf, "always"), orDash(a.Naf, "no end"), scopeText(a.Scope))
		}
	}
	fmt.Fprintf(w, "  signatures      %d (checked against %s)\n", len(d.sigs), rootsLabel)
	dg := signingDigest(d.payload)
	for _, s := range d.sigs {
		role := "cosigner"
		if s.KID == d.primaryKid {
			role = "primary "
		}
		state := "not a trusted root: cannot be checked"
		if k := ks.Get(s.KID); k != nil {
			switch {
			case k.Role != fleetsig.RoleRoot:
				state = "key is not a root"
			case func() bool { sig, _ := b64uDecode(s.Sig); return ecdsa.VerifyASN1(k.Pub, dg[:], sig) }():
				state = "valid"
			default:
				state = "INVALID signature"
			}
		}
		fmt.Fprintf(w, "    %s  %s  %s\n", role, s.KID, state)
	}
	fmt.Fprintf(w, "  (show checks signatures only; whether an agent accepts the update is `fleet-trust verify`)\n")
	return exitOK
}

func orDash(n int64, none string) string {
	if n == 0 {
		return none
	}
	return fmt.Sprintf("%s (%d)", time.Unix(n, 0).UTC().Format(time.RFC3339), n)
}

func scopeText(s []string) string {
	if len(s) == 0 {
		return "all kinds"
	}
	return strings.Join(s, ", ")
}
