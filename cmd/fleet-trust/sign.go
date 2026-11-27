package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

// confirmChars is how much of the payload hash a person types to confirm a signature at a terminal.
const confirmChars = 12

func cmdSign(args []string, e *env) int {
	fs := newFlags("sign", e)
	var (
		in, out, keyPath, rootsPath, expect string
		force, allowUnknown                 bool
	)
	fs.StringVar(&in, "in", "", "the document to sign (partial or finished frame)")
	fs.StringVar(&out, "out", "", "write here instead of replacing --in")
	fs.BoolVar(&force, "force", false, "replace --out when it exists")
	fs.StringVar(&keyPath, "key", "", "PEM private key FILE of ONE root ('-' reads it from standard input); never an environment variable")
	fs.StringVar(&rootsPath, "roots", "", "PEM file with the trusted root public keys (default: the roots compiled into this build)")
	fs.BoolVar(&allowUnknown, "allow-unknown-root", false, "sign with a key that is not among the trusted roots")
	fs.StringVar(&expect, "expect-sha256", "", "refuse unless the payload has this SHA-256 (the value the author of the update printed). Every signature needs this or, at a terminal, the typed start of the hash")
	if code, stop := parseFlags(fs, args); stop {
		return code
	}
	if in == "" || keyPath == "" {
		return usageErr(e, "sign needs --in and --key")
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
	if expect != "" && !strings.EqualFold(strings.TrimSpace(expect), d.payloadSHA256()) {
		return failErr(e, fmt.Errorf("the payload sha256 is %s, not the --expect-sha256 value; do not sign", d.payloadSHA256()))
	}
	ks, rootsLabel, err := loadKeySet(rootsPath)
	if err != nil {
		return failErr(e, err)
	}
	k, err := readPrivateKey(e, keyPath)
	if err != nil {
		return failErr(e, err)
	}
	if !isRoot(ks, k.KID) && !allowUnknown {
		return failErr(e, fmt.Errorf("the key (kid %s) is not one of the trusted roots (%s); wrong key file? (--allow-unknown-root overrides)", k.KID, rootsLabel))
	}
	if d.hasSig(k.KID) {
		return failErr(e, fmt.Errorf("the document already carries a signature of kid %s", k.KID))
	}
	if len(d.sigs) >= 1+maxCosigs {
		return failErr(e, fmt.Errorf("the document already has %d signatures, the most an agent accepts", len(d.sigs)))
	}

	// what is being signed, printed BEFORE the signature is made so that it is on the screen of
	// the person who decides
	w := e.stdout
	if caB != nil {
		fmt.Fprintf(w, "Signing a gateway_ca frame:\n  epoch          %d\n  issued         %s\n  why            %q\n", caB.Epoch, fmtUnix(caB.Iat), caB.Why)
		printCASet(w, *caB)
	} else {
		fmt.Fprintf(w, "Signing a trust_update:\n  epoch          %d\n  issued         %s\n  why            %q\n", body.Epoch, fmtUnix(body.Iat), body.Why)
		printKeys(w, *body)
	}
	fmt.Fprintf(w, "  payload sha256 %s\n  signing as     kid %s", d.payloadSHA256(), k.KID)
	if k.KID == d.primaryKid {
		fmt.Fprintf(w, " (the primary root)")
	} else {
		fmt.Fprintf(w, " (a cosigner)")
	}
	fmt.Fprintln(w)

	// A signature is a decision. Either the operator names the hash they compared with the one
	// the author of the update printed, or a person at a terminal types its start. With neither
	// (a script, </dev/null, a key on standard input) nothing is signed: a forged payload would
	// otherwise get its signature as easily as the real one.
	if expect == "" {
		if err := confirmAtTerminal(e, d.payloadSHA256(), keyPath == "-"); err != nil {
			return failErr(e, err)
		}
	}

	dg := signingDigest(d.payload)
	sig, err := ecdsa.SignASN1(rand.Reader, k.Priv, dg[:])
	if err != nil {
		return failErr(e, errors.New("the signature could not be made"))
	}
	if !ecdsa.VerifyASN1(&k.Priv.PublicKey, dg[:], sig) {
		return failErr(e, errors.New("the signature made does not verify with the key; nothing written"))
	}
	entry := sigEntry{KID: k.KID, Sig: b64u(sig)}
	if k.KID == d.primaryKid {
		d.sigs = append([]sigEntry{entry}, d.sigs...)
	} else {
		d.sigs = append(d.sigs, entry)
	}
	data, finished, err := d.marshal()
	if err != nil {
		return failErr(e, err)
	}
	target, overwrite := out, force
	if out == "" {
		target, overwrite = in, true
	}
	if err := writeFile(target, data, overwrite); err != nil {
		return failErr(e, err)
	}
	if finished {
		fmt.Fprintf(w, "Wrote the finished frame to %s with %d signature(s).\n", quoteArg(target), len(d.sigs))
	} else {
		fmt.Fprintf(w, "Wrote the partial document to %s with %d signature(s); the primary root (kid %s) has not signed yet.\n", quoteArg(target), len(d.sigs), d.primaryKid)
	}
	fmt.Fprintf(w, "Next: `fleet-trust verify --in %s`.\n", quoteArg(target))
	return exitOK
}

// confirmAtTerminal asks the person at the terminal to type the first characters of the payload
// hash. It returns an error, and nothing is signed, when there is no person to ask or the answer
// is not the start of the hash.
func confirmAtTerminal(e *env, hash string, keyOnStdin bool) error {
	how := "pass --expect-sha256 with the payload sha256 printed by the author of the update (`fleet-trust build`)"
	switch {
	case keyOnStdin:
		return fmt.Errorf("not signed: the key is read from standard input, so there is no way to ask you; %s", how)
	case !e.interactive:
		return fmt.Errorf("not signed: no terminal to confirm at and no --expect-sha256; %s", how)
	}
	fmt.Fprintf(e.stdout, "Compare the payload sha256 above with the one the author of the update gave you over another channel.\n"+
		"To sign, type the first %d characters of the payload sha256 and press Enter (anything else cancels): ", confirmChars)
	line, err := bufio.NewReader(io.LimitReader(e.stdin, 4096)).ReadString('\n')
	fmt.Fprintln(e.stdout)
	if err != nil && line == "" {
		return errors.New("not signed: no answer")
	}
	if !strings.EqualFold(strings.TrimSpace(line), hash[:confirmChars]) {
		return errors.New("not signed: the answer is not the start of the payload sha256")
	}
	return nil
}
