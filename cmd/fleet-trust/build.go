package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

const (
	maxRevokes = 64
	maxAdds    = 16
	maxWhy     = 256
)

// scopeKinds are the command kinds a key added by a trust_update may be limited to. The list
// is the agent's list of command kinds without trust_update; TestScopeNamesAgreeWithTheAgent
// pins it to the agent's own parser (the preflight below runs the agent's code).
var scopeKinds = []string{
	fleetsig.KindExec, fleetsig.KindRunbook, fleetsig.KindPatches, fleetsig.KindQuarantine,
	fleetsig.KindQuarantineRelease, fleetsig.KindUpdate, fleetsig.KindSecretDelivery,
	fleetsig.KindSecretMaterial, fleetsig.KindRevoke, fleetsig.KindCaps, fleetsig.KindProbes, fleetsig.KindScan,
	// the controlled-fix kinds (command_proto 3): a key scoped to them is a dedicated fix key, see fleetsig.dedicatedKeyFor
	fleetsig.KindPatchPreview, fleetsig.KindPatchApply, fleetsig.KindGateCheck,
}

// multiFlag collects a repeatable flag.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// newFlags makes a flag set that prints to stderr and never exits the process.
func newFlags(name string, e *env) *flag.FlagSet {
	fs := flag.NewFlagSet("fleet-trust "+name, flag.ContinueOnError)
	fs.SetOutput(e.stderr)
	return fs
}

// parseFlags returns (exit code, true) when the command must stop now.
func parseFlags(fs *flag.FlagSet, args []string) (int, bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK, true
		}
		return exitUsage, true
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(fs.Output(), "fleet-trust: unexpected argument %s (every value is given with a flag)\n", quoteArg(fs.Arg(0)))
		return exitUsage, true
	}
	return 0, false
}

func usageErr(e *env, format string, a ...any) int {
	fmt.Fprintf(e.stderr, "fleet-trust: "+format+"\n", a...)
	return exitUsage
}

func failErr(e *env, err error) int {
	fmt.Fprintf(e.stderr, "fleet-trust: %v\n", err)
	return exitFail
}

// parseTime reads unix seconds or an RFC 3339 time.
func parseTime(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		if n < 0 {
			return 0, errors.New("a time cannot be negative")
		}
		return n, nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return 0, fmt.Errorf("%s is neither unix seconds nor an RFC 3339 time", quoteArg(s))
	}
	return t.Unix(), nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func cmdBuild(args []string, e *env) int {
	fs := newFlags("build", e)
	var (
		out, primary, rootsPath, carryFrom, why, iatS, revokeFile string
		epoch                                                     int64
		force, allowUnknown, replaceAdded, singleRoot             bool
		revokes, addCmd, addSpec                                  multiFlag
	)
	fs.StringVar(&out, "out", "", "file to write (the partial document)")
	fs.BoolVar(&force, "force", false, "replace --out when it exists")
	fs.StringVar(&primary, "primary-root", "", "PEM public key of the root that makes the primary signature (signs first)")
	fs.StringVar(&rootsPath, "roots", "", "PEM file with the trusted root public keys (default: the roots compiled into this build)")
	fs.BoolVar(&allowUnknown, "allow-unknown-root", false, "accept a primary root that is not among the trusted roots")
	fs.Int64Var(&epoch, "epoch", 0, "epoch of this update; it must be greater than the epoch of the last applied update (>= 1)")
	fs.StringVar(&why, "why", "", "free text of at most 256 characters, signed with the update")
	fs.StringVar(&iatS, "iat", "", "issue time (unix seconds or RFC 3339); default: now")
	fs.Var(&revokes, "revoke", "key id (64 hex) to revoke; repeatable")
	fs.StringVar(&revokeFile, "revoke-file", "", "file with one key id per line to revoke ('#' starts a comment)")
	fs.Var(&addCmd, "add-command-key", "PEM public key to add as a command key without limits (the production key); repeatable")
	fs.Var(&addSpec, "add-key", "add a key with attributes: file=PATH[,role=command|root][,scope=KIND+KIND][,nbf=T][,naf=T]; repeatable")
	fs.StringVar(&carryFrom, "carry-keys-from", "", "earlier trust-update file whose added keys stay (an update REPLACES the added set)")
	fs.BoolVar(&replaceAdded, "replace-added-keys", false, "acknowledge that the keys added by earlier updates are dropped")
	fs.BoolVar(&singleRoot, "i-understand-single-root", false, "allow an update after which fewer than two trusted roots remain; the agent then accepts the next change of trust with ONE signature")
	if code, stop := parseFlags(fs, args); stop {
		return code
	}
	if out == "" || primary == "" {
		return usageErr(e, "build needs --out and --primary-root")
	}
	if epoch < 1 {
		return usageErr(e, "--epoch must be 1 or more")
	}
	if carryFrom != "" && replaceAdded {
		return usageErr(e, "--carry-keys-from and --replace-added-keys exclude each other")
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
		return failErr(e, fmt.Errorf("--primary-root %s (kid %s) is not one of the trusted roots (%s); "+
			"wrong file? (--allow-unknown-root overrides)", quoteArg(primary), pk.KID, rootsLabel))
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

	// revocations
	revSet := map[string]bool{}
	list := append([]string(nil), revokes...)
	if revokeFile != "" {
		if err := checkPathArg("--revoke-file", revokeFile); err != nil {
			return failErr(e, err)
		}
		data, err := readSmallFile(revokeFile, maxKeyFile)
		if err != nil {
			return failErr(e, err)
		}
		for _, line := range strings.Split(string(data), "\n") {
			if i := strings.IndexByte(line, '#'); i >= 0 {
				line = line[:i]
			}
			if line = strings.TrimSpace(line); line != "" {
				list = append(list, line)
			}
		}
	}
	for _, r := range list {
		if !reHex64.MatchString(r) {
			return failErr(e, fmt.Errorf("--revoke %s is not a key id (64 lowercase hex characters)", quoteArg(r)))
		}
		revSet[r] = true
	}
	if len(revSet) > maxRevokes {
		return failErr(e, fmt.Errorf("at most %d keys can be revoked in one update", maxRevokes))
	}

	// additions
	var adds []addKey
	for _, p := range addCmd {
		k, err := readPublicKey("--add-command-key", p)
		if err != nil {
			return failErr(e, err)
		}
		a, err := makeAddKey(k, "command", nil, 0, 0)
		if err != nil {
			return failErr(e, err)
		}
		adds = append(adds, a)
	}
	for _, spec := range addSpec {
		a, err := parseAddSpec(spec)
		if err != nil {
			return failErr(e, err)
		}
		adds = append(adds, a)
	}

	// carry the keys earlier updates added, because the agent REPLACES its added set
	carried := 0
	switch {
	case carryFrom != "":
		prev, err := readDoc("--carry-keys-from", carryFrom)
		if err != nil {
			return failErr(e, err)
		}
		pb, err := prev.body()
		if err != nil {
			return failErr(e, fmt.Errorf("--carry-keys-from %s: %v", quoteArg(carryFrom), err))
		}
		if epoch <= pb.Epoch {
			return failErr(e, fmt.Errorf("--epoch %d does not exceed the epoch %d of --carry-keys-from; an agent refuses it (stale_epoch)", epoch, pb.Epoch))
		}
		have := map[string]bool{}
		for _, a := range adds {
			have[a.Kid] = true
		}
		for _, a := range pb.Args.AddKeys {
			if revSet[a.Kid] || have[a.Kid] {
				continue
			}
			adds = append(adds, a)
			carried++
		}
	case epoch > 1 && !replaceAdded:
		return failErr(e, errors.New("an update REPLACES the keys added by earlier updates. For epoch above 1 say which you mean: "+
			"--carry-keys-from <previous trust-update> keeps them, --replace-added-keys drops them. "+
			"Dropping the production command key by accident would stop every agent from obeying the backend"))
	}

	if len(adds) > maxAdds {
		return failErr(e, fmt.Errorf("an update carries at most %d added keys, this one has %d", maxAdds, len(adds)))
	}
	seen := map[string]bool{}
	for _, a := range adds {
		if seen[a.Kid] {
			return failErr(e, fmt.Errorf("key %s is added twice", a.Kid))
		}
		seen[a.Kid] = true
		if ks.Has(a.Kid) {
			return failErr(e, fmt.Errorf("key %s is already compiled into the agent (%s); a trust_update cannot add it again", a.Kid, rootsLabel))
		}
	}
	sort.Slice(adds, func(i, j int) bool { return adds[i].Kid < adds[j].Kid })

	// at least one root must remain, or the fleet could never be managed again
	left := 0
	for _, r := range ks.Roots() {
		if !revSet[r.KID] {
			left++
		}
	}
	for _, a := range adds {
		if a.Role == "root" && !revSet[a.Kid] {
			left++
		}
	}
	if left == 0 {
		return failErr(e, errors.New("this update would leave no trusted root; an agent refuses it (would_orphan_roots)"))
	}
	// With fewer than two roots the agent needs ONE signature for the next widening change of
	// trust (internal/fleetsig/trust.go: nBefore < 2 -> required = 1): whoever holds the last
	// root alone can add a command key or a root. Sometimes right (a root is lost), never by accident.
	if left < 2 && !singleRoot {
		return failErr(e, fmt.Errorf("after this update %d trusted root remains; an agent then accepts the next change of trust (a new command key, a new root) "+
			"with ONE signature, so the holder of that single root alone controls the fleet. Add a replacement root (--add-key file=PATH,role=root) "+
			"or, if this is what you want, say so with --i-understand-single-root", left))
	}

	revoked := make([]string, 0, len(revSet))
	for r := range revSet {
		revoked = append(revoked, r)
	}
	sort.Strings(revoked)
	body := trustBody{V: 1, Kind: trustKind, Kid: pk.KID, Epoch: epoch, Iat: iat, Why: why,
		Args: trustArgs{RevokeKids: revoked, AddKeys: adds}}
	if err := preflight(body, e.now()); err != nil {
		return failErr(e, err)
	}
	payload, err := marshalBody(body)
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
	fmt.Fprintf(w, "Wrote the partial trust_update to %s (not signed yet).\n", quoteArg(out))
	fmt.Fprintf(w, "  epoch          %d\n  issued         %s\n  primary root   %s (signs first)\n", epoch, fmtUnix(iat), pk.KID)
	printKeys(w, body)
	if left < 2 {
		fmt.Fprintf(w, "  WARNING        after this update %d trusted root remains: the next change of trust needs only ONE signature\n", left)
	}
	if carried > 0 {
		fmt.Fprintf(w, "  (%d of the added keys carried over from %s)\n", carried, quoteArg(carryFrom))
	}
	fmt.Fprintf(w, "  payload sha256 %s\n", d.payloadSHA256())
	fmt.Fprintf(w, "\nAfter this update an agent trusts, besides the keys compiled into it, exactly the %d added key(s) above\n", len(adds))
	fmt.Fprintf(w, "(an update replaces the earlier added set; revocations only ever accumulate).\n")
	fmt.Fprintf(w, "\nNext: each root holder runs `fleet-trust sign --in FILE --key ROOT.key --expect-sha256 HASH`, then `fleet-trust verify --in FILE`.\n")
	fmt.Fprintf(w, "HASH is the payload sha256 above; give it to every signer over a channel other than the file. A signature is not made without it.\n")
	return exitOK
}

func fmtUnix(n int64) string {
	if n == 0 {
		return "0"
	}
	return fmt.Sprintf("%s (%d)", time.Unix(n, 0).UTC().Format(time.RFC3339), n)
}

// marshalBody gives the exact payload bytes that get signed. Empty lists are [] not null.
func marshalBody(b trustBody) ([]byte, error) {
	if b.Args.RevokeKids == nil {
		b.Args.RevokeKids = []string{}
	}
	if b.Args.AddKeys == nil {
		b.Args.AddKeys = []addKey{}
	}
	keys := make([]addKey, len(b.Args.AddKeys))
	for i, a := range b.Args.AddKeys {
		if a.Scope == nil {
			a.Scope = []string{}
		}
		keys[i] = a
	}
	b.Args.AddKeys = keys
	return json.Marshal(b)
}

// makeAddKey applies the rules the agent applies to an added key, with messages that say what
// to change. (The preflight afterwards asks the agent's own code, so a rule missing here still
// cannot produce a payload the agent refuses.)
func makeAddKey(k *pubKey, role string, scope []string, nbf, naf int64) (addKey, error) {
	if role != "command" && role != "root" {
		return addKey{}, fmt.Errorf("role %s is not command or root", quoteArg(role))
	}
	known := map[string]bool{}
	for _, s := range scopeKinds {
		known[s] = true
	}
	sc := map[string]bool{}
	for _, s := range scope {
		if !known[s] {
			return addKey{}, fmt.Errorf("scope %s is not a command kind an added key can be limited to (%s)", quoteArg(s), strings.Join(scopeKinds, ", "))
		}
		sc[s] = true
	}
	scope = scope[:0:0]
	for s := range sc {
		scope = append(scope, s)
	}
	sort.Strings(scope)
	switch {
	case role == "root" && len(scope) > 0:
		return addKey{}, errors.New("a root key cannot carry a scope")
	case role == "root" && naf != 0:
		return addKey{}, errors.New("a root key has no end of validity (naf must be 0)")
	case role == "command" && naf != 0 && len(scope) == 0:
		return addKey{}, errors.New("a time-limited command key needs a scope (scope=KIND+KIND)")
	case naf != 0 && naf <= nbf:
		return addKey{}, errors.New("naf (end of validity) must be later than nbf")
	}
	return addKey{Kid: k.KID, Role: role, Pub: base64.StdEncoding.EncodeToString(k.DER), Nbf: nbf, Naf: naf, Scope: scope}, nil
}

// parseAddSpec reads file=PATH[,role=..][,scope=a+b][,nbf=T][,naf=T].
func parseAddSpec(spec string) (addKey, error) {
	var file, role, scopeS, nbfS, nafS string
	role = "command"
	for _, part := range strings.Split(spec, ",") {
		kv := strings.SplitN(part, "=", 2)
		if len(kv) != 2 {
			return addKey{}, fmt.Errorf("--add-key: %s is not name=value", quoteArg(part))
		}
		switch kv[0] {
		case "file":
			file = kv[1]
		case "role":
			role = kv[1]
		case "scope":
			scopeS = kv[1]
		case "nbf":
			nbfS = kv[1]
		case "naf":
			nafS = kv[1]
		default:
			return addKey{}, fmt.Errorf("--add-key: unknown member %s (file, role, scope, nbf, naf)", quoteArg(kv[0]))
		}
	}
	if file == "" {
		return addKey{}, errors.New("--add-key needs file=PATH")
	}
	var nbf, naf int64
	var err error
	if nbfS != "" {
		if nbf, err = parseTime(nbfS); err != nil {
			return addKey{}, fmt.Errorf("--add-key nbf: %v", err)
		}
	}
	if nafS != "" {
		if naf, err = parseTime(nafS); err != nil {
			return addKey{}, fmt.Errorf("--add-key naf: %v", err)
		}
	}
	var scope []string
	if scopeS != "" {
		scope = strings.Split(scopeS, "+")
	}
	k, err := readPublicKey("--add-key file", file)
	if err != nil {
		return addKey{}, err
	}
	return makeAddKey(k, role, scope, nbf, naf)
}

// preflight runs the body through the agent's own verifier with two throwaway roots that sign
// it, so a body the agent would refuse for its CONTENT (shape, limits, rules on added keys) is
// never written. Which real roots sign, and how many, is checked by `verify`, not here.
func preflight(b trustBody, now time.Time) error {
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
	payload, err := marshalBody(b)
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
	v := fleetsig.New(fleetsig.Options{AgentID: "preflight", Mode: "required", Keys: ks, Store: &fleetsig.MemStore{},
		Now: func() time.Time { return now }})
	if res := v.Process(frame); !res.Accepted {
		return fmt.Errorf("the agent would refuse this content (reason %s); nothing was written. %s", res.Reason, explainReason(res.Reason))
	}
	return nil
}

// printKeys lists every key id the update revokes or adds, so that the people who sign can
// compare them with the ids they got from the key's owner (for the Vault key:
// `vault-fleet-signing-setup.sh kids`).
func printKeys(w io.Writer, b trustBody) {
	fmt.Fprintf(w, "  revokes        %d key(s)\n", len(b.Args.RevokeKids))
	for _, r := range b.Args.RevokeKids {
		fmt.Fprintf(w, "    revoke %s\n", r)
	}
	fmt.Fprintf(w, "  adds           %d key(s)\n", len(b.Args.AddKeys))
	for _, a := range b.Args.AddKeys {
		fmt.Fprintf(w, "    add    %s  role %s, valid from %s, until %s, limited to %s\n", a.Kid, a.Role,
			orDash(a.Nbf, "always"), orDash(a.Naf, "no end"), scopeText(a.Scope))
	}
}
