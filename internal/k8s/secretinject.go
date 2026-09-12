package k8s

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
)

// Secret Injection: the k8s_secret.apply and k8s_secret.delete handlers.
//
// The platform asks this agent to put one value under one key of one
// Kubernetes Secret, or to take it away again. The command carries
// identifiers only; the value is fetched, sealed to this command, at the
// moment it is written (material.go, seal.go).
//
// # The ownership contract
//
// Every Secret this agent creates carries:
//
//	labels      app.kubernetes.io/managed-by=sencai-agent
//	            app.kubernetes.io/component=secret-injection
//	annotations sencai.space/agent-id=<this agent's document id>
//	            sencai.space/writer=system:serviceaccount:<ns>:<sa>
//	            sencai.space/injection-keys={"<key>":{"i":"<injection id>","g":<generation>,"v":<value version>}}
//	            sencai.space/managed=<a sentence telling humans not to edit it>
//	type        Opaque
//
// A Secret is "ours" only if BOTH labels are present, the agent-id is
// this agent's, and the writer is this pod's ServiceAccount. Anything else
// is somebody else's Secret and is never modified or deleted. An apply
// refuses. A delete reports that it left the Secret untouched — unless the
// Secret still records THIS injection's key under a different writer or
// agent registration (the ServiceAccount or namespace changed since it was
// written). Then the value this injection put there is almost certainly
// still readable, this agent may not remove it, and the delete FAILS so
// the platform never records it as removed (deleteOwnershipGate).
//
// The check runs on metadata alone (SecretMetadataReader), so a foreign
// Secret's data field is never requested. Its annotations are, and
// kubectl's last-applied annotation can carry a copy of the data — see
// secretmeta.go for what that does and does not keep out of this process.
// Where the chart installs its ValidatingAdmissionPolicy, the API server
// enforces the same ownership rule on every write this ServiceAccount
// makes, independently of this code.
//
// Keys are owned individually: several injections may share one Secret,
// each owning its key, and the injection-keys map is the record of who
// owns what. Data is rebuilt from that map on every write — replace
// semantics. A key a human added by hand is removed on the next write
// (an apply or a key removal), and when the last managed key is revoked
// the whole Secret is deleted, hand-added keys included. The managed
// annotation (managedNotice) says exactly that, and every result that
// removes such keys says how many.
//
// # Idempotency (delivery is at-least-once)
//
//	apply, key absent                     → create/update       applied_created | applied_updated
//	apply, same i/g/v and equal bytes     → no write            already_current
//	apply, stored g > command g           → no fetch, no write  superseded_noop
//	apply, key owned by another injection → refused             refused_owned_by_other_injection
//	delete, Secret absent                 →                     already_absent
//	delete, no entry for the key          →                     already_absent
//	delete, key held by another injection
//	        or a newer generation         → untouched           key_not_owned_left_untouched
//	delete, foreign Secret with no record
//	        of this injection's key       → untouched           not_owned_left_untouched
//	delete, Sencai-labelled Secret that
//	        records this injection's key,
//	        other writer / registration   → untouched, FAILED   refused_not_owned | refused_foreign_agent
//	delete, our key is the only key       → Delete + preconditions  deleted
//	delete, other managed keys remain     → Update              key_removed
//
// Running any command twice leaves the cluster exactly as running it once.
// Nothing is retried locally (see commands.go).
//
// # Result messages
//
// Always "<code>: <text>", code from the backend's allow-list below. The
// text holds names, versions and Kubernetes reasons only. It never holds
// the value, its length or a hash of it. Every text additionally has the
// value (raw and base64) — and, when a write fails, every value of the
// Secret the handler read — and the connection token stripped out before
// it leaves the handler, in case a Kubernetes error, an admission webhook
// or a proxy ever echoes one. That redaction is best-effort: it matches the
// raw bytes and their standard base64 form, not any other encoding.

const (
	commandTypeK8sSecretApply  = "k8s_secret.apply"
	commandTypeK8sSecretDelete = "k8s_secret.delete"

	// secretCommandTimeout bounds one secret command, well inside
	// commandTimeout: a metadata read, one material fetch, at most one
	// full read and one write.
	secretCommandTimeout = 30 * time.Second

	// maxSecretPayloadBytes caps the payload the agent will parse. The
	// backend caps it at 2048; this is the agent's own ceiling.
	maxSecretPayloadBytes = 4096
)

// The Kubernetes ownership contract. Shared with the k8s-agent chart's
// ValidatingAdmissionPolicy and with sencai-backend's documentation — do
// not rename.
const (
	labelManagedBy      = "app.kubernetes.io/managed-by"
	labelComponent      = "app.kubernetes.io/component"
	labelValueManagedBy = "sencai-agent"
	labelValueComponent = "secret-injection"

	annotationAgentID       = "sencai.space/agent-id"
	annotationWriter        = "sencai.space/writer"
	annotationInjectionKeys = "sencai.space/injection-keys"
	annotationManaged       = "sencai.space/managed"
	// managedNotice is the human-facing warning stored on every managed
	// Secret. It must describe what the agent really does: replace
	// semantics drop every unlisted key, and revoking the last managed key
	// deletes the whole Secret. Nothing parses it (the admission policy
	// checks labels, writer and agent-id only), so it may be reworded.
	managedNotice = "Managed by Sencai Secret Injection: only keys listed in sencai.space/injection-keys are kept; any other key is removed on the next write, and the whole Secret is deleted when its last managed key is revoked"

	// annotationLastApplied is kubectl's client-side-apply record. It can
	// hold a full copy of a Secret's data in plaintext, so it is removed
	// whenever this agent rewrites a Secret.
	annotationLastApplied = "kubectl.kubernetes.io/last-applied-configuration"

	secretFieldManager = "sencai-agent"
)

// Result codes. The backend keeps the same allow-list; an unknown code is
// stored as "unknown", so a new code here needs a backend change first.
const (
	codeAppliedCreated           = "applied_created"
	codeAppliedUpdated           = "applied_updated"
	codeAlreadyCurrent           = "already_current"
	codeSupersededNoop           = "superseded_noop"
	codeDeleted                  = "deleted"
	codeKeyRemoved               = "key_removed"
	codeAlreadyAbsent            = "already_absent"
	codeNotOwnedLeftUntouched    = "not_owned_left_untouched"
	codeKeyNotOwnedLeftUntouched = "key_not_owned_left_untouched"

	codeRefusedDisabled              = "refused_disabled"
	codeRefusedNamespaceNotAllowed   = "refused_namespace_not_allowed"
	codeRefusedProtectedNamespace    = "refused_protected_namespace"
	codeRefusedInvalidPayload        = "refused_invalid_payload"
	codeRefusedNotOwned              = "refused_not_owned"
	codeRefusedForeignAgent          = "refused_foreign_agent"
	codeRefusedOwnedByOtherInjection = "refused_owned_by_other_injection"
	codeRefusedCorruptOwnership      = "refused_corrupt_ownership"
	codeRefusedTerminating           = "refused_terminating"
	codeRefusedInsecureTransport     = "refused_insecure_transport"
	codeMaterialRefused              = "material_refused"
	codeMaterialError                = "material_error"
	codeKubeConflict                 = "kube_conflict"
	codeKubeForbidden                = "kube_forbidden"
	codeKubeTooLarge                 = "kube_too_large"
	codeKubeNamespaceMissing         = "kube_namespace_missing"
	codeKubeError                    = "kube_error"
	codeTimeout                      = "timeout"
)

// secretOutcome is what a secret handler decided, before rendering.
type secretOutcome struct {
	code   string
	text   string
	failed bool
}

func succeeded(code, format string, args ...any) secretOutcome {
	return secretOutcome{code: code, text: fmt.Sprintf(format, args...)}
}

func refused(code, format string, args ...any) secretOutcome {
	return secretOutcome{code: code, text: fmt.Sprintf(format, args...), failed: true}
}

// render produces the "<code>: <text>" result message. The connection
// token is stripped and the text is flattened to one line and truncated
// (sanitizeErrorBody), because this string is both logged and stored by
// the backend.
func (o secretOutcome) render(connectionToken string) string {
	text := sanitizeErrorBody(flattenControlChars(o.text), connectionToken)
	if text == "" {
		text = "(no detail)"
	}
	return o.code + ": " + text
}

// flattenControlChars turns every control character (newlines included)
// into a space: the backend parses "^code: (.*)$" and a log line should
// stay one line.
func flattenControlChars(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
}

// redactSecretBytes removes every occurrence of each secret from text.
// Works on bytes so the value is never turned into an immutable Go string
// (which could not be zeroed afterwards).
//
// The longest secret is replaced first: one value can be a substring of
// another value (or of another value's base64 form), and replacing the
// shorter one first would break the longer match and leave the rest of it
// in the text. Very short values over-redact ordinary words; that is the
// accepted price.
func redactSecretBytes(text string, secrets ...[]byte) string {
	if text == "" {
		return text
	}
	ordered := make([][]byte, 0, len(secrets))
	for _, s := range secrets {
		if len(s) > 0 {
			ordered = append(ordered, s)
		}
	}
	slices.SortStableFunc(ordered, func(a, b []byte) int { return len(b) - len(a) })
	b := []byte(text)
	for _, s := range ordered {
		b = bytes.ReplaceAll(b, s, []byte("[redacted]"))
	}
	return string(b)
}

// redactSecretValues strips every value in data from text, raw and in
// standard base64 (the form a Secret's data takes in JSON, and therefore
// in a request or object an admission webhook might quote back). The
// base64 copies are zeroed before it returns.
func redactSecretValues(text string, data map[string][]byte) string {
	if text == "" || len(data) == 0 {
		return text
	}
	secrets := make([][]byte, 0, 2*len(data))
	encoded := make([][]byte, 0, len(data))
	defer func() {
		for _, e := range encoded {
			clear(e)
		}
	}()
	for _, v := range data {
		if len(v) == 0 {
			continue
		}
		e := make([]byte, base64.StdEncoding.EncodedLen(len(v)))
		base64.StdEncoding.Encode(e, v)
		encoded = append(encoded, e)
		secrets = append(secrets, v, e)
	}
	return redactSecretBytes(text, secrets...)
}

// zeroSecretData zeroes every value of a Secret this handler holds. It is
// best-effort hygiene, not a guarantee: client-go's request and response
// buffers, and any copy the Go runtime made along the way, are out of
// reach and are never zeroed.
func zeroSecretData(data map[string][]byte) {
	for _, v := range data {
		clear(v)
	}
}

// secretCommand adapts a secret handler to the generic commandHandler: its
// own 30s deadline, rendering, and a recover that never prints the panic
// value (a panic in a function holding a decrypted value is exactly where
// a formatted panic value could carry it).
func secretCommand(fn func(ctx context.Context, d Deps, s commandSession, cmd AgentCommand) secretOutcome) commandHandler {
	return func(ctx context.Context, d Deps, s commandSession, cmd AgentCommand) (msg string, err error) {
		ctx, cancel := context.WithTimeout(ctx, secretCommandTimeout)
		defer cancel()
		defer func() {
			if rec := recover(); rec != nil {
				if d.Logger != nil {
					d.Logger.Printf("PANIC in %s handler for command %s (%T); the panic value is not printed", cmd.Type, cmd.ID, rec)
				}
				o := refused(codeKubeError, "internal error in the agent's secret handler; see the agent log")
				msg, err = "", errors.New(o.render(s.ConnectionToken))
			}
		}()

		o := fn(ctx, d, s, cmd)
		rendered := o.render(s.ConnectionToken)
		if o.failed {
			return "", errors.New(rendered)
		}
		return rendered, nil
	}
}

// --- payloads ---------------------------------------------------------------

// k8sSecretApplyPayload is the k8s_secret.apply payload, exactly.
type k8sSecretApplyPayload struct {
	V                 int    `json:"v"`
	SecretInjectionID string `json:"secret_injection_id"`
	Namespace         string `json:"namespace"`
	SecretName        string `json:"secret_name"`
	Key               string `json:"key"`
	ValueVersion      uint64 `json:"value_version"`
	Generation        uint64 `json:"generation"`
}

// k8sSecretDeletePayload is the k8s_secret.delete payload: the apply
// payload without value_version (which is therefore an unknown field here).
type k8sSecretDeletePayload struct {
	V                 int    `json:"v"`
	SecretInjectionID string `json:"secret_injection_id"`
	Namespace         string `json:"namespace"`
	SecretName        string `json:"secret_name"`
	Key               string `json:"key"`
	Generation        uint64 `json:"generation"`
}

// secretTarget is the part both payloads share.
type secretTarget struct {
	InjectionID string
	Namespace   string
	SecretName  string
	Key         string
	Generation  uint64
}

func (t secretTarget) String() string { return t.Namespace + "/" + t.SecretName }

var injectionIDPattern = regexp.MustCompile(`^[a-z0-9]{24,32}$`)

// helmReleaseSecretPrefix names Helm's own release records. Overwriting
// one corrupts a release, so no injection may target that prefix.
const helmReleaseSecretPrefix = "sh.helm.release.v1."

// decodeSecretPayload decodes strictly: unknown fields, trailing data, an
// empty payload and an oversized one are all refusals. The backend applies
// the same rules; the agent does not rely on that.
func decodeSecretPayload(raw json.RawMessage, into any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("the command carries no payload")
	}
	if len(raw) > maxSecretPayloadBytes {
		return fmt.Errorf("the payload is %d bytes, more than the %d this agent accepts", len(raw), maxSecretPayloadBytes)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("the payload does not match the contract: %v", err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("the payload has data after the JSON object")
	}
	return nil
}

// validateSecretTarget applies the same rules the backend API applies at
// create time.
func validateSecretTarget(v int, t secretTarget) error {
	if v != 1 {
		return fmt.Errorf("payload version v=%d is not supported (this agent speaks v=1)", v)
	}
	if !injectionIDPattern.MatchString(t.InjectionID) {
		return errors.New("secret_injection_id is not a 24-32 character lowercase alphanumeric id")
	}
	if errs := validation.IsDNS1123Label(t.Namespace); len(errs) > 0 {
		return fmt.Errorf("namespace %q is not a valid namespace name: %s", truncateText(t.Namespace, 80), errs[0])
	}
	if errs := validation.IsDNS1123Subdomain(t.SecretName); len(errs) > 0 {
		return fmt.Errorf("secret_name %q is not a valid Secret name: %s", truncateText(t.SecretName, 80), errs[0])
	}
	if strings.HasPrefix(t.SecretName, helmReleaseSecretPrefix) {
		return fmt.Errorf("secret_name %q is reserved for Helm release records", truncateText(t.SecretName, 80))
	}
	if errs := validation.IsConfigMapKey(t.Key); len(errs) > 0 {
		return fmt.Errorf("key %q is not a valid Secret key: %s", truncateText(t.Key, 80), errs[0])
	}
	if t.Generation == 0 {
		return errors.New("generation must be at least 1")
	}
	return nil
}

// --- local gates -------------------------------------------------------------

// gate applies the agent's own scope rules. It returns nil when the command
// may proceed. These hold whatever the backend asks: nothing is read,
// fetched or written when a gate refuses.
func (s *secretInjectionState) gate(ns string, forDelete bool) *secretOutcome {
	suffix := ""
	if forDelete {
		suffix = "; the Secret, if it exists, was left in place and may need to be removed by hand"
	}
	if !s.enabled() {
		reason := "secret injection is disabled on this agent (SENCAI_SECRET_INJECTION_ENABLED)"
		if s != nil {
			s.mu.Lock()
			if ce := s.configErrorLocked(); ce != "" {
				reason += ": " + ce
			}
			s.mu.Unlock()
		}
		o := refused(codeRefusedDisabled, "%s%s", reason, suffix)
		return &o
	}
	if isProtectedNamespace(ns, s.ownNamespace) {
		o := refused(codeRefusedProtectedNamespace,
			"namespace %s is protected (kube-* or the agent's own namespace) and never receives injected Secrets%s", ns, suffix)
		return &o
	}
	if !s.allowed[ns] {
		o := refused(codeRefusedNamespaceNotAllowed,
			"namespace %s is not in this agent's SENCAI_SECRET_INJECTION_NAMESPACES (%s)%s", ns, strings.Join(s.cfg.Namespaces, ","), suffix)
		return &o
	}
	return nil
}

// --- ownership ----------------------------------------------------------------

type ownershipVerdict int

const (
	ownedByThisAgent ownershipVerdict = iota
	notSencaiOwned
	ownedByOtherAgent
)

// classifySecretOwnership decides, from metadata alone, whose Secret this
// is. It never names the other owner: in a cluster shared by two
// organisations' agents that would leak one tenant's identifiers into the
// other's result messages.
func classifySecretOwnership(meta *metav1.ObjectMeta, agentID, writer string) (ownershipVerdict, string) {
	if meta.Labels[labelManagedBy] != labelValueManagedBy || meta.Labels[labelComponent] != labelValueComponent {
		return notSencaiOwned, "it does not carry the Sencai secret-injection labels"
	}
	owner := meta.Annotations[annotationAgentID]
	if owner == "" {
		return notSencaiOwned, "it has no sencai.space/agent-id annotation"
	}
	if owner != agentID {
		return ownedByOtherAgent, "it is managed by a different Sencai agent registration"
	}
	if writer == "" || meta.Annotations[annotationWriter] != writer {
		return notSencaiOwned, "it was written by a different Kubernetes identity"
	}
	return ownedByThisAgent, ""
}

// keyOwnership is one entry of the injection-keys annotation.
type keyOwnership struct {
	I string `json:"i"`
	G uint64 `json:"g"`
	V uint64 `json:"v"`
}

// parseInjectionKeys parses the per-key ownership map of an owned Secret.
// A missing, unparseable or malformed map is an error: the agent refuses
// to guess who owns which key.
func parseInjectionKeys(raw string) (map[string]keyOwnership, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("the sencai.space/injection-keys annotation is missing")
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var m map[string]keyOwnership
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, errors.New("the sencai.space/injection-keys annotation is not a valid ownership map")
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("the sencai.space/injection-keys annotation has data after the ownership map")
	}
	for k, e := range m {
		if len(validation.IsConfigMapKey(k)) > 0 || !injectionIDPattern.MatchString(e.I) || e.G == 0 {
			return nil, errors.New("the sencai.space/injection-keys annotation has a malformed entry")
		}
	}
	return m, nil
}

func encodeInjectionKeys(m map[string]keyOwnership) string {
	b, _ := json.Marshal(m) // map[string]struct of strings/uints cannot fail
	return string(b)
}

func managedSecretLabels() map[string]string {
	return map[string]string{
		labelManagedBy: labelValueManagedBy,
		labelComponent: labelValueComponent,
	}
}

func managedSecretAnnotations(agentID, writer string, keys map[string]keyOwnership) map[string]string {
	return map[string]string{
		annotationAgentID:       agentID,
		annotationWriter:        writer,
		annotationInjectionKeys: encodeInjectionKeys(keys),
		annotationManaged:       managedNotice,
	}
}

// applyOwnershipGate checks an existing Secret before an apply. It returns
// a terminal outcome (a refusal, or superseded_noop) or nil to proceed.
func applyOwnershipGate(meta *metav1.ObjectMeta, agentID, writer string, t secretTarget) *secretOutcome {
	if meta.DeletionTimestamp != nil {
		o := refused(codeRefusedTerminating, "Secret %s is being deleted; deliver again once it is gone", t)
		return &o
	}
	switch verdict, why := classifySecretOwnership(meta, agentID, writer); verdict {
	case notSencaiOwned:
		o := refused(codeRefusedNotOwned, "Secret %s already exists and is not managed by this agent (%s); it was left untouched", t, why)
		return &o
	case ownedByOtherAgent:
		o := refused(codeRefusedForeignAgent, "Secret %s is managed by a different Sencai agent registration; it was left untouched", t)
		return &o
	}
	keys, err := parseInjectionKeys(meta.Annotations[annotationInjectionKeys])
	if err != nil {
		o := refused(codeRefusedCorruptOwnership, "Secret %s: %v; refusing to guess who owns which key", t, err)
		return &o
	}
	if e, ok := keys[t.Key]; ok {
		if e.I != t.InjectionID {
			o := refused(codeRefusedOwnedByOtherInjection, "key %s in Secret %s belongs to another Sencai injection; it was left untouched", t.Key, t)
			return &o
		}
		if e.G > t.Generation {
			o := succeeded(codeSupersededNoop, "key %s in Secret %s already holds generation %d, newer than this command's %d; nothing to do",
				t.Key, t, e.G, t.Generation)
			return &o
		}
	}
	return nil
}

// --- apply --------------------------------------------------------------------

func handleK8sSecretApply(ctx context.Context, d Deps, s commandSession, cmd AgentCommand) secretOutcome {
	var p k8sSecretApplyPayload
	if err := decodeSecretPayload(cmd.Payload, &p); err != nil {
		return refused(codeRefusedInvalidPayload, "%v", err)
	}
	t := secretTarget{InjectionID: p.SecretInjectionID, Namespace: p.Namespace, SecretName: p.SecretName, Key: p.Key, Generation: p.Generation}
	if err := validateSecretTarget(p.V, t); err != nil {
		return refused(codeRefusedInvalidPayload, "%v", err)
	}
	if p.ValueVersion == 0 {
		return refused(codeRefusedInvalidPayload, "value_version must be at least 1")
	}
	if o := d.secretInjection.gate(t.Namespace, false); o != nil {
		return *o
	}
	if d.SecretMetadata == nil || d.Clientset == nil {
		return refused(codeKubeError, "this agent has no Kubernetes metadata client, so it cannot check Secret ownership safely")
	}
	writer := d.secretInjection.writerIdentity()

	// Step 1: metadata only. A Secret that is not ours is refused before
	// its data — or the value — is ever read.
	meta, err := d.SecretMetadata.GetSecretMetadata(ctx, t.Namespace, t.SecretName)
	exists := true
	switch {
	case apierrors.IsNotFound(err):
		exists = false
	case err != nil:
		return kubeFailure(ctx, err, "read the metadata of", t)
	}
	if exists {
		if o := applyOwnershipGate(meta, s.AgentID, writer, t); o != nil {
			return *o
		}
	}

	// Step 2: the value, sealed to a key generated for this command.
	value, o := fetchSecretValue(ctx, d, s, cmd, p.ValueVersion, t)
	if o != nil {
		return *o
	}
	defer clear(value)
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(value)))
	base64.StdEncoding.Encode(encoded, value)
	defer clear(encoded)

	// Step 3: write.
	var out secretOutcome
	if exists {
		out = updateOwnedSecret(ctx, d, s, writer, t, p.ValueVersion, value)
	} else {
		out = createManagedSecret(ctx, d, s, writer, t, p.ValueVersion, value)
	}
	out.text = redactSecretBytes(out.text, value, encoded)
	return out
}

// fetchSecretValue fetches and opens the value for one apply command. The
// returned slice is the caller's to zero.
func fetchSecretValue(ctx context.Context, d Deps, s commandSession, cmd AgentCommand, valueVersion uint64, t secretTarget) ([]byte, *secretOutcome) {
	fail := func(code, format string, args ...any) ([]byte, *secretOutcome) {
		o := refused(code, format, args...)
		return nil, &o
	}
	if d.Backend == nil {
		return fail(codeMaterialError, "this agent has no backend client")
	}
	if !materialTransportAllowed(d.Backend.baseURL) {
		return fail(codeRefusedInsecureTransport, "SENCAI_API_URL is plain http:// to a host outside the cluster; secret values are fetched only over https:// or from an in-cluster *.svc address")
	}
	aad, err := materialAAD(s.AgentID, cmd.ID, t.InjectionID, t.Namespace, t.SecretName, t.Key, valueVersion, t.Generation)
	if err != nil {
		return fail(codeRefusedInvalidPayload, "%v", err)
	}
	recipient, err := newMaterialRecipient()
	if err != nil {
		return fail(codeMaterialError, "could not generate the per-command key pair")
	}

	sealed, err := d.Backend.FetchSecretMaterial(ctx, s.AgentID, s.ConnectionToken, cmd.ID, recipient.PublicKey().Bytes())
	if err != nil {
		var merr *materialError
		switch {
		case errors.Is(err, errInsecureMaterialTransport):
			return fail(codeRefusedInsecureTransport, "%v", err)
		case errors.As(err, &merr) && merr.refused():
			return fail(codeMaterialRefused, "the backend declined to release the value: %v", err)
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			// Only a deadline is a timeout. A cancelled context means the
			// agent is shutting down; runCommands leaves such a command
			// unreported so the backend redelivers it.
			return fail(codeTimeout, "timed out fetching the value: %v", err)
		default:
			return fail(codeMaterialError, "could not fetch the value: %v", err)
		}
	}
	if sealed.Alg != materialAlgorithm {
		return fail(codeMaterialError, "the backend used sealing algorithm %q; this agent only accepts %s", truncateText(sealed.Alg, 64), materialAlgorithm)
	}
	if sealed.ValueVersion != valueVersion {
		return fail(codeMaterialError, "the backend released value version %d, but this command pins version %d", sealed.ValueVersion, valueVersion)
	}
	epk, err1 := decodeB64URL(sealed.EPK)
	nonce, err2 := decodeB64URL(sealed.Nonce)
	ct, err3 := decodeB64URL(sealed.CT)
	if err1 != nil || err2 != nil || err3 != nil {
		return fail(codeMaterialError, "the sealed material is not valid base64url")
	}
	value, err := openMaterial(recipient, epk, nonce, ct, aad)
	if err != nil {
		return fail(codeMaterialError, "%v", err)
	}
	return value, nil
}

// createManagedSecret writes a brand-new Secret carrying the ownership
// contract.
func createManagedSecret(ctx context.Context, d Deps, s commandSession, writer string, t secretTarget, valueVersion uint64, value []byte) secretOutcome {
	keys := map[string]keyOwnership{t.Key: {I: t.InjectionID, G: t.Generation, V: valueVersion}}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        t.SecretName,
			Namespace:   t.Namespace,
			Labels:      managedSecretLabels(),
			Annotations: managedSecretAnnotations(s.AgentID, writer, keys),
		},
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{t.Key: value},
	}
	ret, err := d.Clientset.CoreV1().Secrets(t.Namespace).Create(ctx, secret, metav1.CreateOptions{FieldManager: secretFieldManager})
	// The API server answers with the whole object, value included. Zero
	// that copy; ours (secret.Data aliases value) is the caller's to zero,
	// and must stay intact until the caller has redacted the result text.
	if ret != nil && ret != secret {
		zeroSecretData(ret.Data)
	}
	if err != nil {
		if apierrors.IsAlreadyExists(err) {
			return refused(codeKubeConflict, "Secret %s appeared while this command ran; it was not modified — deliver again", t)
		}
		return kubeFailure(ctx, err, "create", t)
	}
	return succeeded(codeAppliedCreated, "created Secret %s with key %s (value version %d, generation %d)", t, t.Key, valueVersion, t.Generation)
}

// updateOwnedSecret rewrites a Secret this agent owns. Only now is the
// full object read — ownership was established from metadata first — and
// ownership is checked again on exactly the object being written back,
// since time passed while the value was fetched. The update is conditioned
// on that object's resourceVersion, so a concurrent change fails as a
// conflict instead of being overwritten.
//
// A failed write's text is redacted of every value this Secret held when
// it was read (other injections' keys, hand-added keys): an admission
// webhook that quotes the request or the old object back would otherwise
// carry them into the result, which is logged and stored by the backend.
// The caller redacts this command's own value.
func updateOwnedSecret(ctx context.Context, d Deps, s commandSession, writer string, t secretTarget, valueVersion uint64, value []byte) (out secretOutcome) {
	client := d.Clientset.CoreV1().Secrets(t.Namespace)
	cur, err := client.Get(ctx, t.SecretName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return refused(codeKubeConflict, "Secret %s disappeared while this command ran; deliver again", t)
		}
		return kubeFailure(ctx, err, "read", t)
	}
	original := cur.Data
	defer func() {
		// Redact first, while original still holds the values; then zero.
		if out.failed {
			out.text = redactSecretValues(out.text, original)
		}
		zeroSecretData(original)
	}()

	if o := applyOwnershipGate(&cur.ObjectMeta, s.AgentID, writer, t); o != nil {
		return *o
	}
	if cur.Type != corev1.SecretTypeOpaque {
		return refused(codeRefusedCorruptOwnership, "Secret %s carries the Sencai labels but has type %q, not Opaque; refusing to modify it", t, cur.Type)
	}
	keys, err := parseInjectionKeys(cur.Annotations[annotationInjectionKeys])
	if err != nil {
		return refused(codeRefusedCorruptOwnership, "Secret %s: %v; refusing to guess who owns which key", t, err)
	}

	want := keyOwnership{I: t.InjectionID, G: t.Generation, V: valueVersion}
	if e, ok := keys[t.Key]; ok && e == want && subtle.ConstantTimeCompare(original[t.Key], value) == 1 {
		return succeeded(codeAlreadyCurrent, "key %s in Secret %s already holds value version %d (generation %d); nothing written",
			t.Key, t, valueVersion, t.Generation)
	}

	// Replace semantics: the new data is exactly the keys the ownership map
	// lists (still present) plus ours. Anything else is dropped.
	newData := make(map[string][]byte, len(keys)+1)
	newKeys := make(map[string]keyOwnership, len(keys)+1)
	for k, e := range keys {
		if k == t.Key {
			continue
		}
		if v, ok := original[k]; ok {
			newData[k] = v
			newKeys[k] = e
		}
	}
	dropped := 0
	for k := range original {
		if _, listed := keys[k]; !listed && k != t.Key {
			dropped++
		}
	}
	newData[t.Key] = value
	newKeys[t.Key] = want

	cur.Data = newData
	cur.StringData = nil
	if cur.Labels == nil {
		cur.Labels = map[string]string{}
	}
	for k, v := range managedSecretLabels() {
		cur.Labels[k] = v
	}
	if cur.Annotations == nil {
		cur.Annotations = map[string]string{}
	}
	delete(cur.Annotations, annotationLastApplied)
	for k, v := range managedSecretAnnotations(s.AgentID, writer, newKeys) {
		cur.Annotations[k] = v
	}

	ret, err := client.Update(ctx, cur, metav1.UpdateOptions{FieldManager: secretFieldManager})
	if ret != nil && ret != cur {
		zeroSecretData(ret.Data) // the API server's copy of every value, ours included
	}
	if err != nil {
		return kubeFailure(ctx, err, "update", t)
	}
	text := fmt.Sprintf("updated key %s in Secret %s (value version %d, generation %d; %d other managed key(s) kept",
		t.Key, t, valueVersion, t.Generation, len(newKeys)-1)
	if dropped > 0 {
		text += fmt.Sprintf("; %d unmanaged key(s) removed", dropped)
	}
	return succeeded(codeAppliedUpdated, "%s)", text)
}

// --- delete -------------------------------------------------------------------

func handleK8sSecretDelete(ctx context.Context, d Deps, s commandSession, cmd AgentCommand) secretOutcome {
	var p k8sSecretDeletePayload
	if err := decodeSecretPayload(cmd.Payload, &p); err != nil {
		return refused(codeRefusedInvalidPayload, "%v", err)
	}
	t := secretTarget{InjectionID: p.SecretInjectionID, Namespace: p.Namespace, SecretName: p.SecretName, Key: p.Key, Generation: p.Generation}
	if err := validateSecretTarget(p.V, t); err != nil {
		return refused(codeRefusedInvalidPayload, "%v", err)
	}
	if o := d.secretInjection.gate(t.Namespace, true); o != nil {
		return *o
	}
	if d.SecretMetadata == nil || d.Clientset == nil {
		return refused(codeKubeError, "this agent has no Kubernetes metadata client, so it cannot check Secret ownership safely")
	}
	writer := d.secretInjection.writerIdentity()

	// Step 1: metadata only. A Secret that is not ours is never read in
	// full.
	meta, err := d.SecretMetadata.GetSecretMetadata(ctx, t.Namespace, t.SecretName)
	if apierrors.IsNotFound(err) {
		return succeeded(codeAlreadyAbsent, "Secret %s does not exist; nothing to remove", t)
	}
	if err != nil {
		return kubeFailure(ctx, err, "read the metadata of", t)
	}
	if o := deleteOwnershipGate(meta, s.AgentID, writer, t); o != nil {
		return *o
	}
	// Step 2: the Secret is proven ours, so read it in full — even when
	// ours is its only managed key. Metadata cannot show the data keys,
	// and deleting the Secret deletes every key a human added to it; the
	// result has to say so.
	return removeOwnedKey(ctx, d, s, writer, t)
}

// deleteOwnershipGate checks an existing Secret before a delete. Anything
// that is not provably our key is left alone, and reported as a success
// only when that is the truth: the goal of a delete is "this injection's
// value is no longer in the cluster".
//
// A Secret this agent does not own is a success (not_owned_left_untouched)
// unless it still records this injection's key. That happens when the
// Secret carries both Sencai labels and an ownership map naming this
// injection for this key, but a different writer or agent registration
// wrote it — the operator changed serviceAccount.name or the agent's
// namespace, or moved between the flat manifest and the Helm chart, and
// the backend kept the agent's document id across the re-registration.
// The value is then almost certainly still readable, this agent may not
// remove it (where the chart's admission policy is installed, the API
// server would deny the write too), and reporting success would let the
// platform record a credential as removed while it is still there. So it
// fails, with refused_not_owned (another writer) or refused_foreign_agent
// (another registration), whatever the generation recorded.
//
// A Sencai-labelled Secret whose map does not parse, or names another
// injection, stays not_owned_left_untouched: nothing proves the value in
// it is this injection's.
func deleteOwnershipGate(meta *metav1.ObjectMeta, agentID, writer string, t secretTarget) *secretOutcome {
	if verdict, why := classifySecretOwnership(meta, agentID, writer); verdict != ownedByThisAgent {
		if recordsInjectionKey(meta, t) {
			code := codeRefusedNotOwned
			if verdict == ownedByOtherAgent {
				code = codeRefusedForeignAgent
			}
			o := refused(code, "Secret %s still holds key %s for this injection, but %s, so this agent may not remove it "+
				"(the admission policy, where installed, would deny it too); remove the key by hand", t, t.Key, why)
			return &o
		}
		o := succeeded(codeNotOwnedLeftUntouched, "Secret %s exists but is not managed by this agent; it was left untouched", t)
		return &o
	}
	if meta.DeletionTimestamp != nil {
		o := succeeded(codeAlreadyAbsent, "Secret %s is already being deleted", t)
		return &o
	}
	keys, err := parseInjectionKeys(meta.Annotations[annotationInjectionKeys])
	if err != nil {
		o := refused(codeRefusedCorruptOwnership, "Secret %s: %v; refusing to guess which key is ours", t, err)
		return &o
	}
	e, ok := keys[t.Key]
	if !ok {
		o := succeeded(codeAlreadyAbsent, "Secret %s holds no key %s for this injection; nothing to remove", t, t.Key)
		return &o
	}
	if e.I != t.InjectionID || e.G > t.Generation {
		o := succeeded(codeKeyNotOwnedLeftUntouched, "key %s in Secret %s belongs to another injection or a newer generation; it was left untouched", t.Key, t)
		return &o
	}
	return nil
}

// recordsInjectionKey reports whether a Secret carries both Sencai labels
// and an ownership map that parses and names t's injection as the owner of
// t's key, at any generation.
func recordsInjectionKey(meta *metav1.ObjectMeta, t secretTarget) bool {
	if meta.Labels[labelManagedBy] != labelValueManagedBy || meta.Labels[labelComponent] != labelValueComponent {
		return false
	}
	keys, err := parseInjectionKeys(meta.Annotations[annotationInjectionKeys])
	if err != nil {
		return false
	}
	e, ok := keys[t.Key]
	return ok && e.I == t.InjectionID
}

// deleteManagedSecret deletes a Secret whose last managed key is ours,
// conditioned on the UID and resourceVersion of the exact object the
// ownership decision was made on. unmanaged is how many keys no injection
// owns (hand-added) go with it.
func deleteManagedSecret(ctx context.Context, d Deps, t secretTarget, uid types.UID, resourceVersion string, unmanaged int) secretOutcome {
	err := d.Clientset.CoreV1().Secrets(t.Namespace).Delete(ctx, t.SecretName, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &uid, ResourceVersion: &resourceVersion},
	})
	switch {
	case err == nil && unmanaged > 0:
		return succeeded(codeDeleted, "deleted Secret %s (key %s was its only managed key; %d unmanaged key(s) were deleted with it)",
			t, t.Key, unmanaged)
	case err == nil:
		return succeeded(codeDeleted, "deleted Secret %s (key %s was its only managed key)", t, t.Key)
	case apierrors.IsNotFound(err):
		return succeeded(codeAlreadyAbsent, "Secret %s was already gone", t)
	default:
		return kubeFailure(ctx, err, "delete", t)
	}
}

// removeOwnedKey takes our key out of a Secret this agent owns: an Update
// when other managed keys remain, a Delete of the whole Secret when ours
// was the last. Same discipline as updateOwnedSecret: the full object is
// read only after the metadata check, ownership is re-checked on exactly
// that object, and the write carries its resourceVersion (the Delete also
// its UID) as a precondition, so a concurrent change fails as a conflict.
//
// Replace semantics apply here too: keys no injection owns are dropped by
// the Update, or deleted with the Secret, and the result counts them. A
// failed write's text is redacted of every value the Secret held when it
// was read — ours included — for the same reason as in updateOwnedSecret.
func removeOwnedKey(ctx context.Context, d Deps, s commandSession, writer string, t secretTarget) (out secretOutcome) {
	client := d.Clientset.CoreV1().Secrets(t.Namespace)
	cur, err := client.Get(ctx, t.SecretName, metav1.GetOptions{})
	if err != nil {
		if apierrors.IsNotFound(err) {
			return succeeded(codeAlreadyAbsent, "Secret %s was already gone", t)
		}
		return kubeFailure(ctx, err, "read", t)
	}
	original := cur.Data
	defer func() {
		// Redact first, while original still holds the values; then zero.
		if out.failed {
			out.text = redactSecretValues(out.text, original)
		}
		zeroSecretData(original)
	}()

	if o := deleteOwnershipGate(&cur.ObjectMeta, s.AgentID, writer, t); o != nil {
		return *o
	}
	keys, _ := parseInjectionKeys(cur.Annotations[annotationInjectionKeys]) // validated by the gate
	unmanaged := 0
	for k := range original {
		if _, listed := keys[k]; !listed {
			unmanaged++
		}
	}
	delete(keys, t.Key)
	if len(keys) == 0 {
		return deleteManagedSecret(ctx, d, t, cur.UID, cur.ResourceVersion, unmanaged)
	}

	newData := make(map[string][]byte, len(keys))
	for k := range keys {
		if v, ok := original[k]; ok {
			newData[k] = v
		}
	}
	cur.Data = newData
	cur.StringData = nil
	if cur.Annotations == nil {
		cur.Annotations = map[string]string{}
	}
	delete(cur.Annotations, annotationLastApplied)
	cur.Annotations[annotationInjectionKeys] = encodeInjectionKeys(keys)

	ret, err := client.Update(ctx, cur, metav1.UpdateOptions{FieldManager: secretFieldManager})
	if ret != nil && ret != cur {
		zeroSecretData(ret.Data) // the API server's copy of the remaining values
	}
	if err != nil {
		return kubeFailure(ctx, err, "update", t)
	}
	text := fmt.Sprintf("removed key %s from Secret %s (%d other managed key(s) kept", t.Key, t, len(keys))
	if unmanaged > 0 {
		text += fmt.Sprintf("; %d unmanaged key(s) removed", unmanaged)
	}
	return succeeded(codeKeyRemoved, "%s)", text)
}

// --- Kubernetes error mapping ----------------------------------------------------

// kubeFailure maps a Kubernetes API error to a result code. The text keeps
// the API server's message verbatim. The API server itself does not echo
// Secret data, but an admission webhook's denial can quote anything from
// the request, so the callers redact every value they hold from it.
//
// Only a deadline is a timeout. A cancelled context means the agent is
// shutting down; that is not a verdict about the cluster, and runCommands
// leaves such a command unreported so the backend redelivers it.
func kubeFailure(ctx context.Context, err error, verb string, t secretTarget) secretOutcome {
	detail := err.Error()
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) ||
		apierrors.IsTimeout(err) || apierrors.IsServerTimeout(err):
		return refused(codeTimeout, "timed out trying to %s Secret %s: %s", verb, t, detail)
	case apierrors.IsForbidden(err):
		return refused(codeKubeForbidden, "the agent may not %s Secrets in namespace %s — is the secret-injection Role and RoleBinding applied there? (%s)", verb, t.Namespace, detail)
	case apierrors.IsRequestEntityTooLargeError(err) || isTooLongError(err):
		return refused(codeKubeTooLarge, "Secret %s would exceed Kubernetes' size limit (%s)", t, detail)
	case apierrors.IsNotFound(err) && isNamespaceNotFound(err):
		return refused(codeKubeNamespaceMissing, "namespace %s does not exist in this cluster", t.Namespace)
	case apierrors.IsConflict(err) || apierrors.IsAlreadyExists(err):
		return refused(codeKubeConflict, "Secret %s was modified concurrently; nothing was overwritten — deliver again (%s)", t, detail)
	default:
		return refused(codeKubeError, "could not %s Secret %s: %s (%s)", verb, t, apierrors.ReasonForError(err), detail)
	}
}

func apiStatusDetails(err error) *metav1.StatusDetails {
	var status apierrors.APIStatus
	if errors.As(err, &status) {
		return status.Status().Details
	}
	return nil
}

// isNamespaceNotFound tells "the namespace does not exist" (Create into a
// missing namespace) from "the Secret does not exist".
func isNamespaceNotFound(err error) bool {
	d := apiStatusDetails(err)
	return d != nil && d.Kind == "namespaces"
}

// isTooLongError recognises the 422 the API server returns for a Secret
// over its 1 MiB limit.
func isTooLongError(err error) bool {
	if !apierrors.IsInvalid(err) {
		return false
	}
	if d := apiStatusDetails(err); d != nil {
		for _, c := range d.Causes {
			if c.Type == metav1.CauseTypeTooLong {
				return true
			}
		}
	}
	return false
}
