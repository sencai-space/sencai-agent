package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

// partialFormat names the working document that travels between the root holders. It is
// not something an agent understands; the finished product is the frame.
const partialFormat = "sencai-fleet-trust-partial/1"

const (
	maxDocFile     = 256 << 10
	maxCosigs      = 3 // the agent accepts at most three cosignatures, i.e. four roots in all
	frameType      = "signed_command"
	trustKind      = "trust_update"
	maxPayloadSize = 128 << 10
)

var (
	reHex64  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reB64URL = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)
)

// ---- the payload (what the roots sign) -----------------------------------------------

type addKey struct {
	Kid   string   `json:"kid"`
	Role  string   `json:"role"`
	Pub   string   `json:"pub"` // standard base64 of the SubjectPublicKeyInfo DER
	Nbf   int64    `json:"nbf"`
	Naf   int64    `json:"naf"`
	Scope []string `json:"scope"`
}

type trustArgs struct {
	RevokeKids []string `json:"revoke_kids"`
	AddKeys    []addKey `json:"add_keys"`
}

// trustBody is the body of a trust_update. The member order is the order of the agent's
// documentation; the agent checks the signature over the exact bytes, whatever the order.
type trustBody struct {
	V     int       `json:"v"`
	Kind  string    `json:"kind"`
	Kid   string    `json:"kid"` // the key that makes the primary signature
	Epoch int64     `json:"epoch"`
	Iat   int64     `json:"iat"`
	Why   string    `json:"why"`
	Args  trustArgs `json:"args"`
}

// ---- the documents -------------------------------------------------------------------

type sigEntry struct {
	KID string `json:"kid"`
	Sig string `json:"sig"` // unpadded base64url of the ASN.1 DER ECDSA signature
}

type partialDoc struct {
	Format     string     `json:"format"`
	PrimaryKid string     `json:"primary_kid"`
	Payload    string     `json:"payload"`
	Signatures []sigEntry `json:"signatures"`
}

type frameDoc struct {
	Type    string     `json:"type"`
	V       int        `json:"v"`
	Kid     string     `json:"kid"`
	Payload string     `json:"payload"`
	Sig     string     `json:"sig"`
	Cosigs  []sigEntry `json:"cosigs,omitempty"`
}

// doc is either document in one shape.
type doc struct {
	primaryKid string
	payload    []byte
	sigs       []sigEntry // every signature present; the primary one, if present, is first
	frame      []byte     // the verbatim bytes when the file was a finished frame
}

func b64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func b64uDecode(s string) ([]byte, error) {
	if !reB64URL.MatchString(s) {
		return nil, errors.New("not base64url")
	}
	return base64.RawURLEncoding.Strict().DecodeString(s)
}

func strictUnmarshal(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

// readDoc reads a finished frame or a partial document.
func readDoc(flagName, path string) (*doc, error) {
	if err := checkPathArg(flagName, path); err != nil {
		return nil, err
	}
	data, err := readSmallFile(path, maxDocFile)
	if err != nil {
		return nil, err
	}
	data = bytes.TrimSpace(data)
	var probe map[string]json.RawMessage
	if json.Unmarshal(data, &probe) != nil {
		return nil, fmt.Errorf("%s is neither a trust-update frame nor a partial document (not a JSON object)", quoteArg(path))
	}
	d, err := parseDoc(data, probe)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", quoteArg(path), err)
	}
	return d, nil
}

func parseDoc(data []byte, probe map[string]json.RawMessage) (*doc, error) {
	if _, ok := probe["format"]; ok {
		var p partialDoc
		if err := strictUnmarshal(data, &p); err != nil {
			return nil, fmt.Errorf("a malformed partial document: %v", err)
		}
		if p.Format != partialFormat {
			return nil, fmt.Errorf("unknown partial format %q", blockTypeText(p.Format))
		}
		payload, err := checkPayload(p.Payload)
		if err != nil {
			return nil, err
		}
		if !reHex64.MatchString(p.PrimaryKid) {
			return nil, errors.New("primary_kid is not a key id")
		}
		d := &doc{primaryKid: p.PrimaryKid, payload: payload}
		for _, s := range p.Signatures {
			if err := checkSig(s); err != nil {
				return nil, err
			}
			d.sigs = append(d.sigs, s)
		}
		d.sortPrimaryFirst()
		return d, nil
	}
	if _, ok := probe["type"]; ok {
		var f frameDoc
		if err := strictUnmarshal(data, &f); err != nil {
			return nil, fmt.Errorf("a malformed frame: %v", err)
		}
		if f.Type != frameType || f.V != 1 {
			return nil, fmt.Errorf("not a signed_command frame of version 1")
		}
		payload, err := checkPayload(f.Payload)
		if err != nil {
			return nil, err
		}
		if !reHex64.MatchString(f.Kid) {
			return nil, errors.New("kid is not a key id")
		}
		d := &doc{primaryKid: f.Kid, payload: payload, frame: append([]byte(nil), data...)}
		first := sigEntry{KID: f.Kid, Sig: f.Sig}
		if err := checkSig(first); err != nil {
			return nil, err
		}
		d.sigs = append(d.sigs, first)
		for _, s := range f.Cosigs {
			if err := checkSig(s); err != nil {
				return nil, err
			}
			d.sigs = append(d.sigs, s)
		}
		return d, nil
	}
	return nil, errors.New("neither a trust-update frame nor a partial document")
}

func checkPayload(p string) ([]byte, error) {
	b, err := b64uDecode(p)
	if err != nil || len(b) == 0 || len(b) > maxPayloadSize {
		return nil, errors.New("the payload is not valid unpadded base64url (or is empty or too large)")
	}
	return b, nil
}

func checkSig(s sigEntry) error {
	if !reHex64.MatchString(s.KID) {
		return errors.New("a signature names a kid that is not a key id")
	}
	if _, err := b64uDecode(s.Sig); err != nil {
		return errors.New("a signature is not valid unpadded base64url")
	}
	return nil
}

func (d *doc) sortPrimaryFirst() {
	for i, s := range d.sigs {
		if s.KID == d.primaryKid && i > 0 {
			d.sigs[0], d.sigs[i] = d.sigs[i], d.sigs[0]
			return
		}
	}
}

func (d *doc) hasSig(kid string) bool {
	for _, s := range d.sigs {
		if s.KID == kid {
			return true
		}
	}
	return false
}

func (d *doc) primarySigned() bool { return d.hasSig(d.primaryKid) }

// body decodes the payload far enough to show it and to sanity-check what is being signed.
func (d *doc) body() (*trustBody, error) {
	var b trustBody
	if err := json.Unmarshal(d.payload, &b); err != nil {
		return nil, errors.New("the payload is not a trust_update body")
	}
	if b.Kind != trustKind || b.V != 1 {
		return nil, fmt.Errorf("the payload is not a trust_update (kind %q)", blockTypeText(b.Kind))
	}
	if b.Kid != d.primaryKid {
		return nil, errors.New("the payload names another primary key than the document does")
	}
	return &b, nil
}

func (d *doc) payloadSHA256() string {
	h := sha256.Sum256(d.payload)
	return hex.EncodeToString(h[:])
}

// marshal writes the finished frame when the primary root has signed, otherwise the
// partial document.
func (d *doc) marshal() ([]byte, bool, error) {
	if d.primarySigned() {
		f := frameDoc{Type: frameType, V: 1, Kid: d.primaryKid, Payload: b64u(d.payload)}
		for _, s := range d.sigs {
			if s.KID == d.primaryKid {
				f.Sig = s.Sig
			} else {
				f.Cosigs = append(f.Cosigs, s)
			}
		}
		if len(f.Cosigs) > maxCosigs {
			return nil, false, fmt.Errorf("an agent accepts at most %d cosignatures", maxCosigs)
		}
		out, err := json.Marshal(f)
		return append(out, '\n'), true, err
	}
	p := partialDoc{Format: partialFormat, PrimaryKid: d.primaryKid, Payload: b64u(d.payload), Signatures: d.sigs}
	if p.Signatures == nil {
		p.Signatures = []sigEntry{}
	}
	out, err := json.MarshalIndent(p, "", "  ")
	return append(out, '\n'), false, err
}

// signingDigest is what a root signs: the trust domain, then the exact payload bytes.
func signingDigest(payload []byte) [32]byte {
	return sha256.Sum256(append([]byte(fleetsig.DomTrust), payload...))
}

// ---- files ---------------------------------------------------------------------------

// writeFile writes data. Without overwrite an existing file is an error (the file is created
// exclusively); with overwrite the file is replaced through a temporary file and a rename.
func writeFile(path string, data []byte, overwrite bool) error {
	if err := checkPathArg("--out", path); err != nil {
		return err
	}
	if !overwrite {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("%s exists; use --force to replace it", quoteArg(path))
			}
			return fmt.Errorf("cannot write %s: %s", quoteArg(path), errReason(err))
		}
		if _, err := f.Write(data); err != nil {
			f.Close()
			os.Remove(path)
			return fmt.Errorf("cannot write %s: %s", quoteArg(path), errReason(err))
		}
		if err := f.Close(); err != nil {
			return fmt.Errorf("cannot write %s: %s", quoteArg(path), errReason(err))
		}
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".fleet-trust-*")
	if err != nil {
		return fmt.Errorf("cannot write %s: %s", quoteArg(path), errReason(err))
	}
	name := tmp.Name()
	fail := func(err error) error {
		tmp.Close()
		os.Remove(name)
		return fmt.Errorf("cannot write %s: %s", quoteArg(path), errReason(err))
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return fmt.Errorf("cannot write %s: %s", quoteArg(path), errReason(err))
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return fmt.Errorf("cannot write %s: %s", quoteArg(path), errReason(err))
	}
	return nil
}
