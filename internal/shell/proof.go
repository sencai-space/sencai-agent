package shell

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
)

// The agent proof (AGENT-SHELL-PROTOCOL.md section 6). It is made with the RSA key of the agent's mTLS
// certificate, the same construction and the same PSS parameters as the secret delivery proof
// (internal/secretdelivery/proof.go): RSASSA-PSS, SHA-256, MGF1-SHA-256, salt length 32 (fixed, not
// "auto": a verifier that accepted any salt length would accept a signature made under other rules).
//
//	input  = "sencai-agent-shell-proof-v1" "\n" agentId "\n" sid "\n" decimal(proof_ts) "\n"
//	         lowercase_hex(SHA-256(relay_pub || agent_pub))
//	digest = SHA-256(input)
//	wire   = base64url(signature), no padding
//
// What it defends: a gateway compromised after the agent enrolled cannot answer a session's HELLO in the
// agent's name, so it cannot stand between the relay and the host with a key pair of its own. It does not
// defend against a gateway that generated this key itself (an agent enrolled without a CSR).

// ProofDomain starts the signing input.
const ProofDomain = "sencai-agent-shell-proof-v1"

// ProofSkew is how far from the relay's clock a proof_ts may be, in seconds.
const ProofSkew = 120

const minProofKeyBits = 2048

// ErrProof is every failure to make or check a proof.
var ErrProof = errors.New("shell: invalid agent proof")

var pssOptions = &rsa.PSSOptions{SaltLength: 32, Hash: crypto.SHA256}

// ProofSigningInput builds the exact bytes that are hashed and signed.
func ProofSigningInput(agentID, sid string, proofTS int64, relayPub, agentPub []byte) ([]byte, error) {
	if !reDocID.MatchString(agentID) || !reDocID.MatchString(sid) || proofTS <= 0 || len(relayPub) != PubLen || len(agentPub) != PubLen {
		return nil, ErrProof
	}
	h := sha256.New()
	h.Write(relayPub)
	h.Write(agentPub)
	return []byte(ProofDomain + "\n" + agentID + "\n" + sid + "\n" + strconv.FormatInt(proofTS, 10) + "\n" + hex.EncodeToString(h.Sum(nil))), nil
}

// SignProof signs with an RSA key of at least 2048 bits and returns the raw signature.
func SignProof(signer crypto.Signer, agentID, sid string, proofTS int64, relayPub, agentPub []byte) ([]byte, error) {
	pub, ok := signer.Public().(*rsa.PublicKey)
	if !ok || pub.N == nil || pub.N.BitLen() < minProofKeyBits {
		return nil, ErrProof
	}
	in, err := ProofSigningInput(agentID, sid, proofTS, relayPub, agentPub)
	if err != nil {
		return nil, err
	}
	d := sha256.Sum256(in)
	sig, err := signer.Sign(rand.Reader, d[:], pssOptions)
	if err != nil {
		return nil, ErrProof
	}
	return sig, nil
}

// VerifyProof checks a signature against the public key of the agent's certificate. It refuses a key
// shorter than 2048 bits and any salt length other than 32.
func VerifyProof(pub *rsa.PublicKey, agentID, sid string, proofTS int64, relayPub, agentPub, sig []byte) error {
	if pub == nil || pub.N == nil || pub.N.BitLen() < minProofKeyBits {
		return ErrProof
	}
	in, err := ProofSigningInput(agentID, sid, proofTS, relayPub, agentPub)
	if err != nil {
		return err
	}
	d := sha256.Sum256(in)
	if rsa.VerifyPSS(pub, crypto.SHA256, d[:], sig, pssOptions) != nil {
		return ErrProof
	}
	return nil
}

// ProofTimestampOK reports whether proofTS is within ProofSkew seconds of now (the relay's clock).
func ProofTimestampOK(now, proofTS int64) bool {
	d := proofTS - now
	return d >= -ProofSkew && d <= ProofSkew
}
