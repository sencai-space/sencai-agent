package secretdelivery

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strconv"
)

// Proof of possession (contract §5.6): the agent signs, sencai-backend
// verifies.
//
//	body   = material: the exact recipient_public_key string bytes
//	         result:   status "\n" message
//	         report:   the decoded report JSON bytes
//	input  = "sencai-hsd-proof-v1" "\n" purpose "\n" agentDocId "\n"
//	         (commandDocId | "-") "\n" decimal(proof_ts) "\n" lowercase_hex(SHA-256(body))
//	digest = SHA-256(input)
//	sig    = RSASSA-PSS(agent mTLS private key, SHA-256, MGF1-SHA-256, salt length 32)
//	wire   = base64url(sig), no padding
//
// # What the proof defends, and what it does not
//
// agent-gateway relays the material request, the result and the report on
// the agent's behalf, and it forwards the certificate of the authenticated
// WebSocket. The backend checks that certificate against the fingerprint it
// stored at enrolment and verifies this signature with its public key. A
// gateway (or a leaked gateway service secret) compromised AFTER this agent
// enrolled cannot produce the signature, so it cannot ask for material
// sealed to a recipient key of its own, nor forge a result or a report; it
// can only relay or drop.
//
// It does NOT defend against a gateway compromised WHILE this agent
// enrolled: today agent-gateway generates the agent's RSA key and returns it
// in the /enroll response, so such a gateway can have kept the key and sign
// exactly like this agent. Nothing here, in the logs, or in documentation
// may claim otherwise (contract §0.1).
//
// The salt length is fixed at 32 (PSSSaltLengthEqualsHash). The backend
// verifies with that exact length, not PSSSaltLengthAuto, so a signature
// made with Go's default signing salt (the maximum) would be refused there.

const (
	ProofPurposeMaterial = "material"
	ProofPurposeResult   = "result"
	ProofPurposeReport   = "report"

	proofDomain = "sencai-hsd-proof-v1"

	// ProofNoCommand is the command id field of a report proof, which is
	// not tied to any command.
	ProofNoCommand = "-"

	minProofKeyBits = 2048
)

// proofPSSOptions are the only signing options used for proofs.
var proofPSSOptions = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}

// ErrInvalidProofInput is returned for a purpose, id or timestamp that does
// not fit the signing input.
var ErrInvalidProofInput = errors.New("proof signing input is not valid (purpose, agent id, command id or timestamp)")

// ProofSigningInput builds the exact bytes that are hashed and signed. A
// material or result proof needs a document id as commandID; a report proof
// needs ProofNoCommand. proofTS is Unix seconds and must be positive.
func ProofSigningInput(purpose, agentID, commandID string, proofTS int64, body []byte) ([]byte, error) {
	switch purpose {
	case ProofPurposeMaterial, ProofPurposeResult:
		if !ValidDocumentID(commandID) {
			return nil, ErrInvalidProofInput
		}
	case ProofPurposeReport:
		if commandID != ProofNoCommand {
			return nil, ErrInvalidProofInput
		}
	default:
		return nil, ErrInvalidProofInput
	}
	if !ValidDocumentID(agentID) || proofTS <= 0 {
		return nil, ErrInvalidProofInput
	}
	bodySum := sha256.Sum256(body)
	input := proofDomain + "\n" + purpose + "\n" + agentID + "\n" + commandID + "\n" +
		strconv.FormatInt(proofTS, 10) + "\n" + hex.EncodeToString(bodySum[:])
	return []byte(input), nil
}

// ResultProofBody is the body of a result proof: status "\n" message, the
// message exactly as it is sent.
func ResultProofBody(status, message string) []byte {
	return []byte(status + "\n" + message)
}

// ProofSigner returns the private key of the agent's mTLS certificate as the
// proof signer. The key must be RSA of at least 2048 bits: the backend
// verifies RSA-PSS and refuses shorter keys, and the certificates
// agent-gateway issues are RSA. It accepts what tls.LoadX509KeyPair puts in
// tls.Certificate.PrivateKey.
func ProofSigner(key crypto.PrivateKey) (crypto.Signer, error) {
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok || rsaKey == nil {
		return nil, errors.New("the agent's mTLS private key is not an RSA key, so it cannot sign a secret delivery proof")
	}
	if rsaKey.N == nil || rsaKey.N.BitLen() < minProofKeyBits {
		return nil, errors.New("the agent's mTLS private key is shorter than 2048 bits, so it cannot sign a secret delivery proof")
	}
	return rsaKey, nil
}

// SignProof signs one proof and returns it in wire form (base64url, no
// padding). signer must be an RSA key of at least 2048 bits (ProofSigner).
func SignProof(signer crypto.Signer, purpose, agentID, commandID string, proofTS int64, body []byte) (string, error) {
	if signer == nil {
		return "", errors.New("no proof signer")
	}
	pub, ok := signer.Public().(*rsa.PublicKey)
	if !ok || pub.N == nil || pub.N.BitLen() < minProofKeyBits {
		return "", errors.New("proof signer is not an RSA key of at least 2048 bits")
	}
	input, err := ProofSigningInput(purpose, agentID, commandID, proofTS, body)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(input)
	sig, err := signer.Sign(rand.Reader, digest[:], proofPSSOptions)
	if err != nil {
		return "", errors.New("signing the secret delivery proof failed")
	}
	return base64.RawURLEncoding.EncodeToString(sig), nil
}
