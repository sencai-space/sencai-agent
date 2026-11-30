package shell

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"regexp"
	"strconv"
)

// Labels and sizes of the protocol (AGENT-SHELL-PROTOCOL.md sections 4 to 7).
const (
	// HKDFInfoPrefix is followed by agentId + "|" + sid.
	HKDFInfoPrefix = "sencai.agent-shell.v1|"
	// AADPrefix is followed by sid and the outer type byte 0x10.
	AADPrefix = "sencai-shell-v1"
	// TranscriptDomain starts the transcript hash the HELLO_ACK confirms.
	TranscriptDomain = "sencai-shell-transcript-v1"

	KeyLen = 32
	PubLen = 32
	TagLen = 16
	SeqLen = 8

	// Outer frame types (the first byte of every binary WebSocket message).
	FrameHelloAgent byte = 0x01
	FrameGWPeer     byte = 0x02
	FrameGWClose    byte = 0x03
	FrameSealed     byte = 0x10

	// MaxOuterFrame is the largest outer frame a gateway forwards.
	MaxOuterFrame = 32 * 1024
	// MaxDataPayload is the largest DATA payload.
	MaxDataPayload = 16 * 1024
	// MinSealedFrame is the shortest sealed frame: type, sequence and the tag of an empty plaintext.
	MinSealedFrame = 1 + SeqLen + TagLen
	// MaxSeq: a sender that would need a larger sequence ends the session instead (2^40 frames
	// are ~16 EiB of DATA; the bound exists so the nonce arithmetic is provably never exhausted).
	MaxSeq uint64 = 1<<40 - 1
)

// Directions. The value is the first four bytes of the AEAD nonce.
const (
	DirR2A uint32 = 1 // relay (ssh-proxy-service) to agent: the user's input
	DirA2R uint32 = 2 // agent to relay: the terminal output
)

// Errors of the sealed layer. Every one is fatal for the session.
var (
	ErrShortFrame = errors.New("shell: sealed frame is too short")
	ErrBadType    = errors.New("shell: not a sealed frame")
	ErrBadSeq     = errors.New("shell: unexpected sequence number")
	ErrTagFailure = errors.New("shell: authentication failed")
	ErrSeqEnd     = errors.New("shell: sequence space exhausted")
	ErrTooLarge   = errors.New("shell: plaintext is too large")
	ErrBadPub     = errors.New("shell: not a valid X25519 public key")
	ErrBadID      = errors.New("shell: agent id or session id is not a document id")
)

var reDocID = regexp.MustCompile(`^[a-z0-9]{24,32}$`)

// Keys are the two directional AES-256 keys of one session.
type Keys struct {
	R2A [KeyLen]byte
	A2R [KeyLen]byte
}

// GenerateKeyPair makes a fresh ephemeral X25519 key pair. Both sides make one per session.
func GenerateKeyPair() (*ecdh.PrivateKey, error) { return ecdh.X25519().GenerateKey(rand.Reader) }

// SharedSecret computes X25519(own, peerPub). A peer key of the wrong length or one that makes the
// result all-zero (a low-order point) is refused.
func SharedSecret(own *ecdh.PrivateKey, peerPub []byte) ([]byte, error) {
	if len(peerPub) != PubLen {
		return nil, ErrBadPub
	}
	p, err := ecdh.X25519().NewPublicKey(peerPub)
	if err != nil {
		return nil, ErrBadPub
	}
	z, err := own.ECDH(p) // crypto/ecdh refuses an all-zero result
	if err != nil {
		return nil, ErrBadPub
	}
	return z, nil
}

// DeriveKeys runs the key schedule: HKDF-SHA256 with ikm = shared, salt = relayPub || agentPub,
// info = HKDFInfoPrefix + agentID + "|" + sid, 64 bytes of output: k_r2a = okm[0:32], k_a2r = okm[32:64].
func DeriveKeys(shared, relayPub, agentPub []byte, agentID, sid string) (Keys, error) {
	var k Keys
	if len(shared) != 32 || len(relayPub) != PubLen || len(agentPub) != PubLen {
		return k, ErrBadPub
	}
	if !reDocID.MatchString(agentID) || !reDocID.MatchString(sid) {
		return k, ErrBadID
	}
	salt := make([]byte, 0, 2*PubLen)
	salt = append(append(salt, relayPub...), agentPub...)
	okm, err := hkdf.Key(sha256.New, shared, salt, HKDFInfoPrefix+agentID+"|"+sid, 2*KeyLen)
	if err != nil {
		return k, err
	}
	copy(k.R2A[:], okm[:KeyLen])
	copy(k.A2R[:], okm[KeyLen:])
	return k, nil
}

// TranscriptHash is the value the HELLO_ACK carries: it binds the key confirmation to the whole
// HELLO (sid, timestamp, both public keys and the proof bytes).
func TranscriptHash(agentID, sid string, proofTS int64, relayPub, agentPub, proof []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(TranscriptDomain + "\n" + agentID + "\n" + sid + "\n" + strconv.FormatInt(proofTS, 10) + "\n"))
	h.Write(relayPub)
	h.Write(agentPub)
	h.Write(proof)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func newGCM(key [KeyLen]byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func nonceFor(dir uint32, seq uint64) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint32(n[:4], dir)
	binary.BigEndian.PutUint64(n[4:], seq)
	return n
}

func aadFor(sid string) []byte { return append([]byte(AADPrefix+sid), FrameSealed) }

// SealFrame builds the sealed outer frame of one plaintext: 0x10 || seq (u64 BE) || ciphertext || tag.
// It is pure: the caller owns the sequence number. Use Sealer for a stream.
func SealFrame(key [KeyLen]byte, dir uint32, sid string, seq uint64, plain []byte) ([]byte, error) {
	if seq > MaxSeq {
		return nil, ErrSeqEnd
	}
	if len(plain) > MaxDataPayload+1 {
		return nil, ErrTooLarge
	}
	g, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 1+SeqLen, 1+SeqLen+len(plain)+TagLen)
	out[0] = FrameSealed
	binary.BigEndian.PutUint64(out[1:], seq)
	return g.Seal(out, nonceFor(dir, seq), plain, aadFor(sid)), nil
}

// OpenFrame opens one sealed outer frame that must carry wantSeq. The checks run in a fixed
// order: length, type byte, sequence, then the tag.
func OpenFrame(key [KeyLen]byte, dir uint32, sid string, wantSeq uint64, frame []byte) ([]byte, error) {
	if len(frame) < MinSealedFrame {
		return nil, ErrShortFrame
	}
	if frame[0] != FrameSealed {
		return nil, ErrBadType
	}
	if binary.BigEndian.Uint64(frame[1:1+SeqLen]) != wantSeq || wantSeq > MaxSeq {
		return nil, ErrBadSeq
	}
	g, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	plain, err := g.Open(nil, nonceFor(dir, wantSeq), frame[1+SeqLen:], aadFor(sid))
	if err != nil {
		return nil, ErrTagFailure
	}
	return plain, nil
}

// Sealer seals the frames of one direction with consecutive sequence numbers from 0. It is not
// safe for concurrent use: one goroutine writes a direction.
type Sealer struct {
	key  [KeyLen]byte
	dir  uint32
	sid  string
	next uint64
}

// NewSealer returns the sender of one direction.
func NewSealer(key [KeyLen]byte, dir uint32, sid string) *Sealer {
	return &Sealer{key: key, dir: dir, sid: sid}
}

// Seal seals the next plaintext.
func (s *Sealer) Seal(plain []byte) ([]byte, error) {
	f, err := SealFrame(s.key, s.dir, s.sid, s.next, plain)
	if err != nil {
		return nil, err
	}
	s.next++
	return f, nil
}

// Opener opens the frames of one direction and demands consecutive sequence numbers from 0. The
// first failure of any kind makes it fail forever: a stream that lost integrity once is not resumed.
type Opener struct {
	key    [KeyLen]byte
	dir    uint32
	sid    string
	next   uint64
	failed error
}

// NewOpener returns the receiver of one direction.
func NewOpener(key [KeyLen]byte, dir uint32, sid string) *Opener {
	return &Opener{key: key, dir: dir, sid: sid}
}

// Open opens the next frame.
func (o *Opener) Open(frame []byte) ([]byte, error) {
	if o.failed != nil {
		return nil, o.failed
	}
	plain, err := OpenFrame(o.key, o.dir, o.sid, o.next, frame)
	if err != nil {
		o.failed = err
		return nil, err
	}
	o.next++
	return plain, nil
}

// Next is the sequence number the next frame must carry.
func (o *Opener) Next() uint64 { return o.next }
