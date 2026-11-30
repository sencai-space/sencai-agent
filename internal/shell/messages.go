package shell

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"unicode/utf8"
)

// MsgType is the first byte of a sealed plaintext.
type MsgType byte

// Inner message types.
const (
	MsgData     MsgType = 0x01 // 1..16384 bytes of terminal data
	MsgResize   MsgType = 0x02 // cols u16, rows u16
	MsgWindow   MsgType = 0x03 // credit u32 (flow control)
	MsgPing     MsgType = 0x04 // 8 opaque bytes
	MsgPong     MsgType = 0x05 // the same 8 bytes
	MsgClose    MsgType = 0x06 // code u16, reason <= 128 bytes of UTF-8
	MsgHelloAck MsgType = 0x07 // relay to agent, sequence 0: the transcript hash (32 bytes)
	MsgReady    MsgType = 0x08 // agent to relay, sequence 0: {"local_user":"..."}
)

// Flow control (AGENT-SHELL-PROTOCOL.md section 9).
const (
	// InitialCredit is what each direction may send before the first WINDOW, and the most credit
	// a sender may ever hold.
	InitialCredit = 256 * 1024
	// WindowStep is how much DATA a receiver consumes before it returns credit.
	WindowStep = 128 * 1024
)

// Bounds of RESIZE, the same as the signed open (internal/fleetsig).
const (
	MinCols, MaxCols = 20, 500
	MinRows, MaxRows = 5, 200
	// MaxCloseReason is the longest CLOSE reason in bytes.
	MaxCloseReason = 128
)

// ErrBadMessage is every refusal of the inner grammar. It is fatal for the session.
var ErrBadMessage = errors.New("shell: not a valid inner message")

var reLocalUser = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// ValidLocalUser reports whether s is an account name READY and shell.yaml may carry.
func ValidLocalUser(s string) bool { return reLocalUser.MatchString(s) }

// Inner is one parsed inner message. Only the members of its Type are set.
type Inner struct {
	Type       MsgType
	Data       []byte   // MsgData
	Cols, Rows uint16   // MsgResize
	Credit     uint32   // MsgWindow
	Nonce      [8]byte  // MsgPing, MsgPong
	Code       uint16   // MsgClose
	Reason     string   // MsgClose
	Transcript [32]byte // MsgHelloAck
	LocalUser  string   // MsgReady
}

// ParseInner reads one sealed plaintext. Every length and range is exact; anything else is an error.
func ParseInner(p []byte) (Inner, error) {
	var m Inner
	if len(p) < 1 {
		return m, ErrBadMessage
	}
	m.Type = MsgType(p[0])
	body := p[1:]
	switch m.Type {
	case MsgData:
		if len(body) < 1 || len(body) > MaxDataPayload {
			return m, ErrBadMessage
		}
		m.Data = append([]byte(nil), body...)
	case MsgResize:
		if len(body) != 4 {
			return m, ErrBadMessage
		}
		m.Cols, m.Rows = binary.BigEndian.Uint16(body[:2]), binary.BigEndian.Uint16(body[2:])
		if m.Cols < MinCols || m.Cols > MaxCols || m.Rows < MinRows || m.Rows > MaxRows {
			return m, ErrBadMessage
		}
	case MsgWindow:
		if len(body) != 4 {
			return m, ErrBadMessage
		}
		m.Credit = binary.BigEndian.Uint32(body)
		if m.Credit == 0 || m.Credit > InitialCredit {
			return m, ErrBadMessage
		}
	case MsgPing, MsgPong:
		if len(body) != 8 {
			return m, ErrBadMessage
		}
		copy(m.Nonce[:], body)
	case MsgClose:
		if len(body) < 2 || len(body) > 2+MaxCloseReason {
			return m, ErrBadMessage
		}
		m.Code = binary.BigEndian.Uint16(body[:2])
		r := body[2:]
		if !utf8.Valid(r) {
			return m, ErrBadMessage
		}
		for _, c := range r {
			if c < 0x20 || c == 0x7f {
				return m, ErrBadMessage
			}
		}
		m.Reason = string(r)
	case MsgHelloAck:
		if len(body) != 32 {
			return m, ErrBadMessage
		}
		copy(m.Transcript[:], body)
	case MsgReady:
		const pre, post = `{"local_user":"`, `"}`
		if !bytes.HasPrefix(body, []byte(pre)) || !bytes.HasSuffix(body, []byte(post)) || len(body) < len(pre)+len(post) {
			return m, ErrBadMessage
		}
		name := string(body[len(pre) : len(body)-len(post)])
		if !ValidLocalUser(name) {
			return m, ErrBadMessage
		}
		m.LocalUser = name
	default:
		return m, ErrBadMessage
	}
	return m, nil
}

// EncodeData, EncodeResize ... build the plaintexts. They refuse what ParseInner would refuse.

func EncodeData(b []byte) ([]byte, error) {
	if len(b) < 1 || len(b) > MaxDataPayload {
		return nil, ErrBadMessage
	}
	return append([]byte{byte(MsgData)}, b...), nil
}

func EncodeResize(cols, rows uint16) ([]byte, error) {
	if cols < MinCols || cols > MaxCols || rows < MinRows || rows > MaxRows {
		return nil, ErrBadMessage
	}
	return binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16([]byte{byte(MsgResize)}, cols), rows), nil
}

func EncodeWindow(credit uint32) ([]byte, error) {
	if credit == 0 || credit > InitialCredit {
		return nil, ErrBadMessage
	}
	return binary.BigEndian.AppendUint32([]byte{byte(MsgWindow)}, credit), nil
}

func EncodePing(n [8]byte) []byte { return append([]byte{byte(MsgPing)}, n[:]...) }
func EncodePong(n [8]byte) []byte { return append([]byte{byte(MsgPong)}, n[:]...) }

func EncodeClose(code uint16, reason string) ([]byte, error) {
	p := append(binary.BigEndian.AppendUint16([]byte{byte(MsgClose)}, code), reason...)
	if _, err := ParseInner(p); err != nil {
		return nil, err
	}
	return p, nil
}

func EncodeHelloAck(th [32]byte) []byte { return append([]byte{byte(MsgHelloAck)}, th[:]...) }

func EncodeReady(localUser string) ([]byte, error) {
	if !ValidLocalUser(localUser) {
		return nil, ErrBadMessage
	}
	return append([]byte{byte(MsgReady)}, `{"local_user":"`+localUser+`"}`...), nil
}

// ---- HELLO_AGENT

// Hello is the plaintext first message of the agent on the data connection.
type Hello struct {
	SID      string
	AgentPub []byte // 32 bytes
	ProofTS  int64
	Proof    []byte // the RSASSA-PSS signature, 1..1024 bytes
}

// MaxHelloFrame bounds a HELLO_AGENT frame.
const MaxHelloFrame = 4096

var b64 = base64.RawURLEncoding

// EncodeHello writes the canonical frame: 0x01 then the compact JSON with the members in the fixed order
// v, sid, agent_pub, proof_ts, proof.
func EncodeHello(h Hello) ([]byte, error) {
	if !reDocID.MatchString(h.SID) || len(h.AgentPub) != PubLen || h.ProofTS <= 0 || len(h.Proof) < 1 || len(h.Proof) > 1024 {
		return nil, ErrBadMessage
	}
	sid, _ := json.Marshal(h.SID)
	out := []byte{FrameHelloAgent}
	out = append(out, `{"v":1,"sid":`...)
	out = append(out, sid...)
	out = append(out, `,"agent_pub":"`...)
	out = append(out, b64.EncodeToString(h.AgentPub)...)
	out = append(out, `","proof_ts":`...)
	out = strconv.AppendInt(out, h.ProofTS, 10)
	out = append(out, `,"proof":"`...)
	out = append(out, b64.EncodeToString(h.Proof)...)
	return append(out, `"}`...), nil
}

// ParseHello reads a HELLO_AGENT frame. The accepted language is exactly what EncodeHello writes: the frame
// is decoded, re-encoded and compared byte for byte, so an unknown member, a different order, padding,
// whitespace or a wrongly typed value cannot be accepted by one implementation and refused by another.
func ParseHello(frame []byte) (Hello, error) {
	var h Hello
	if len(frame) < 2 || len(frame) > MaxHelloFrame || frame[0] != FrameHelloAgent {
		return h, ErrBadMessage
	}
	var w struct {
		V        int    `json:"v"`
		SID      string `json:"sid"`
		AgentPub string `json:"agent_pub"`
		ProofTS  int64  `json:"proof_ts"`
		Proof    string `json:"proof"`
	}
	dec := json.NewDecoder(bytes.NewReader(frame[1:]))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil || w.V != 1 {
		return h, ErrBadMessage
	}
	pub, err1 := b64.Strict().DecodeString(w.AgentPub)
	proof, err2 := b64.Strict().DecodeString(w.Proof)
	if err1 != nil || err2 != nil {
		return h, ErrBadMessage
	}
	h = Hello{SID: w.SID, AgentPub: pub, ProofTS: w.ProofTS, Proof: proof}
	again, err := EncodeHello(h)
	if err != nil || !bytes.Equal(again, frame) {
		return Hello{}, ErrBadMessage
	}
	return h, nil
}
