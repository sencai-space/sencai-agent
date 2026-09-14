package ws

import (
	"crypto"
	"encoding/json"
	"errors"
	"log"
	"strings"
	"time"

	"github.com/sencai/sencai-agent/internal/secretdelivery"
)

// Host secret delivery glue (contract §5.3). The command logic lives in
// internal/secretdelivery.Handler; this file only decodes the three gateway
// frames into it, gives it the mutex-guarded frame writer and the proof
// signer, and exposes the locally granted capability set to it under a lock.

// errNotConnected is returned by writeFrame between connections.
var errNotConnected = errors.New("not connected to the gateway")

// newSecretDeliveryHandler builds the handler for this client. host and
// policy are the production *secretdelivery.Host and *PolicyLoader, or fakes
// in tests.
func (c *Client) newSecretDeliveryHandler(host secretdelivery.Deliverer, policy secretdelivery.PolicySource) *secretdelivery.Handler {
	return secretdelivery.NewHandler(secretdelivery.HandlerConfig{
		AgentID:      c.cfg.AgentID,
		AgentVersion: c.agentVersion,
		Host:         host,
		Policy:       policy,
		Granted:      func() bool { return c.capabilityGranted(secretdelivery.CapabilitySecretDeliver) },
		Send:         c.writeFrame,
		Signer:       c.proofSigner,
		Logf:         log.Printf,
	})
}

// writeFrame writes one JSON frame over the current connection, serialised
// with every other outbound write by c.mu. It returns an error instead of
// logging, so a caller handling secret frames decides what (not) to log.
func (c *Client) writeFrame(msg any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return errNotConnected
	}
	if err := c.conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return err
	}
	return c.conn.WriteJSON(msg)
}

// capabilityGranted reports whether item is in the persisted capability set.
// It takes capsMu because secret delivery goroutines read the set while the
// read loop may be replacing it.
func (c *Client) capabilityGranted(item string) bool {
	c.capsMu.RLock()
	defer c.capsMu.RUnlock()
	return hasCapability(c.cfg.Capabilities, item)
}

// proofSigner returns the RSA key of the agent's mTLS certificate, or nil
// before Run loaded it or when it is not usable for proofs.
func (c *Client) proofSigner() crypto.Signer {
	c.signerMu.Lock()
	defer c.signerMu.Unlock()
	return c.signer
}

func (c *Client) setProofSigner(s crypto.Signer) {
	c.signerMu.Lock()
	defer c.signerMu.Unlock()
	c.signer = s
}

// loadProofSigner keeps the private key buildTLSConfig loaded as the §5.6
// signer. Only a fixed text is logged when it cannot be used.
func (c *Client) loadProofSigner(key crypto.PrivateKey) {
	s, err := secretdelivery.ProofSigner(key)
	if err != nil {
		log.Printf("ws: host secret delivery unavailable: %v", err)
		return
	}
	c.setProofSigner(s)
}

// handleSecretDelivery routes a secret_delivery frame; the handler runs the
// command in its own goroutine, so the read loop is never blocked.
func (c *Client) handleSecretDelivery(msg serverMsg) {
	if c.secretDelivery == nil {
		log.Printf("ws: secret_delivery ignored: host secret delivery is not initialised")
		return
	}
	c.secretDelivery.Handle(secretdelivery.DeliveryFrame{
		CommandID:   msg.CommandID,
		CommandType: msg.CommandType,
		Payload:     msg.Payload,
	})
}

// handleSecretMaterial routes a secret_material or secret_material_refused
// frame to the command waiting for it (a non-blocking hand-over).
func (c *Client) handleSecretMaterial(msg serverMsg) {
	if c.secretDelivery == nil {
		log.Printf("ws: %s ignored: host secret delivery is not initialised", msg.Type)
		return
	}
	c.secretDelivery.DeliverMaterial(secretdelivery.MaterialAnswer{
		CommandID: msg.CommandID,
		Refused:   msg.Type == secretdelivery.FrameSecretMaterialRefused,
		Status:    msg.Status,
		Material: secretdelivery.SealedMaterial{
			Alg:          msg.Alg,
			Epk:          msg.Epk,
			Nonce:        msg.Nonce,
			Ct:           msg.Ct,
			ValueVersion: msg.ValueVersion,
		},
	})
}

// sensitiveFrame reports whether a frame that failed to decode may be a host
// secret delivery frame. Its decode error must then not be logged: a JSON
// error can quote part of the input. A frame whose type cannot be read at all
// is treated as sensitive too.
func sensitiveFrame(data []byte) bool {
	var probe struct {
		Type string `json:"type"`
	}
	if json.Unmarshal(data, &probe) != nil {
		return true
	}
	return strings.HasPrefix(probe.Type, "secret_")
}
