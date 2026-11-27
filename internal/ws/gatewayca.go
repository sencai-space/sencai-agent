package ws

// The gateway CA set of the agent (VULN-61).
//
// ca.pem holds the certificate authorities the agent trusts for the TLS certificate of agent-gateway. Enrolment writes the first one; a
// root-signed gateway_ca frame (internal/fleetsig/gatewayca.go) replaces the whole set. This file is the one place that touches ca.pem
// after enrolment: it writes the set atomically, tells the verifier which CA verified the last handshake, and finishes a write that was
// interrupted. buildTLSConfig reads the file, so a new set takes effect with the next TLS configuration (reloadCredentials).

import (
	"bytes"
	"crypto/tls"
	"log"
	"os"
	"path/filepath"
	"strings"

	"github.com/gorilla/websocket"

	"github.com/sencai/sencai-agent/internal/fleetsig"
)

// readCAFile returns the PEM certificates of ca.pem in file order (fingerprint and normalised PEM), nil when the file cannot be read.
func readCAFile(path string) (fps []string, pems []string) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil
	}
	rest := raw
	for {
		// split the file block by block
		idx := bytes.Index(rest, []byte("-----END CERTIFICATE-----"))
		if idx < 0 {
			break
		}
		blockEnd := idx + len("-----END CERTIFICATE-----")
		norm, der, ok := fleetsig.CertificatePEM(string(rest[:blockEnd]))
		rest = rest[blockEnd:]
		if !ok {
			continue
		}
		fps = append(fps, fleetsig.CAFingerprint(der))
		pems = append(pems, norm)
	}
	return fps, pems
}

// currentGatewayCAs is the verifier's hook: the fingerprints of the CAs in ca.pem now.
func (c *Client) currentGatewayCAs() []string {
	if c.cfg == nil || c.cfg.CACertPath == "" {
		return nil
	}
	fps, _ := readCAFile(c.cfg.CACertPath)
	return fps
}

// applyGatewayCA makes ca.pem hold exactly the PEMs of an accepted gateway_ca frame and rebuilds the TLS configuration. The previous file
// stays next to it as ca.pem.prev (for the operator, never read by the agent).
func (c *Client) applyGatewayCA(r *fleetsig.GatewayCAResult) {
	if r == nil || len(r.PEMs) == 0 || c.cfg == nil || c.cfg.CACertPath == "" {
		return
	}
	changed, err := writeCAFile(c.cfg.CACertPath, r.PEMs)
	if err != nil {
		log.Printf("ERROR gateway CA: the set of epoch %d was accepted but ca.pem could not be written: %v", r.Epoch, err)
		return
	}
	if !changed {
		log.Printf("gateway CA: epoch %d (applied=%v), ca.pem already holds the set", r.Epoch, r.Applied)
		return
	}
	log.Printf("gateway CA: epoch %d installed, ca.pem now trusts %d certificate authority(ies): %s", r.Epoch, len(r.PEMs), fingerprintList(r.PEMs))
	if err := c.reloadCredentials(); err != nil {
		log.Printf("ERROR gateway CA: ca.pem was replaced but the TLS configuration could not be rebuilt: %v", err)
	}
}

func fingerprintList(pems []string) string {
	var out []string
	for _, p := range pems {
		if _, der, ok := fleetsig.CertificatePEM(p); ok {
			out = append(out, fleetsig.CAFingerprint(der)[:16])
		}
	}
	return strings.Join(out, ",")
}

// writeCAFile replaces path with the PEMs (tmp file in the same directory, fsync, rename) unless it already holds exactly them.
func writeCAFile(path string, pems []string) (changed bool, err error) {
	want := []byte(strings.Join(pems, ""))
	if old, rerr := os.ReadFile(path); rerr == nil {
		if bytes.Equal(bytes.TrimSpace(old), bytes.TrimSpace(want)) {
			return false, nil
		}
		if werr := os.WriteFile(path+".prev", old, 0o644); werr != nil {
			log.Printf("gateway CA: cannot keep the previous ca.pem: %v", werr)
		}
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".ca.pem.*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	if _, err = tmp.Write(want); err == nil {
		err = tmp.Chmod(0o644)
	}
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return false, err
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return false, err
	}
	if d, derr := os.Open(dir); derr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return true, nil
}

// reconcileGatewayCA finishes a write that a crash interrupted: the verifier committed epoch N but ca.pem still holds an older set. It
// writes only when every certificate in the file belongs to the set (the file is older), never over a ca.pem that holds a CA the set does
// not know (a fresh enrolment wrote it), which only a newer frame may replace.
func (c *Client) reconcileGatewayCA() {
	if c.fleet == nil || c.cfg == nil || c.cfg.CACertPath == "" {
		return
	}
	epoch, set, _ := c.fleet.GatewayCA()
	if epoch == 0 || len(set) == 0 {
		return
	}
	fileFps, _ := readCAFile(c.cfg.CACertPath)
	inSet := map[string]bool{}
	for _, p := range set {
		if _, der, ok := fleetsig.CertificatePEM(p); ok {
			inSet[fleetsig.CAFingerprint(der)] = true
		}
	}
	for _, fp := range fileFps {
		if !inSet[fp] {
			return
		}
	}
	if len(fileFps) == len(inSet) {
		return
	}
	if changed, err := writeCAFile(c.cfg.CACertPath, set); err != nil {
		log.Printf("ERROR gateway CA: cannot finish writing ca.pem for epoch %d: %v", epoch, err)
	} else if changed {
		log.Printf("gateway CA: finished writing ca.pem for epoch %d", epoch)
	}
}

// noteGatewayRoot tells the verifier which CA verified the handshake that just succeeded.
func (c *Client) noteGatewayRoot(conn *websocket.Conn) {
	if c.fleet == nil || conn == nil {
		return
	}
	tc, ok := conn.UnderlyingConn().(*tls.Conn)
	if !ok {
		return
	}
	chains := tc.ConnectionState().VerifiedChains
	if len(chains) == 0 || len(chains[0]) == 0 {
		return
	}
	root := chains[0][len(chains[0])-1]
	c.fleet.NoteGatewayRoot(fleetsig.CAFingerprint(root.Raw))
}
