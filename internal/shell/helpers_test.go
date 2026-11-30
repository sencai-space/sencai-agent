package shell

import "crypto/ecdh"

func newPrivate(scalar []byte) (*ecdh.PrivateKey, error) { return ecdh.X25519().NewPrivateKey(scalar) }
