//go:build !devtrust

package fleetsig

// DevReference is true only in a DEV REFERENCE BUILD (go build -tags devtrust, produced by
// scripts/build-dev-reference.sh). Every other build, and every release, is false.
const DevReference = false

// devCommandPEM is the dev command key a DEV REFERENCE BUILD adds to the compiled-in command
// keys. A normal build has none.
func devCommandPEM() ([]byte, error) { return nil, nil }

// devRootPEM are the DEV ROOT public keys a DEV REFERENCE BUILD adds to the compiled-in roots (VULN-61: a test machine can then take a
// root-signed gateway_ca frame signed with dev roots). A normal build has none.
func devRootPEM() ([]byte, error) { return nil, nil }

// DevRootKIDs are the pinned kids of the dev roots, nil outside a dev reference build.
func DevRootKIDs() []string { return nil }

// DevReferenceKID is the pinned kid of the dev key, "" outside a dev reference build.
func DevReferenceKID() string { return "" }
