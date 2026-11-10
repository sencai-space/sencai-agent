//go:build !devtrust

package fleetsig

// DevReference is true only in a DEV REFERENCE BUILD (go build -tags devtrust, produced by
// scripts/build-dev-reference.sh). Every other build, and every release, is false.
const DevReference = false

// devCommandPEM is the dev command key a DEV REFERENCE BUILD adds to the compiled-in command
// keys. A normal build has none.
func devCommandPEM() ([]byte, error) { return nil, nil }

// DevReferenceKID is the pinned kid of the dev key, "" outside a dev reference build.
func DevReferenceKID() string { return "" }
