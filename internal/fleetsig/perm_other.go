//go:build !linux

package fleetsig

import "errors"

func readRootOwned(path string) ([]byte, error) {
	return nil, errors.New("fleetsig: extra key files are only supported on linux")
}
