//go:build !linux

package patchjournal

import "errors"

func detachChild(string, []string) (int, error) { return 0, errors.New("patch apply v2 needs Linux") }
