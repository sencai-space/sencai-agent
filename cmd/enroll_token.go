package cmd

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// enrollTokenEnv is the environment variable `sencai-agent enroll` (and
// install.sh, which sets it only for the enroll process) reads the one-time
// enrollment token from.
const enrollTokenEnv = "SENCAI_ENROLL_TOKEN"

// maxEnrollTokenFileBytes bounds a --token-file read. A token is a few dozen
// characters; anything bigger is not a token file.
const maxEnrollTokenFileBytes = 4 << 10

// resolveEnrollToken picks the enrollment token from, in order of
// preference:
//
//  1. --token-file <path>   (the file's contents, whitespace-trimmed)
//  2. $SENCAI_ENROLL_TOKEN
//  3. --token <value>       (still works, with a warning)
//
// The command line of a process is world-readable on Linux (`ps`,
// /proc/<pid>/cmdline), so a token passed as --token is visible to every local
// user for as long as the enroll process runs — the environment and a 0600
// file are not. The token is single use and short lived, which limits the
// damage, but there is no reason to leave it lying in argv.
func resolveEnrollToken(flagToken, tokenFile string, getenv func(string) string, warn func(string)) (string, error) {
	if tokenFile != "" {
		tok, err := readEnrollTokenFile(tokenFile, warn)
		if err != nil {
			return "", err
		}
		return tok, nil
	}
	if v := strings.TrimSpace(getenv(enrollTokenEnv)); v != "" {
		return v, nil
	}
	if v := strings.TrimSpace(flagToken); v != "" {
		warn("--token puts the enrollment token on the command line, where every local user can read it " +
			"(ps, /proc/<pid>/cmdline). Use --token-file <path> or the " + enrollTokenEnv + " environment variable instead.")
		return v, nil
	}
	return "", errors.New("an enrollment token is required: pass --token-file <path> or set " + enrollTokenEnv +
		" (preferred), or --token <value> (visible to other local users)")
}

func readEnrollTokenFile(path string, warn func(string)) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open --token-file: %w", err)
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("stat --token-file: %w", err)
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("--token-file %q is not a regular file", path)
	}
	if st.Size() > maxEnrollTokenFileBytes {
		return "", fmt.Errorf("--token-file %q is larger than %d bytes — not a token file", path, maxEnrollTokenFileBytes)
	}
	if st.Mode().Perm()&0o077 != 0 {
		warn(fmt.Sprintf("--token-file %q is readable by other users (mode %04o); chmod 600 it", path, st.Mode().Perm()))
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxEnrollTokenFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("read --token-file: %w", err)
	}
	tok := strings.TrimSpace(string(raw))
	if tok == "" {
		return "", fmt.Errorf("--token-file %q is empty", path)
	}
	if strings.ContainsAny(tok, "\r\n") {
		return "", fmt.Errorf("--token-file %q holds more than one line — expected just the token", path)
	}
	return tok, nil
}
