// Command fleet-trust is the operator tool that builds, signs, verifies and shows a
// trust_update: the frame, signed by the offline trust roots of the fleet, with which
// the command keys the agents obey are added or revoked without a new agent release.
//
// It is a separate binary on purpose. It is not part of the agent image and not part of
// sencai-backend; it runs on the machines that hold the root keys. It never contains,
// generates or prints a production key: private keys are read from files named on the
// command line (or from standard input with "--key -"), never from the environment.
//
// The verification is the agent's own code (internal/fleetsig), not a copy of it.
package main

import (
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/term"
)

// env is what a command may touch besides its flags: tests replace all of it.
type env struct {
	stdin          io.Reader
	stdout, stderr io.Writer
	now            func() time.Time
	// interactive is true when standard input is a terminal, so that a person can answer the
	// confirmation question of "sign". /dev/null and a pipe are not interactive.
	interactive bool
}

// Exit codes: 0 done, 1 the request is valid but cannot be done (bad key, refused frame),
// 2 usage error.
const (
	exitOK    = 0
	exitFail  = 1
	exitUsage = 2
)

func main() {
	os.Exit(runWith(os.Args[1:], &env{stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, now: time.Now,
		interactive: term.IsTerminal(int(os.Stdin.Fd()))}))
}

const usageText = `fleet-trust - build, sign, verify and show a trust_update for the sencai-agent fleet

Usage:
  fleet-trust build   --primary-root ROOT.pub --epoch N --out FILE [options]
  fleet-trust ca-build --primary-root ROOT.pub --epoch N --ca CA.pem [--ca CA2.pem ...] --out FILE [options]   (gateway_ca, VULN-61)
  fleet-trust sign    --in FILE --key ROOT.key --expect-sha256 HASH [--out FILE] [options]
  fleet-trust verify  --in FILE [--roots ROOTS.pem] [options]
  fleet-trust show    --in FILE [--roots ROOTS.pem]
  fleet-trust help

build   writes the not yet signed document (payload only). Which key signs first (the
        primary signature) is part of the signed bytes, so it is named here.
sign    adds the signature of ONE root. Run it once per root, each on the machine
        that holds that root; the file moves between them. When the primary root has
        signed, the file is the finished frame (trust-update.json), before that it
        is a partial document. Every signature needs --expect-sha256 (or, at a terminal,
        typing the start of the hash); nothing is signed unconfirmed.
verify  checks a finished frame with the code the agent runs (internal/fleetsig), against
        the roots compiled into this tool's agent build or against --roots.
show    prints what the file says, and the state of each signature.

Run "fleet-trust <command> -h" for the options of a command.
Private keys: files only ("--key -" reads standard input); never environment, never argv.
Exit codes: 0 done, 1 refused or failed, 2 usage.
`

func runWith(args []string, e *env) int {
	if len(args) == 0 {
		fmt.Fprint(e.stderr, usageText)
		return exitUsage
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "build":
		return cmdBuild(rest, e)
	case "ca-build":
		return cmdCABuild(rest, e)
	case "sign":
		return cmdSign(rest, e)
	case "verify":
		return cmdVerify(rest, e)
	case "show":
		return cmdShow(rest, e)
	case "help", "-h", "--help":
		fmt.Fprint(e.stdout, usageText)
		return exitOK
	default:
		fmt.Fprintf(e.stderr, "fleet-trust: unknown command %s\n\n%s", quoteArg(cmd), usageText)
		return exitUsage
	}
}
