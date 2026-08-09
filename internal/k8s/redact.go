package k8s

import (
	"errors"
	"net/url"
	"strings"
)

// SENCAI_API_URL is operator-supplied and may legitimately carry basic-auth
// userinfo (a backend sitting behind an authenticating proxy) — so every
// place in this package that renders it into something a human will read
// has to strip the password first. There are three such places, and all
// three had a way around an earlier attempt at this:
//
//   - the startup banner (Config.StartupLogLine, logged by cmd/k8sagent
//     before anything else happens),
//   - LoadConfig's "not a valid absolute URL" rejection, which
//     cmd/k8sagent hands straight to log.Fatalf,
//   - the endpoint this package formats into register/heartbeat errors,
//     which agent.go logs on every failed tick and health.go additionally
//     serves in /readyz's JSON body.
//
// They share redactURL below rather than each doing their own url.Parse,
// because the interesting cases are precisely the ones an ad-hoc
// "u.User != nil" check gets wrong.

// redactedUserinfo replaces an entire userinfo section — username
// included, unlike url.Redacted's "user:xxxxx@" — whenever the URL could
// not be parsed into one. There is no structure left to trust at that
// point, so nothing from before the '@' is kept.
const redactedUserinfo = "[redacted]"

// redactURL renders raw for output that will be logged.
//
// It is fail-CLOSED on purpose: a URL that does not parse as an absolute
// URL is exactly the URL most likely to be malformed because someone
// pasted a credential into it, so it gets the textual scrub below rather
// than being passed through. The previous version of this logic returned
// the raw string in that case (and in the opaque-URL case, where url.Parse
// succeeds but leaves u.User nil), which meant the redaction only ever
// worked for URLs that were already well-formed.
//
// A well-formed URL with no userinfo is returned byte-for-byte rather than
// re-serialized, so an operator reading the log sees what they configured.
func redactURL(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Scheme != "" && u.Host != "" {
		if u.User == nil {
			return raw
		}
		return u.Redacted()
	}
	return redactUserinfoTextually(raw)
}

// redactUserinfoTextually strips userinfo from a string url.Parse would
// not accept as an absolute URL. It works on the authority section only —
// RFC 3986 puts userinfo before the first '/', '?' or '#' and terminates
// it with '@' — so a path that happens to contain '@' does not cost the
// operator the hostname, while a password that itself contains '@' is
// still fully removed (the LAST '@' in the authority wins).
//
// No '@' in the authority means no userinfo can be present at all, so
// there is nothing to hide and raw is returned unchanged; that is what
// keeps LoadConfig's rejection message useful for the ordinary typo.
func redactUserinfoTextually(raw string) string {
	prefix, rest := "", raw
	if sep := strings.Index(raw, "://"); sep >= 0 {
		prefix, rest = raw[:sep+len("://")], raw[sep+len("://"):]
	}

	authorityEnd := strings.IndexAny(rest, "/?#")
	if authorityEnd < 0 {
		authorityEnd = len(rest)
	}

	at := strings.LastIndex(rest[:authorityEnd], "@")
	if at < 0 {
		return raw
	}
	return prefix + redactedUserinfo + rest[at:]
}

// redactURLError rewrites a *url.Error's URL field through redactURL.
//
// Both errors this package wraps from net/http are *url.Error:
// http.NewRequestWithContext returns url.Parse's, whose URL field is the
// raw input INCLUDING any password, and Client.Do returns one whose URL
// has been through net/http's stripPassword — which only helps when the
// URL parsed into a userinfo section in the first place (it is a no-op on
// an opaque URL such as "svc:pw@host/x", where u.User is nil). Neither is
// safe to log as-is, so both go through here.
//
// The nested error is preserved untouched: it names the parse failure or
// the dial failure, which is the part an operator actually needs.
func redactURLError(err error) error {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		return &url.Error{Op: uerr.Op, URL: redactURL(uerr.URL), Err: uerr.Err}
	}
	return err
}
