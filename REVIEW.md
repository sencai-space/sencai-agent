# REVIEW.md — how to review a merge request in this repo

A finding is a defect: the change does something wrong, unsafe, or different from what it claims,
in a way a user, operator or another service would notice. Style preferences are not findings.

Every finding must:
- name file and line (`path/to/file.go:123`) and quote the code;
- say what goes wrong and when (input / state → wrong result);
- be grouped with related findings that share one cause (report the cause once, list the sites).

Skip:
- lockfiles, generated code, vendored code, snapshots;
- anything CI already checks (format, lint, types, unit tests) — if CI is red, say "CI red" and stop;
- more than 5 nits in total; if there are more, say "and N more nits".

Risk tiers — Jan must approve before the change lands on dev, an automated review is not enough, when it touches:
auth / Keycloak / tokens / sessions; billing, prices, Lago/Stripe; user or customer data and GDPR erasure;
secrets handling, Vault, `.env*`; audit log writing; permissions; CI/CD and deploy configuration
(`.gitlab-ci.yml`, `Dockerfile`); `scripts/check.sh`, `tests/acceptance/`.
Sensitive paths in this repo (sencai-agent): `internal/fleetsig/`, `internal/update/`, `internal/secretdelivery/`, `internal/credstore/`, `internal/trustedbin/`, `install.sh`, `.gitlab/ci/release.yml`, `scripts/check-fleet-keys.sh`, `scripts/check-pinned-key.sh`, `cmd/enroll.go`.
Docs, tests-only and internal refactors with green CI need one review.
