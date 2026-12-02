# CLAUDE.md — sencai-agent

Context for contributors and maintainers of this repository.

A lightweight host agent (Go binary) that enrolls with **agent-gateway**,
sends telemetry heartbeats, and receives capability updates and revocation
commands over a WebSocket-over-TLS connection secured with an mTLS client
certificate.

---

## Purpose

`sencai-agent` runs on a customer's managed host (VM/server). Its job is to:

1. **Enroll** — exchange a one-time enrollment token for an mTLS client
   certificate issued by agent-gateway, and write the resulting
   configuration to `/etc/sencai-agent/`.
2. **Heartbeat** — send a telemetry snapshot (CPU, memory, disk) every 30s.
3. **Capability/Revoke** — receive server-push messages: a capability-set
   update (persisted to disk) or a revocation (wipes local state and stops
   the service).

It pairs with the **agent-gateway** service (port `4400`) and with
**sencai-backend**, which tracks each enrolled agent and its status.

---

## Architecture

The CLI (cobra) has these commands:

| Command | Description |
|---------|-------------|
| `sencai-agent enroll --gateway <url> --token-file <path>` | enrollment — stores certs + config. The token comes from `--token-file`, else `$SENCAI_ENROLL_TOKEN`, else `--token` (still works, warns: argv is world-readable) |
| `sencai-agent start` | opens a persistent WSS+mTLS connection, heartbeat loop |
| `sencai-agent status` | prints config, certificate validity, gateway reachability |
| `sencai-agent update` | checks for a new version and applies a signed update |
| `sencai-agent inventory` | prints the `inventory_result` message this host would send as one JSON line (no network, no capability check, no enrolment; exit 1 when no dpkg/rpm). `cmd/inventory.go` calls `ws.EncodeInventoryResult`, the same function the agent sends with |

### Flow

```
enroll:
  POST <gateway>/enroll {enrollment_token, hostname, os, arch, version}
    ← {agent_id, cert, key, ca_cert, capabilities}
  → write certs to /etc/sencai-agent/certs/{cert,key,ca}.pem
  → write /etc/sencai-agent/config.yaml

start:
  wss://<gateway-host>/ws  (mTLS client cert)
  → heartbeat every 30s
  → read-loop for server-push messages
  → disconnect → reconnect with exponential backoff (1s → 60s, reset after 30s of a stable connection)

revoke:
  server sends {type:"revoke", reason}
  → host secret delivery: stop running deliveries, remove delivered files and variables
    (only with secret:deliver granted and cleanup_on_revoke: true in the local policy)
  → os.RemoveAll(/etc/sencai-agent)
  → best-effort `systemctl stop sencai-agent`
  → process exits 0
```

### Code layout

```
main.go                       # entrypoint → cmd.Execute()
cmd/
  root.go                     # cobra root, --config flag, AgentVersion var (ldflags-overridable)
  enroll.go                   # POST /enroll, writes certs + config
  start.go                    # signal handling + ws.Client.Run
  status.go                   # config + x509 expiry + TCP dial reachability
  update.go                   # sencai-agent update — ring-based signed self-update
  shell.go                    # sencai-agent shell status|kill [sid|--all] — the host's policy and the running terminal sessions (OPS-125)
internal/
  cis/                         # Lynis CIS hardening scan
  config/config.go            # Load/Save YAML, ConfigDir, DataDir
  inventory/                  # software inventory v2 (packages with source package, host facts, limits) + EOL detection + Docker/K8s-node BOM
  logshipper/                  # log shipping to Loki with PII redaction
  metrics/collector.go        # gopsutil collection (cpu/mem/disk/host)
  patch/                      # patch SCAN only (apply v2 lives in patchv2/, patchjournal/, restartneeded/, window/)
  patchv2/                    # apply v2 (VM-A01): apt driver (parse `apt-get -s`, verdict, hard deny list, dpkg version compare), the preview, and the detached helper `patch-run` (Helper.Main)
  patchjournal/               # durable journal/spec/ack files of one apply (root-safe, atomic), helper start (systemd-run / setsid), liveness, policy-rc.d guard
  gatecheck/                  # gate_check (VM-A07): runs script / probe / service_active / docker_ps / http_agent checks. A script must exist under the root-owned /etc/sencai-agent/scripts/ (Sencai never writes there); http_agent targets an IP LITERAL that is loopback, a local address or in /etc/sencai-agent/gate-policy.yaml http_allow_cidrs, returns only `status <code>, match <bool>` (ports: 80/443/3000/8000/8080/8443 + `http_allow_ports`, never the metadata addresses); a script is checked along its whole directory chain, opened O_NOFOLLOW and executed through /proc/self/fd (so a gate script sees `$0 == /proc/self/fd/3`: authors must not locate sibling files through `$0`, use absolute paths); gate-policy.yaml needs the same root-only chain and no symlink; never-targets: all link-local, metadata/wire-server addresses, NAT64; 60 runs/hour/type
  restartneeded/              # pending kernel, reboot-required marker, units that map replaced libraries (read-only)
  window/                     # Check(now, start, end, minRemaining): the absolute signed window, replaces the cron matcher
  itest/                      # integration-suite helpers, build tag `integration` only (throwaway Debian 13 container)
  scanrun/                    # one run of a scan kind at a time (daily timer + on-demand `scan` command share it); Periodic = first scan 60 to 120 s / 2 to 4 min / 3 to 6 min after the first gateway connection, then 24 h + up to 5 %; Reporter = the first result of a process is offered again while only the capability lease is missing
  netproxy/                   # HTTPS_PROXY / NO_PROXY for the gateway link and enrollment (http:// proxies only), credential scrubbing; proxytest/ = test CONNECT proxy + CA
  spool/                      # on-disk newest-per-kind spool of scan results kept while offline (root-safe: O_NOFOLLOW, owner/mode checks, 8 MiB)
  outcap/                     # bounded output capture for exec / runbook subprocesses
  probe/                      # custom probes: hardcoded binary allowlist + per-binary argument policy (argpolicy.go) + rate-limited exec
  pushgateway/                # Prometheus Pushgateway push client
  quarantine/                 # network isolation for THIS host — iptables OUTPUT DROP
  runbook/                     # alert-triggered runbook executor
  secretdelivery/             # host secret delivery (file / env_var): §3.3 validation + list hashes, target hash,
                              # seal open, proof signing, result codes, payload decoding, read-only policy file,
                              # file + env writers, manifest, revoke cleanup, frame Handler (handler.go), report (report.go)
  shell/                      # interactive terminal relayed by the agent (OPS-125, F2): shell.yaml policy, pty, systemd-run spawn, session state machine, data connection, flow control; shelltest/ = the relay side for tests; see "Interactive shell"
  update/updater.go           # self-update: CheckAndApply, VerifyChecksum, AtomicReplace, Rollback, RingAssignment
  update/version.go           # target-version validation (path-safe) + semver ordering (anti-downgrade)
  update/signature.go         # mandatory release-signature check against the key compiled in (go:embed cosign.pub)
  whitelist/whitelist.go      # deny-by-default capability whitelist
  ws/client.go                # WSS+mTLS client, heartbeat, reconnect, revoke, whitelist-gated capabilities
  ws/secretdelivery.go        # glue: routes secret_delivery / secret_material(_refused) to secretdelivery.Handler
  ws/shell.go                 # glue: routes the verified shell_open / shell_close to shell.Manager, ends sessions on capability loss / revoke / update / exit, adds the `shell` member to command_status
.gitlab-ci.yml                # GitLab CI: tests, checks, dev/prod image publish, manual package-dev + promote-latest (includes sencai/ci-templates)
.gitlab/ci/release.yml        # release: cross-compile + cosign KMS (key-based) signing + SBOM + registry push + Hetzner mirror
nfpm.yaml                     # nfpm configuration for .deb/.rpm packages
scripts/postinstall.sh        # deb/rpm postinstall — systemctl enable
scripts/preremove.sh          # deb/rpm preremove — systemctl stop
systemd/sencai-agent.service  # systemd unit (root, CAP_NET_ADMIN)
install.sh                    # root installer (downloaded, SHA-256 checked, then run)
Dockerfile                    # multi-stage → scratch — host-fleet sencai-agent binary
cmd/k8sagent/main.go          # entrypoint — separate binary, see section below
cmd/fleet-trust/              # operator tool: build/sign/verify/show a trust_update (not in either image), see "Embedded fleet keys"
internal/k8s/                 # config, register/heartbeat HTTP client, client-go collector, Run loop,
                              # command channel (commands.go) and Secret Injection
                              # (secretinject.go, material.go, seal.go, secretmeta.go, capability.go)
                              # and the opt-in cluster inventory (inventory*.go, see "Cluster inventory" below)
Dockerfile.k8sagent           # multi-stage → scratch — cmd/k8sagent binary (sencai-k8s-agent image)
```

---

## `cmd/k8sagent` — in-cluster Kubernetes agent (a different binary, a different image)

**Not the same thing as the host-fleet `sencai-agent` above** — it only
shares this repo/`go.mod`; the two never talk to each other at runtime.
`cmd/k8sagent` never enrolls with `agent-gateway`, never uses mTLS
certificates or `/etc/sencai-agent/` — the only thing it does is speak
**sencai-backend**'s `/api/v1/k8s-agents/*` HTTP contract and the
in-cluster Kubernetes API (`k8s.io/client-go`, `rest.InClusterConfig()`).

It's deployed by a separate, sibling repository (Helm chart / flat
manifest) as a `Deployment` with `replicas: 1` — an earlier version
deployed it as a `DaemonSet`, which produced one independent cluster
registration per node instead of one per cluster, which is why the
workload type matters here — as the image
`sencai-agent/sencai-k8s-agent:dev-latest` in the project's private container registry, published from this
repo alongside the host-fleet `sencai-agent` image (the `publish-k8s-agent` and `publish-host-agent`
jobs of `.gitlab-ci.yml`).

**It exists because that DaemonSet used to deploy the `sencai-agent`
image and set four env vars that binary never read** (verified via
`grep -rhoE 'os\.Getenv("[A-Z_]+")'` across the whole repo — the only hit
is `SENCAI_PUSHGATEWAY_URL`) — so the DaemonSet just ran, reported
healthy, and did nothing. `internal/inventory/kubernetes.go`'s own
comment referenced this in-cluster process earlier, but the code for it
didn't exist yet.

### Flow (identity → register → heartbeat)

```
enroll (fail-closed at startup):
  missing SENCAI_API_URL / SENCAI_CLUSTER_NAME / SENCAI_REGISTRATION_TOKEN
  or SENCAI_HEARTBEAT_INTERVAL doesn't parse as a positive integer
    → exit 1, never starts the loop

identity (takes precedence over register):
  GET Secret <SENCAI_IDENTITY_SECRET_NAME> in the agent's namespace
    (default `sencai-agent-identity`, see the k8s-agent deployment's
    Helm chart/manifest)
  exists and contains agentId+connectionToken → SKIP register,
    go straight into the heartbeat loop with this identity
  missing / corrupt / API read error → register as before

register (only when no valid identity exists; retry + exponential
backoff 2s→60s with jitter, see "Cold start of the platform"):
  POST {SENCAI_API_URL}/api/v1/k8s-agents/register
    {registrationToken, clusterName, organisationId?, namespace?,
     agentVersion?, kubernetesVersion?}   ← NO auth header,
                                             the secret only travels in the body
    ← {"data":{"agentId","connectionToken","clusterName"}}
  success → write agentId+connectionToken into the identity Secret
    (best-effort — a write failure is only logged, Run doesn't crash;
     the next restart will simply register again)
  4xx pronounced by sencai-backend (bad/expired token) → permanent failure,
    exit with an error (retrying would never help, however long it runs)
  network error / 5xx / 408 / 429 / ANY 4xx that is not the backend's
    (HTML, the frontend's CSRF 403, the ingress's 404) → retry with
    backoff indefinitely (2 s → 60 s, ±25% jitter)

heartbeat (every SENCAI_HEARTBEAT_INTERVAL, default 30s):
  POST {SENCAI_API_URL}/api/v1/k8s-agents/{agentId}/heartbeat
    header X-K8s-Agent-Token: <connectionToken>   ← NEVER Authorization,
                                                      NEVER registrationToken
    {nodeCount?, podCount?, namespaceCount?, agentVersion?, kubernetesVersion?}
  404/401/403 FROM sencai-backend → connectionToken is no longer valid → re-register (bounded, see below)
    (the backend today always returns 404 for both "agent doesn't exist"
     and "token doesn't match" — an existence-oracle-safe collapse;
     401/403 are handled the same way only as defense-in-depth against a
     future contract change)
  "FROM sencai-backend" = RFC 7807 `application/problem+json` (or JSON with
    a numeric `status` equal to the HTTP status and a `title`); see "Cold
    start of the platform" below
  any other error (5xx, network, an answer that is not the backend's) →
    identity kept, exponential backoff 2 s → 60 s with jitter on top of the
    tick, rate-limited log, retry

re-registration (bounded):
  successful re-registration → write a NEW identity to the Secret
  (overwrites the old one)
  cap of 5 consecutive attempts (reset to 0 on any successful heartbeat)
  + a minimum delay, ReRegistrationCooldown (5 min, independent of
  SENCAI_HEARTBEAT_INTERVAL), between attempts →
    without this, repeated 404s would flood the backend with one
    /register call per heartbeat tick (default 30s, less if the operator
    shortens the interval)
  once the cap is exhausted → Run returns an error, the process exits
    with a non-zero code (a visible CrashLoopBackOff the operator can
    act on — typically by refreshing the registration token — instead
    of silently retrying forever)

shutdown:
  SIGTERM/SIGINT → signal.NotifyContext cancels the context → clean shutdown
```

### Cold start of the platform (2026-10-26)

The dev agent had 105+ restarts in 41 days. Mechanism, from the logs: after a VM
start the ingress is up before the route to `sencai-backend` is. For a while
`/api/v1/k8s-agents/*` is answered by something else: Traefik's 404, or the
frontend's catch-all (404 with an HTML page, and 403 `Cross-origin request
rejected (no Origin)` from its CSRF guard — a JSON body of its own, not the
backend's). The client read the 404 as "the backend forgot this agent", threw the
identity away, re-registered, got the CSRF 403, read it as a permanently
rejected registration token, and exited 1.

The rule that replaces it (`transient.go`): **only sencai-backend can say a token
is dead or a registration is refused.** `isBackendResponse` accepts
`application/problem+json` (what `sencai-backend/internal/problem` always
writes), or `application/json` with the same RFC 7807 members (`status` equal to
the HTTP status, a `title`) — the frontend's `{url, statusCode, message}` never
matches. Everything else is `ErrNotFromBackend` (heartbeat) or a `Foreign`
`RegisterError` (register, never `Permanent()`; 408/425/429 are never permanent
either). A 2xx `text/html` heartbeat answer is also `ErrNotFromBackend` (an SPA
fallback must not mark the agent ready).

Consequences, all pinned by `coldstart_test.go` / `client_test.go`:

- no `/register` call and no identity change because of a foreign answer;
- registration and re-registration retry forever with 2 s → 60 s backoff and ±25%
  jitter; the process exits only for a rejection the backend itself pronounced
  (invalid configuration) or a missing/invalid env at startup;
- failed heartbeats are paced (`HeartbeatFailureInitialBackoff` 2 s →
  `HeartbeatFailureMaxBackoff` 60 s, jittered; ticks inside the hold-off are
  skipped, but still count as liveness progress);
- the log is rate limited (`FailureLogInterval`, 5 min): the first failure of a
  kind is always logged, later ones once per interval with the number held
  back, and the return to normal is logged once (`heartbeat recovered after N
  consecutive failed attempts`);
- liveness stays independent of the backend (the loop marks progress on every
  tick, including skipped ones).

**No `Origin` header is sent, on purpose.** The CSRF guard that produced the 403
lives in the frontend (`server/utils/csrf.ts`), not in sencai-backend, and exists
for cookie-authenticated browser routes; this client has no cookies. Adding an
`Origin` would only turn that 403 into the frontend's 404 page — an answer that
is now handled as transient anyway — while teaching the client to talk its way
past a guard on the wrong service. The real fix for the symptom is the ingress
route being up, which the backoff waits for.

The deployment side (`k8s-agent`): a `startupProbe` and 10 s probe timeouts.

**The client NEVER follows HTTP redirects.** `NewBackendClient` installs a
`CheckRedirect` that rejects every `30x` (`ErrRedirectRefused`) — even on
a client a caller supplies itself. Reason: `net/http`, when redirecting to
a different host, only strips `Authorization`/`WWW-Authenticate`/`Cookie`/
`Cookie2` — **it forwards custom headers as-is** — and this whole
heartbeat authentication scheme is a custom header
(`X-K8s-Agent-Token`). `307`/`308` also replay the request body, i.e.
`registrationToken`. A backend, a proxy, or a hijacked/misconfigured DNS
record that answers with a redirect would hand live credentials to an
unrelated host, and a `2xx` at the end of the chain would mask it as a
healthy heartbeat. This isn't theoretical: `dns.hetzner.com` is known to
answer with a `301` to a different host. Verified by disabling the guard
— without it, `Register` **succeeded** against an unrelated host over a
cross-host `307` and adopted whatever identity it returned.

**Error messages are sanitized before logging.** `Heartbeat`/`Register`
embed the server's response body in the error text, and `Run` logs that
error on every failed tick — so an error page from a proxy/WAF that
echoes back the offending header would write a live `connectionToken`
into the pod log. Both call sites therefore go through
`sanitizeErrorBody` (strips the secret that request sent, then truncates
to 512 bytes).

**`SENCAI_API_URL` must be https (VULN-72).** `LoadConfig` refuses plain `http://` unless the host is loopback or an in-cluster
`*.svc` / `*.svc.cluster.local` name (`materialTransportAllowed`, the rule `material.go` uses for secret material) and any other
scheme; the registration and connection tokens travel to it. A bare Service name (`http://sencai-backend:8080`) is refused too.

**`SENCAI_API_URL` is never printed raw — the only path is
`internal/k8s/redact.go`'s `redactURL`.** That variable may legitimately
carry basic-auth userinfo (`http://user:password@host`, a backend behind
an authenticating proxy), so this is a real credential-leak risk, not a
theoretical one. There are **three** places that render it for a human —
the startup banner (`Config.StartupLogLine`, the very first line every
pod logs), `LoadConfig`'s "is not a valid absolute URL" message (which
`main.go` sends to `log.Fatalf`), and the endpoint field in
`Register`/`Heartbeat` errors (logged by `agent.go` on every failed tick,
and also served in the `/readyz` body by `health.go`). All three used to
leak it: the first with no redaction at all, the other two because the
guard at the time was `if err != nil || u.User == nil { return rawURL }`
— exactly backwards from what it should have been.

`redactURL` is **fail-closed**: a well-formed URL with no userinfo is
returned byte-for-byte, one with userinfo goes through `url.Redacted()`,
and **anything else** (an unparsable URL, or an opaque URL like
`svc:password@host` where `url.Parse` succeeds but `u.User` is `nil`)
gets a text scrub that replaces the entire userinfo section with
`[redacted]`. The scrub only touches the authority part, so an `@` in the
path doesn't cost the operator the hostname, but a password containing
`@` disappears entirely (the last `@` in the authority wins).
`redactURLError` does the same for the `*url.Error` that `net/http`
returns — `http.NewRequestWithContext` returns the one from `url.Parse`
with the **raw** URL field, and `net/http`'s own `stripPassword` is a
no-op on a URL whose userinfo section didn't parse.

**Why `StartupLogLine` isn't a plain `Printf` in `main()`:** `main()` is
unreachable from a test (it exits at `rest.InClusterConfig` long before
logging anything), so a `Printf` there could only be pinned down by a
test that rewrites the format string and asserts against its own copy.
The formatting therefore lives in `internal/k8s/config.go`, and the
binary calls the same function the test does.
`TestAPIURLPasswordNeverReachesLog` (in `logleak_test.go`) runs a URL
with a password through all three paths and asserts on the **captured
log buffer's contents**, not on "the code doesn't log it".

### Liveness/readiness endpoints (`internal/k8s/health.go`)

Until this was added, the binary had **no HTTP surface at all**, so the
Deployment that runs it couldn't have a probe of any kind — for a
workload whose one documented, previously-real failure mode is
"container runs, reports healthy, does nothing". It listens on
`SENCAI_HEALTH_ADDR` (default `:8081`; an **explicitly empty** value
disables the listener — `LoadConfig` uses `os.LookupEnv`, so "set to
empty" and "unset" are deliberately different inputs; an unparsable
value is a fail-closed error).

⚠️ **`net.SplitHostPort` is NOT port validation** — it only splits on
the last colon and never inspects what follows it. `":abc"`, `":-1"`,
`":0"`, `":"` and `":99999"` all come back with `err == nil`.
`LoadConfig` therefore additionally parses the port and enforces the
1–65535 range. The nastiest of those values is `":0"`: it **binds
successfully** to a random ephemeral port, so the startup log reports
listening health endpoints, the kubelet probes the port from the
manifest where nothing answers, and the pod restarts forever for a
reason its own log denies. A listener bind failure is deliberately
non-fatal here (killing a working agent over a port conflict is a worse
outcome), so only this validation catches a bad value.

| Endpoint | Question | Fails when |
|----------|----------|------------|
| `/healthz` (liveness) | Is the register→heartbeat loop making progress at all? | `max(4× interval, 2 min)` with no progress |
| `/readyz` (readiness) | Is the agent registered AND does the backend accept its heartbeats? | no identity yet, or `max(3× interval, 90s)` with no accepted heartbeat |

**Liveness is deliberately INDEPENDENT of backend availability.** A
restart won't fix an outage elsewhere; liveness tied to a remote
dependency turns one incident into a fleet-wide CrashLoopBackOff that
outlives the incident. Progress is counted on every registration attempt
(including every backoff retry, capped at 60s) and every heartbeat
attempt — so only a genuinely stuck process trips it.

**Readiness is the operationally interesting one.** There's no Service
in front of this workload, so its failure doesn't cut anything off —
what it buys is (a) a visible, alertable NotReady state and (b) rollout
gating: with `maxUnavailable: 0`/`maxSurge: 1`, a new pod that can't
register never becomes Ready, so the rollout stalls instead of replacing
a working pod with a broken one. Identity loaded from a persisted Secret
counts the same as a fresh registration — otherwise a pod that skipped
registration would report NotReady for its entire life.

**Neither endpoint ever returns a static 200** — a static health check
is worse than none, because it turns "stuck / never registered / every
heartbeat rejected" into a green checkmark. The body (JSON) carries
counters, age, and the last heartbeat error (truncated to 256 bytes).
**Note: `kubectl describe pod` will not show that body** — the kubelet
only puts `HTTP probe failed with statuscode: <code>` into the event and
deliberately omits the response body from it (upstream Kubernetes
behavior, not independently verifiable from this repo). Read it with
`kubectl port-forward … 8081:8081` + `curl -s localhost:8081/readyz`.

`Health` **never receives or stores** the agentId or any token — the
body is readable by anything that can reach the pod IP (asserted by a
test, not just convention).

**Why HTTP, not an `exec` probe:** the image is `FROM scratch` — a
re-spawned child process wouldn't see the parent's in-memory state and
would need to build its own IPC via a file in `/tmp` to answer a
question the two HTTP handlers answer directly. A listener bind failure
is logged loudly but **is not fatal** — the agent's actual job still
works without probes, and killing a working agent over a port conflict
is a worse outcome than degraded observability.

**Why persistence exists at all.** Without it, the agent re-registered
from scratch on EVERY restart (rollout, node upgrade, OOM kill,
eviction). Registration tokens default to a 24h TTL (capped at 7 days)
on the backend side, so a restart after the token expired meant a
permanently rejected re-registration → `Fatalf` → exit 1 → **a
CrashLoopBackOff the agent could never recover from on its own.** Even a
"successful" restart also produced a new, duplicate cluster record on
the backend (server-side dedup is out of scope for this repo). Identity
is stored in a Kubernetes Secret (`internal/k8s/identity.go`), never on
disk — the pod runs with `readOnlyRootFilesystem: true` and `/tmp` is an
`emptyDir`, which doesn't survive a restart; the Secret does.

### Metrics collection (`internal/k8s/collector.go`)

Node/pod/namespace counts via `k8s.io/client-go` (`v0.31.14`, the last
version declaring `go 1.22.0` — well under this repo's `go 1.26.0`, so it
builds with no change needed). `List` with `Limit: 1` plus reading
`ListMeta.RemainingItemCount` is cheaper than pulling every object; if
the server doesn't populate `RemainingItemCount`, it falls back to a
real unbounded `List`. This only needs `list`/`watch` RBAC — no `Get` is
ever called, so the existing, already-narrowed ClusterRole in the
k8s-agent deployment needed no change.

A failure reading one resource type (e.g. `pods`) never blocks the
others and is never reported as `0` — the field is simply omitted from
the heartbeat body (`omitempty` on a `nil` pointer). The server version
(`kubernetesVersion`) is read via `Discovery().ServerVersion()` — this
needs no extra RBAC (`/version` is bound to `system:discovery` for every
authenticated caller by default).

### Secret Injection — `k8s_secret.apply` / `k8s_secret.delete`

Commands ride the heartbeat response (`commands.go`; delivery is
at-least-once, every handler is idempotent, nothing is retried locally).
The two Secret Injection handlers write or remove **one key of one
Kubernetes Secret**. They are **off by default** and gated locally on every
command, whatever the backend asks:

```text
SENCAI_SECRET_INJECTION_ENABLED     "true"|"false" (default false)
SENCAI_SECRET_INJECTION_NAMESPACES  "a,b"  — DNS labels, ≤ 50, no duplicates;
                                    kube-* and the agent's own namespace refused
```

An invalid value is **never fatal**: the feature stays off, `configError`
is logged once and sent on every heartbeat, monitoring keeps running
(`parseSecretInjectionConfig`). Enabled-with-no-namespaces and
namespaces-without-enabled are both errors, not guesses.

**Writer identity.** The agent reads the `sub` claim of its mounted
ServiceAccount token (`serviceAccountTokenPath`, a package var for tests)
and requires `system:serviceaccount:<SENCAI_NAMESPACE>:<sa>`; otherwise
the feature is disabled with a config error. The token is never logged
and its bytes are zeroed after parsing.

**The value never travels in a command.** Payloads are ids plus the pinned
`value_version` (strict decode, `v == 1`, unknown fields refused):

```text
apply  {"v":1,"secret_injection_id","namespace","secret_name","key","value_version","generation"}
delete {"v":1,"secret_injection_id","namespace","secret_name","key","generation"}
```

At execution the agent generates an X25519 key for that one command and
calls `POST /api/v1/k8s-agents/{agentId}/commands/{commandId}/secret-material`
(`X-K8s-Agent-Token`, body `{"recipient_public_key":<unpadded base64url>}`).
The answer is sealed: `HKDF-SHA256(X25519(epk, recipient), salt =
epk‖recipient_pub, info = "sencai.k8s-secret-material.v1")` → AES-256-GCM
with AAD
`v1|agentId|commandId|injectionId|namespace|secretName|key|valueVersion|generation`,
**rebuilt from the agent's own view of the command** — material for any
other command/target/version fails authentication. `TestSealGoldenVector`
pins the bytes (computed with an independent implementation); the backend
has the same test with the same constant. 4xx from that route →
`material_refused`, anything else → `material_error`. Plain `http://` is
allowed for material only to loopback or `*.svc` / `*.svc.cluster.local`
(`refused_insecure_transport`, checked before any request).

**Ownership contract** (shared with the `k8s-agent` chart's
ValidatingAdmissionPolicy — do not rename):

```text
labels      app.kubernetes.io/managed-by=sencai-agent, app.kubernetes.io/component=secret-injection
annotations sencai.space/agent-id=<agentId>
            sencai.space/writer=system:serviceaccount:<ns>:<sa>
            sencai.space/injection-keys={"<key>":{"i":"<injectionId>","g":<generation>,"v":<valueVersion>}}
            sencai.space/managed=<human notice>
type Opaque, fieldManager sencai-agent
```

Ownership is decided from **metadata only** (`SecretMetadataReader`,
client-go metadata client → `PartialObjectMetadata`) before any data is
read — the RBAC `get` verb cannot be narrowed by label, so this is what
keeps a foreign Secret's `data` field from being requested at all. The full
object is read only for a Secret already proven ours, ownership is
re-checked on that exact object, and writes carry its `resourceVersion`.

⚠️ **A metadata GET is not value-free — do not read the paragraph above as
"a customer's own Secrets never enter the agent's memory". That claim was
here, and it is false.** A `PartialObjectMetadata` transfers and decodes
**every annotation**, and kubectl's client-side apply stores a complete
copy of the object it applied — `data`/`stringData` included, in plaintext
— in `kubectl.kubernetes.io/last-applied-configuration`. For a Secret
created with `kubectl apply`, which is the common case, a foreign Secret's
values therefore do pass through this process on the metadata read.
`metadataSecretReader` narrows every read to `minimalSecretMeta` — name,
namespace, UID, resourceVersion, deletionTimestamp, the two ownership
labels, the three ownership annotations, and nothing else (last-applied
and `managedFields` included) — so nothing downstream can **propagate**
them: not a log line, not a result message, not the next piece of code.
What narrowing cannot do is prevent the transient presence in client-go's
response buffer and in the decoded object, and neither of those can be
zeroed. `trackerMetadataReader` in the tests narrows identically, so no
test can come to depend on a field production drops
(`TestMinimalSecretMeta_DropsEverythingTheHandlersDoNotUse`,
`TestSecretMetadataReader_ProductionClientNarrowsWhatItReturns`).

Writes use
**replace semantics**: data = keys listed in `injection-keys` + ours; a
key a human added is dropped (the managed annotation says so), and
kubectl's `last-applied-configuration` annotation is removed because it
can hold a plaintext copy.

| Command | Situation | Action | Code (status) |
|---|---|---|---|
| apply | Secret absent | create | `applied_created` (completed) |
| apply | owned, key ours or free | update (RV-conditioned) | `applied_updated` (completed) |
| apply | same i/g/v and equal bytes | nothing written | `already_current` (completed) |
| apply | stored generation > command's | no fetch, no write | `superseded_noop` (completed) |
| apply | not Sencai-labelled / other writer | untouched | `refused_not_owned` (failed) |
| apply | other agent registration | untouched | `refused_foreign_agent` (failed) |
| apply | key held by another injection | untouched | `refused_owned_by_other_injection` (failed) |
| apply | ownership map unparseable/missing | untouched | `refused_corrupt_ownership` (failed) |
| apply | Secret terminating | untouched | `refused_terminating` (failed) |
| delete | Secret absent, or no entry for the key | — | `already_absent` (completed) |
| delete | foreign Secret | untouched | `not_owned_left_untouched` (completed) |
| delete | key held by another injection / newer generation | untouched | `key_not_owned_left_untouched` (completed) |
| delete | ours is the only key | Delete with UID+RV preconditions | `deleted` (completed) |
| delete | other managed keys remain | remove key, update | `key_removed` (completed) |

Local-gate refusals (`refused_disabled`, `refused_namespace_not_allowed`,
`refused_protected_namespace`, `refused_invalid_payload`) touch nothing
— no API call, no material fetch. Kubernetes errors map to
`kube_forbidden`, `kube_too_large`, `kube_namespace_missing`,
`kube_conflict`, `kube_error`, `timeout`.

**Result messages** are always `"<code>: <text>"` (codes =
the backend's allow-list, `TestSecretResultCodesAreOnTheBackendAllowList`),
one line, ≤ ~560 bytes. The text never holds the value, its length or a
hash; the connection token is stripped, and so is **every value the
handler holds**, raw and in standard base64 — not just this command's
one. That matters because an admission webhook's denial can quote
anything from the request or from `oldObject`: `updateOwnedSecret` and
`removeOwnedKey` therefore redact a failure's text against every value the
Secret held when they read it (another injection's keys, a key a human
typed in, and on the delete path our own value, which that command never
fetched), before the deferred zeroing runs
(`TestSecretWrites_RedactEveryValueTheSecretHeld`). Short values
over-redact ordinary words in the message; accepted.

Zeroing is **best-effort hygiene for the values this handler holds**, not
a guarantee — the earlier phrasing ("every Secret value read back are
zeroed") promised more than the code can do. Zeroed: the decrypted value,
the derived key, the shared secret, the `Get`'s data map, and the copy the
API server returns from a Create/Update, which carries every value and was
previously discarded unread (`TestSecretWrites_ZeroTheApiServersCopyOfTheValue`
covers all three write sites). Not zeroable, and not claimed: client-go's
request and response buffers, and anything the Go runtime copied on the
way.

`deleteManagedSecret` reads no data of its own, so a webhook that denies
the **DELETE** and quotes `oldObject` is redacted only because
`removeOwnedKey`'s deferred redaction wraps that branch too (measured, not
assumed — `TestSecretWrites_RedactEveryValueTheSecretHeld`'s third case).
A future "delete a Secret we never read" path would have nothing to redact
against; that is the shape to watch for.

A panic inside a secret handler is reported without its
panic value. ⚠️ **Never wire klog's verbosity flags into `cmd/k8sagent`**:
client-go logs full request bodies at `-v=8` and above, and a Secret
create/update body is the value in base64. Today no klog flag is ever
registered or parsed, so verbosity is fixed at 0 — keep it that way. `TestSecretCommands_NeverLogTheValue` and
`TestRun_DeliversASecretEndToEnd` assert on captured log bytes and every
reported result.

**Capability report.** Every heartbeat carries
`"secretInjection":{"protocol":1,"enabled","namespaces":[{"name","ready","reason"}],"rbacSelfCheck":"ok"|"partial"|"unavailable","configError"}`
— always present from this binary (an agent that omits it is "not
supported" to the backend). Per namespace: `Namespaces().Get` plus one
SelfSubjectAccessReview for each of get/create/update/delete on secrets;
refreshed every 5 minutes inside a 10 s budget, resuming where a budget
ran out. A cluster that forbids SelfSubjectAccessReview reports
`rbacSelfCheck:"unavailable"` and its namespaces `ready:true` with a reason
starting `unverified` (fail-open but visible); a namespace the API says is
missing is never ready. The report is advisory — the local allow-list and
the Kubernetes API's own RBAC are the gates.

**RBAC it needs** (the `k8s-agent` chart creates it per opted-in
namespace): a Role with `get, create, update, delete` on `secrets`. Never a
ClusterRole, never `patch/list/watch`. SelfSubjectAccessReview needs no
grant.

### Traffic switching (`internal/k8s/traffic.go`, CLOUD-36)

`k8s_traffic.switch` / `k8s_traffic.rollback` accept only a signed envelope (profile k8s of `internal/fleetsig`) and only for objects on the local allowlist (`SENCAI_TRAFFIC_ALLOW`). Facts a reader trips over:

- A weight that is missing or not an integer is refused (Traefik reads a missing one as 1). Weights are not percentages: a rollback restores whatever was recorded.
- A rollback must carry the deployment that made the switch (annotation `sencai.space/last-deployment`); another deployment is `refused_binding`.
- A switch checks the EndpointSlices of every Service that gets traffic and restores weights AND annotations when one has no ready address.
- **Revocation of a command key does not reach this agent** (the `trust_update` store is in memory and the backend sends no such command to k8s agents). The answer to a compromised command key is a new agent image. Do not present it as revocable.
- **RBAC cannot narrow an `update` to a field**: the chart's ValidatingAdmissionPolicy (`trafficSwitch.admissionPolicy`) limits this agent's ServiceAccount to changing weights; on a cluster without the API (below Kubernetes 1.30) a compromised agent token can rewrite the whole spec of an allowlisted TraefikService.

### Cluster inventory (`internal/k8s/inventory*.go`; VM-301, off by default)

Contract: "cluster inventory" (M3). With `SENCAI_INVENTORY_ENABLED=true` the in-cluster agent lists nodes,
namespaces, network policies, running pods (aggregated to workloads with their container images), ingresses and
optionally RBAC bindings and Argo CD Applications, **projects them down to an allowlist**, and uploads the result on its
own endpoint and cadence. With the feature off there is no goroutine and no request, and the heartbeat's `inventory`
report says `enabled:false`.

```text
SENCAI_INVENTORY_ENABLED         "true"|"false" (default false)
SENCAI_INVENTORY_INTERVAL        seconds 60..86400 (default 900)
SENCAI_INVENTORY_SECTIONS        comma list of nodes,namespaces,networkPolicies,workloads,ingresses,rbac,argo
                                 (default: the first five; unset = default, set but empty = config error)
SENCAI_INVENTORY_NAMESPACES_ALLOW / _DENY   comma lists, <= 50 each; an entry is an exact DNS-1123 label or a prefix
                                 of [a-z0-9-] + one final `*`; deny wins; repeats are ignored
SENCAI_INVENTORY_DRY_RUN         off (default) | summary | print: log what would be sent, send nothing
```

A bad value never crashes the agent: inventory stays off and the reason travels in the heartbeat's
`inventory.configError` (`parseInventoryConfig`, same discipline as Secret Injection).

**The security boundary is the projection, not RBAC** (`inventory_project.go`). A LIST of pods returns full Pod objects
(env values, args, volumes, secret references, annotations, and with `kubectl apply` the whole applied manifest in
`last-applied-configuration`). The API's JSON is decoded into structs that have **no field** for any of that, so it is never
decoded, retained, serialised or logged. `labelSubset` keeps only the keys of the package-level `closedLabelKeys`
(6 keys), `presenceSet` records only whether `cpu`/`memory` requests exist, `countOnly` records an array's length.
`spec.nodeName` is read only to look up the node's platform and never stored. Nothing in the inventory path may import
`k8s.io/api/*` or the typed clientset (`TestInventoryFilesDoNotImportCoreV1`); `inventory*.go` never mentions
`Health` (`TestInventoryFilesDoNotTouchHealth`, decision D-26: a failing inventory must not restart a healthy heartbeat
loop). Adding a field to a projection struct, the closed label set or a wire type is a reviewed change to what leaves the
customer's cluster: `TestProjectionStructsHaveNoForbiddenFields`, `TestLabelSubsetKeepsOnlyAllowedKeys` and
`TestWireFieldNamesGolden` (`testdata/inventory-wire-fields.golden.txt`, regenerate with `-update-wire-golden` and read the diff)
are the tripwires, and `TestProjectionNeverLeaks` / `TestProjectionIgnoresInjectedKeys` run the **real** pipeline (a real
client-go REST client against an httptest API server, the real runner, a capturing backend) over `testdata/kubeapi/*.json`,
where every secret-shaped value is a `CANARY-` string and the test reads the canary list from the fixtures themselves. As
with `secretmeta.go`, the honest limit: response pages pass through process memory in a buffer; the guarantee is about
what is decoded, retained, serialised and logged, not about which bytes the process ever held.

**Reads** go through `kubeReader` (`inventory_kube.go`): `Discovery().RESTClient()` + `Stream` with an explicit
`Accept: application/json` (verified on client-go v0.31.14 against an httptest API server, `TestRESTReaderSendsJSONAcceptAndQuery`;
not against a real API server), own pager with `limit`/`continue` and **no** `resourceVersion` (`resourceVersion=0` would
ignore `limit`), pod pages of 250, each page read through `io.LimitReader` and capped at 32 MiB, 30 s per page, 5 min per
cycle. **Collectors must use `listAll`, not `ListPages`**: a 410 Gone restarts the list from the beginning at most twice (the
collector's `reset` func discards what the abandoned pass accumulated), then the section is `error`/`gone_exhausted`. A
failed list sends **no** records of that section; a missing permission is `forbidden:<resource>`, never "clean". Pods are
listed per allowed namespace when the allow list is all exact names (denied pods never enter memory), otherwise cluster-wide
with `metadata.namespace!=x` selectors for exact deny entries; the client-side filter **always** runs as well.

**Wire** (`inventory_wire.go`, `inventory_chunk.go`): `POST /api/v1/k8s-agents/{id}/inventory` with phases `begin`
(`contentHash`, `snapshotId`, per-section status and counts, `namespaceFilter.hash`, `cluster.uid`), size-capped `chunk`s
(700 KiB, <= 200, a record is never split) and `commit`. All limits of design §4.6.4 are enforced in one place,
`sectionResult.applyLimits`, for every collector: an invalid record (too long, control characters) is **omitted, never
shortened**, an over-limit section keeps its sorted prefix, and either makes the section `partial` (the backend does not
sweep a partial section, so a dropped record can never look like a fixed one). `contentHash` (§4.6.3) leaves out every
`pods` member, so a replica count flapping does not make an unchanged cluster look changed; `TestContentHashMatchesGolden`
reproduces the golden's hash from its records. The two shared fixtures `testdata/cluster-inventory-v1.golden.json` and
`testdata/image-ref-vectors.json` must stay **byte-identical** to the copies in `sencai-backend` (their sha256 is pinned in
`TestGoldenFixturesArePinned`).

**Runner** (`inventory.go`): own goroutine and ticker (interval +-10 %, first run 30..90 s after the credentials appear),
credentials from the `credentialHolder` that `Run` fills after every registration, re-registration or reuse of a persisted
identity, read again for **every request** (a rotated token is used at once; a 404 from the backend never makes the runner
re-register, only the heartbeat decides that). Reactions to answers (§4.7, `react`): 404 from sencai-backend = token
suspect (retry in 60 s, doubling to the interval); an answer that is not sencai-backend's, 404/405 or a 2xx web page =
transient (2 s doubling to 60 s, the fifth in a row sleeps 30 min and logs once); 501 `inventory_disabled` and 400
`unsupported_protocol` sleep 60 min; 429 honours `Retry-After` (cap 15 min); 409 aborts to the next tick; 503
`schema_unavailable` sleeps 10 min; 413/422/other 4xx back off up to the interval; 5xx/network/timeout are retried three
times (1, 3, 9 s +-25 %) and then the cycle is aborted. There is no disk spool: the next cycle sends fresh state. A panic is
contained per collector and per cycle and logged **without** its value.

**Heartbeat capability report**: every heartbeat carries `"inventory": {protocol, enabled, intervalSeconds, sections,
namespaceFilter{mode,allowCount,denyCount}, dryRun, configError, last{result,at,durationMs,records,bytes,chunks,error}}`
(`InventoryReport`; the filter's names and hash are never reported). `last.error` is a short code, e.g. `backend_503`,
`timeout`, or `workloads:forbidden:pods` when a cycle was sent but a section was not complete. `BackendClient.Heartbeat`
gained one parameter for it; an older backend decodes the heartbeat leniently and ignores the member.

**Network policies, ingresses and RBAC bindings (VM-302).** Three more collectors, same rules as the first three:
`listAll` only (a direct `ListPages` call fails `TestInventoryCollectorsDoNotCallListPagesDirectly`), a failed list sends
no record, a missing permission is `forbidden:<resource>`, the namespace filter is applied by the list plan
(`inventory_nslist.go`: one list per allowed namespace for an exact allow list, `metadata.namespace!=x` selectors for exact
deny entries) **and** again on every object client-side. The projection structs live in the collector's own file and are
allowlists:

- `networkPolicies` (`inventory_netpol.go`): ONE record per inventoried namespace, `policies: 0` for a namespace with no
  policy, so "none" is distinguishable from "not looked at". It therefore lists namespaces too (`/api/v1/namespaces`,
  names only, already granted) and a failure of that list fails the section. Decoded: `metadata.namespace`, whether
  `podSelector.matchLabels`/`matchExpressions` are empty (`objectCount`/`countOnly`: a number, never the keys or values),
  `policyTypes`, and the LENGTH of `ingress`/`egress`. Never the name, labels, annotations, CIDRs, ports or selectors.
  Default-deny: an all-selecting policy with `Ingress` (resp. `Egress`) among its types (policyTypes empty = `Ingress`, plus
  `Egress` when it has egress rules) and no ingress (resp. egress) rule. Whether the CNI enforces policies is not claimed.
- `ingresses` (`inventory_ingress.go`): namespace, name, `spec.ingressClassName` (the legacy `kubernetes.io/ingress.class`
  annotation is NOT read), de-duplicated hostnames, and TLS entries with their hosts and the secret NAME. No annotations
  (they carry snippets and auth URLs), paths, backends or status; no Secret is read. Lists are bounded while built (one past
  the limit is kept so `applyLimits` omits the record and marks the section partial; a host list is never shortened).
- `rbac` (`inventory_rbac.go`, opt-in): all four lists must succeed (a binding's tags come from the role it references).
  A role's `rules` are decoded **straight into a set of risk tags** (`roleRisks`, a bit set) and are not retained;
  `resourceNames` is reduced to its length; labels, annotations and `aggregationRule` are never decoded. Tags per §4.5.4
  (`wildcard_all`, `wildcard_verbs`, `wildcard_resources`, `secrets_read`, `pods_exec`, `impersonate_escalate`,
  `nodes_proxy`, `cluster_admin`, `anonymous_subject`, `broad_group_subject`); `wildcard_all` does NOT hide `secrets_read`
  and `pods_exec` (they are independent conditions on the same rule). Two spellings beyond the contract's table are matched
  because Kubernetes' own matcher accepts them: `*/exec`, `*/attach` (as `pods/exec`, `pods/attach`) and `*/proxy` (as
  `nodes/proxy`). A binding is reported only with a tag other than `broad_group_subject`. **Nothing is skipped on the
  strength of a `system:` prefix alone** (`isBootstrapBinding`): `cluster-admin` only while its one subject is Group
  `system:masters`; the four default broad-group bindings (`system:basic-user`, `system:discovery`,
  `system:public-info-viewer`, `system:service-account-issuer-discovery`) only while their role has no risk tag; any other
  `system:x` binding whose roleRef carries that name only without anonymous/broad subjects **and** with every subject a
  system identity (`systemIdentity`): a ServiceAccount of `kube-system` (also spelled as User
  `system:serviceaccount:kube-system:<name>`; the same spelling for any other namespace is NOT one), one of the three
  component Users `system:kube-scheduler`, `system:kube-controller-manager`, `system:kube-proxy`, or Group `system:masters`,
  `system:nodes`, `system:bootstrappers` and `system:bootstrappers:<...>`. **A name that merely starts with `system:` is
  none of these** (`system:foo`, `system:ci-admins`, `system:serviceaccount:app:evil` are all reported), so a human added to
  `system:node` or `cluster-admin` bound to `system:authenticated` is reported. The three Users and the Groups are from the
  Kubernetes documentation, not read from a live cluster (design UNVERIFIED 19): a distribution with other default
  identities (k3s' own users, GKE's) is reported as noise until a name is added, never hidden. A deliberately mimicked bootstrap binding stays invisible
  (accepted in the contract: that actor already owns the cluster). Subjects of an excluded namespace are masked
  (`{kind, namespace: "excluded", name: "excluded"}`), and so are the two spellings that carry a namespace inside the NAME
  (Group `system:serviceaccounts:<ns>`, User `system:serviceaccount:<ns>:<name>`, masked to name `excluded`); duplicates collapse after
  masking; at most 50 subjects, sorted before the cut, `subjectsTruncated` when more or when a subject had to be dropped.
  A binding that cannot be one (bad `roleRef` kind, no name) is dropped and makes the section `partial`
  (`record_invalid`) so a dropped binding never reads as a clean one. Names of cluster-scoped objects (ClusterRole,
  ClusterRoleBinding, roleRef) are sent as they are, also when they contain the name of a denied namespace.

- `argo` (`inventory_argo.go`, opt-in, VM-303): Argo CD Applications of `argoproj.io/v1alpha1`. Decoded: name, namespace,
  `spec.project`, the first source (`spec.source`, else `spec.sources[0]`) `repoURL`/`targetRevision`/`path`,
  `spec.destination.namespace`, whether `spec.syncPolicy.automated` exists (`objectPresent`, a bool), `status.sync.{status,revision}`
  and `status.health.status` (outside Argo CD's vocabulary: `Unknown`). **Never decoded:** `helm` (values, valuesObject,
  parameters), `kustomize`, `plugin` env, `directory`/jsonnet, later sources, annotations, `status.resources`, `operationState`
  (`TestArgoNeverDecodesHelmValues` plants canaries in all of it). `repo` goes through `sanitizeRepoURL`: scheme, user info, query and
  fragment removed (`git.example/x.git`), and it **fails closed** - when the user info cannot be located (a raw `/`, `?` or `#` in
  the password) the repository is omitted, never guessed. A destination namespace the filter excludes is sent as `excluded`; an
  Application in an excluded namespace is not a record. A 404 on the list path is `not_installed` (a missing CRD: complete, no
  records), a 403 `forbidden:applications`.

All seven sections now have a real collector. The chart/manifest side (the optional second ClusterRole, values) lives in
`k8s-agent` (chart 0.8.0).

Tests: `inventory_wire_test.go` (golden round trip, hash, limits, field-name golden), `inventory_image_test.go` (shared
vectors), `inventory_config_test.go`, `inventory_project_test.go`, `inventory_collect_test.go` (derivations, merge rules,
filters, platform), `inventory_kube_test.go` (pager against a real client-go REST client), `inventory_chunk_test.go`,
`inventory_runner_test.go` (every reaction row), `inventory_leak_test.go`, `inventory_run_test.go` (heartbeat report and a
whole `Run`), `inventory_scale_test.go` (10 000 pods; skipped with `-short`). VM-302/VM-303 add `inventory_netpol_test.go` (default-deny table, one record per
namespace, list plan, failures, 410 restart, the projection walk), `inventory_ingress_test.go` and `inventory_rbac_test.go` (every risk tag, the bootstrap
filter in both directions, masking, the 50-subject cut, every list must succeed), the fixtures `testdata/kubeapi/{networkpolicies,ingresses,clusterroles,clusterrolebindings,roles,rolebindings}.json`
(and `argo-applications.json` for `inventory_argo_test.go`) with `CANARY-` strings in every field the allowlist must not reach, and the same canaries in `TestProjectionNeverLeaks` / `TestProjectionIgnoresInjectedKeys`.

### Testing

`internal/k8s/*_test.go` — HTTP contract via `httptest.Server` (exact
shape of requests/headers, 404/401/403→re-register, permanent-vs-
transient registration failures), Kubernetes via
`k8s.io/client-go/kubernetes/fake` (counting logic,
partial-failure-never-zeroes-other-fields, server version).
`identity_test.go` covers `LoadIdentity`/`SaveIdentity` in isolation
(missing/partial/foreign-namespace Secret, create-vs-update).
`agent_test.go` covers a full `Run()` cycle end-to-end via fake clients:
stored identity → no `/register` call; missing identity → registration +
a write to the Secret with the right content; heartbeat 404 → identity
discarded + re-registration + Secret overwritten; repeated 404 never
causes an infinite loop (bounded attempts, verified by the number of
`/register` calls, not just a timeout); `connectionToken` never shows up
in captured log output (asserted against buffer contents, not just that
the code "doesn't log it").

Secret Injection: `secretinject_test.go` (every row of the table above,
redelivery, local gates, invalid payloads, Kubernetes error mapping,
the leak test over captured log + reported results), `material_test.go`
(material route wire shape, redirect refusal, transport rule, AAD
mismatch, refusals, sanitized errors, fresh key per delivery),
`seal_test.go` (`TestSealGoldenVector`, every AAD field bound, malformed
inputs), `capability_test.go` (SelfSubjectAccessReview ok / partial /
unavailable, missing namespace, cache, budget resume, SA-token parsing,
config error keeps heartbeating, one full `Run()` delivering a Secret end
to end). The fakes: an `httptest` backend that seals with the real
construction (`sealMaterialForTest`), the fake clientset, and
`trackerMetadataReader`, which reads through the fake's object tracker
so a test can assert that no full Secret read happened. The production
`metadataSecretReader` is exercised against client-go's metadata fake.

---

## Supply-chain security

### Distribution: private repo + public download mirror

**The `sencai-agent` source repository is private.** What ships to
customers is the **build**, not the source: signed binaries,
`checksums.txt`, `.sig` signature files, `cosign.pub`, and `install.sh`
are mirrored to a public Hetzner Object Storage bucket on every tagged release. That mirror
is the only way a customer actually obtains this agent — the release of the
CI project is not anonymously downloadable, which is the reason this mirror
exists at all.

`install.sh` and this document both point at the public bucket
`sencai-agent-downloads` on Hetzner Object Storage
(`https://sencai-agent-downloads.hel1.your-objectstorage.com`, moved from GCS on 2026-11-05), which
`.gitlab/ci/release.yml` mirrors on every tagged release — it's where the binaries,
`checksums.txt`, `.sig` files, and `cosign.pub` all live together for a
single place to verify from. Layout: `/v<version>/<artifact>` plus a
copy in `/latest/` (binaries, `checksums.txt`, `.sig` files,
`cosign.pub`, `install.sh`).

⚠️ **A handful of infrastructure identifiers are named outright in this
document, in `install.sh`, and in the repo's own history** — the
bucket name above, the KMS key path and the release signer's
service-account email below. That's deliberate: they're the trust
anchors a customer verifies a downloaded binary against, not leaked
secrets. Both the Workload Identity Federation binding and the
`principalSet` on the signing service account are pinned to
the CI project path on protected refs
(the one-time setup is an owner step, see `RELEASE.md`, section 1), and no actual
secret (a key, a token) lives in this repo or its history — only a
bucket name, a key path, and a service-account email with no key
attached.

The one-time GCP setup needed for the release to be able to sign at
all (a Workload Identity Federation pool/provider, a service account,
IAM grants; internal documentation) and the CI variables are in `RELEASE.md`, section 1.

### CI/CD — cosign (KMS key-based) + SBOM

`.gitlab/ci/release.yml` runs for a `v*` tag pipeline, or for a manual pipeline with the variable `VERSION`.
**Use the manual pipeline on the tag:** every commit in this repo carries the skip-CI directive, and GitLab starts no
pipeline for a push whose commit message has it, a tag push included (this is why `v0.1.0` and `v0.2.0` never produced a run).
`RELEASE.md`, section 2, has the command.

Steps:

1. Cross-compile for linux/amd64 and linux/arm64 (`CGO_ENABLED=0`),
   version injected via
   `-ldflags -X github.com/sencai/sencai-agent/cmd.AgentVersion=<tag>`.
2. `sha256sum` manifest `checksums.txt`.
3. Authenticate to GCP (GitLab `id_tokens` OIDC token, Workload Identity
   Federation; the CI variables are listed in `RELEASE.md`, section 1).
4. `cosign sign-blob --yes --key gcpkms://...` (key-based, **not**
   keyless) — the signing key lives in GCP KMS:
   `projects/sencaispace/locations/europe-west3/keyRings/sencai-release/cryptoKeys/agent-signing/cryptoKeyVersions/1`
   (EC_SIGN_P256_SHA256). Every binary and `checksums.txt` gets a
   `.sig`; `cosign public-key` exports the matching public key as
   `cosign.pub` (no `.pem` certificate — key-based signing doesn't
   generate a Fulcio cert). **Why key-based, not keyless:** two
   independent reasons. First, this repo is private — keyless signing
   would publish the repo/workflow identity to the public Rekor
   transparency log, which a private repo's CI shouldn't do. Second,
   independent of repo visibility, `cosign.pub` is a stable trust anchor
   a customer downloads once and pins (`--key cosign.pub`), whereas
   keyless verification needs an online Rekor and a certificate-chain
   check on every single verification — a worse property for a binary
   that gets verified repeatedly on production hosts.
5. `syft` (pinned, SHA-256 checked) generates `sbom.spdx.json` (SPDX format).
6. The Docker image is pushed to the project's private container registry as `sencai-agent:<tag>` (and the Kubernetes agent as `sencai-agent/sencai-k8s-agent:<tag>`).
7. Artifacts (binaries, `checksums.txt`, `.sig`, `cosign.pub`,
   `install.sh`) are uploaded to the Hetzner mirror
   (`https://sencai-agent-downloads.hel1.your-objectstorage.com`) under `/<version>/` and `/latest/`.

Verifying a downloaded binary (key-based — needs `cosign.pub`, not
`--certificate`):

```bash
cosign verify-blob \
  --key cosign.pub \
  --signature sencai-agent-linux-amd64.sig \
  sencai-agent-linux-amd64
```

`install.sh` performs this verification itself, against the key pinned
inside the script, and it is mandatory: with `cosign` on the host it
runs `cosign verify-blob`, otherwise the same ECDSA/SHA-256 check with
`openssl dgst -verify` (needs `openssl` and `base64`); a missing or
failing signature aborts the install. A host with neither verifier is
**refused before anything is downloaded** (the checksum comes from the
same bucket as the binary, so it does not prove who built it) unless
the operator says `--insecure-unsigned` (or `SENCAI_INSECURE_UNSIGNED=true`),
which prints a loud warning and installs on the checksum alone. That
flag only covers "no verifier"; it never excuses a signature that fails.
The script itself is fetched from the same bucket, so since VULN-71
(2026-11-30) the install command does not pipe it into a shell: it downloads
it to a private directory, runs `sha256sum -c` against the SHA-256 the
platform issues (sencai-backend `internal/releaseresolver` takes it from the
`install.sh` line of the release's `checksums.txt` only after that file's
signature verifies against the pinned `cosign.pub`), and only then runs it.
Whoever can write to the bucket can replace the script but cannot sign
`checksums.txt`, so the root of trust for the pinned key in `install.sh` is
the platform, not the download location. Residual risk: replaying an older,
genuinely signed release (the hash then matches an older script).

### Self-update with ring rollout

`internal/update/updater.go` implements (actually wired up as of a
later release — `CheckAndApply` used to be a permanent stub that logged
the version/ring and always returned `(false, currentVersion, nil)`):

- **`RingAssignment(agentID)`** — assigns the agent to a ring group (10
  / 50 / 100%) based on the first byte of `agent_id`. Ring 10 gets the
  update first.
- **`VerifyChecksum(path, expectedHex)`** — SHA-256 verification of the
  downloaded binary before it's deployed.
- **`AtomicReplace(execPath, newBinaryPath)`** — atomically replaces the
  binary via `os.Rename`; keeps a backup at `<path>.bak` for rollback.
- **`Rollback(execPath)`** — restores the backup if the health check
  fails.
- **`CheckAndApply(ctx, targetVersion, ring)`** — the actual
  implementation: downloads `sencai-agent-linux-<arch>` +
  `checksums.txt` from the same public mirror `install.sh` uses
  (`update.DownloadBaseURL`, a `var`, not a `const`, so tests can
  redirect it), verifies SHA-256 (fail-closed — a missing/mismatched
  checksum means no swap), then verifies the release signature
  (mandatory, see "Update trust" below), only then
  health-checks the downloaded binary (`<binary> --version` must
  contain `targetVersion` — cobra's built-in `--version` flag satisfies
  this automatically, because the release build injects `AgentVersion`
  via ldflags), only then calls `AtomicReplace`, and health-checks again
  in place — on failure it `Rollback`s and returns the error to the
  caller (never a silent partial success). `targetVersion` is never
  discovered on its own — it always comes from either a server-push
  `update_available` message (`internal/ws/client.go`'s
  `handleUpdateAvailable`, see the JSON formats below) or from
  `sencai-agent update --version <version>` for manual/offline use.
  `ring` is informational/audit-only (it gets logged) — the caller (a
  gateway push, or an operator via the CLI flag) already selected this
  specific instance, so `CheckAndApply` doesn't re-check the ring as a
  second gate.

**Update trust (changed 2026-10-25).** The agent runs as root on customer
hosts and replaces itself, so `CheckAndApply` is strict, in this order:

1. `targetVersion` must match `^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$`
   (`update.ValidateTargetVersion`, at most 64 characters) BEFORE any network
   I/O — it is concatenated into the download URL, so `..`, `/`, `?` must never
   get that far. agent-gateway applies the same regex before it pushes
   `update_available`.
2. A version LOWER than the running one is refused (`update.ErrDowngrade`; semver
   ordering, prerelease below its release, `v` prefix optional) unless
   `SENCAI_AGENT_ALLOW_DOWNGRADE=true` is in the service's environment or
   `sencai-agent update --allow-downgrade` is used. This stops a replayed old —
   validly signed, but vulnerable — release from being pushed to the fleet. The
   same version (in any spelling) is a no-op that downloads nothing.
3. The binary and `checksums.txt` are downloaded and the SHA-256 is checked.
4. The `.sig` (base64 DER ECDSA over the SHA-256 of the binary, what `cosign
   sign-blob --output-signature` writes) is verified IN-PROCESS against the
   public key compiled into THIS binary (`internal/update/cosign.pub`,
   `go:embed`; GCP KMS `agent-signing`, EC P-256). No `cosign` binary is needed
   on the host. The key is never downloaded: a key served next to the binary
   proves nothing. A missing `.sig`, a build without a usable key, or a
   signature that does not verify makes the update FAIL.
   `SENCAI_AGENT_ALLOW_UNSIGNED_UPDATE=true` waives only the first two (no
   signature published / no key in the build), logs a WARNING on every use and
   is meant for development hosts; a signature that is present and wrong is
   fatal even with it.
5. Only now is the downloaded file executed (`--version` healthcheck), then
   swapped in; a failing post-swap healthcheck rolls back.

`cosign.pub` may hold several PEM public keys (key rotation: ship a release
that pins old+new, then sign with the new key). `TestEmbeddedKeyIsUsable` and
`scripts/check-pinned-key.sh` (CI and `.gitlab/ci/release.yml`) fail a placeholder or a key
that is not the one KMS exports. `SENCAI_AGENT_ALLOW_UNSIGNED_UPDATE` and
`SENCAI_AGENT_ALLOW_DOWNGRADE` are read from the agent's own environment (a
systemd drop-in) — the gateway cannot send them — and only the exact value
`true` enables them.

The `sencai-agent update` command requires a locally granted
`agent:update` capability (deny-by-default, same discipline as
`runbook:execute`/`exec`/`quarantine:*`) — without it, it refuses to
run. After a successful server-push update (`update_available`), the
process exits cleanly on its own (`errUpdateApplied` sentinel, a mirror
of `errRevoked`), so systemd's `Restart=always` brings it back up
already running the new binary from disk.

### Capability whitelist (deny-by-default)

`internal/whitelist/whitelist.go` defines a fixed list of allowed
capabilities. `ws/client.go` filters every `capabilities_update`
server-push message through `whitelist.CheckCapability()` — capabilities
not on the list are dropped and logged as a warning.

Allowed capabilities (complete list):

```text
monitor, monitor:metrics, monitor:processes, monitor:services
patch_management:scan, patch_management:apply, patch_management:gate
inventory:scan
cis:scan
log_shipping:system, log_shipping:app
agent:update, agent:status
runbook:execute
exec
quarantine:isolate, quarantine:release
probe
secret:deliver
shell
```

Everything else is implicitly denied. Extending the whitelist requires a
security review.

**What the whitelist does not protect against.** It limits the
*vocabulary* the control plane can use, not its *authority*. Several
entries are code execution by design (`exec` is root remote exec,
`runbook:execute`, `probe`, `secret:deliver`), and which of them the agent
holds is decided by capabilities that arrive from agent-gateway in the
enrollment response and in `capabilities_update` frames without a
signature. Whoever controls the gateway or the backend can therefore grant
`exec` and run anything; the package comment used to claim the opposite.
Signed commands and capabilities (see "Signed commands" below) are the answer;
they are in this agent, but the compiled-in command key is a bootstrap key nobody
can sign with and the backend's signer is not in use in production, so until the
production command key is in place `FLEET_DISPATCH_ENABLED` staying closed in
production is what compensates.

**`probe` differs from `patch_management:scan`/`inventory:scan`/`cis:scan`
above:** for those, the local scan always runs — the capability only
gates whether the result gets sent. For `probe`, the capability gates
the EXECUTION itself — without a granted `RunDueProbes`
(`internal/ws/client.go`), it never calls `probe.Execute`, no matter
what's in `cfg.Probes` (see "Custom probes" below). `probe` is also
deliberately a separate capability from `exec` — `exec` is documented as
a coarse-grained "root remote exec" with no secondary whitelist, while
probe can only run a binary from `internal/probe.AllowedBinaries` (a
fixed, compile-time set — `docker`, `kubectl`, `systemctl`,
`journalctl`, `cat` restricted to `/etc/os-release`, `dpkg-query`,
`rpm`). Extending that set requires a new agent release, not a
runtime/server-side change.

**The binary allowlist is only half of it — each binary also has an
argument policy** (`internal/probe/argpolicy.go`, enforced by
`ValidateDefinition` on `probes_update` AND again in `Execute`). A bare
binary name used to be enough, which handed a probe author root execution
(`docker run -v /:/host --privileged`, `docker -H tcp://...`, `kubectl exec`,
`kubectl get -o go-template-file=/etc/shadow`, `systemctl restart`,
`rpm --eval '%(id)'`, `rpm -e`, `journalctl --vacuum-size`). Now the first
argument must be a read-only subcommand (docker: `ps inspect images version
info`; kubectl: `get describe version`; systemctl: `is-active is-enabled
is-failed status show`), every flag must be on that binary's list (nothing
that redirects the tool: `-H`, `--host`, `--config`, `--context`,
`--kubeconfig`, `--server`, `--root`, `-D`, `--file` ...; no `--`), flag values
and positionals must be plain tokens (no leading `-`, no shell metacharacters,
no control characters, at most 32 arguments / 512 bytes each), `kubectl -o`
accepts only built-in formats and inline templates (the `*-file=` forms read
arbitrary files), `rpm` must be in query mode (`-q ...`) or be exactly
`--version`, and `rpm --queryformat` may not contain `%(`. Anything not on a
list is rejected and the definition is dropped with a log line, like an
unlisted binary. Growing a list needs a new agent release.

**`log_shipping:system`/`log_shipping:app` — actually enforced as of a
later release; before that they existed in the whitelist but nothing
checked them.** `internal/logshipper.RunShipper` (specifically
`shipOnce`, split out for testability) re-reads `cfg.Capabilities` on
every cycle (a live pointer shared with `ws.Client`, so a
`capabilities_update` delivered at runtime takes effect without a
restart) — `log_shipping:system` gates collection from journald
(`CollectJournal`), `log_shipping:app` independently gates collection
from files (`CollectFiles`), symmetric to how `quarantine:isolate`/
`quarantine:release` don't grant each other. **`config.LogShippingEnabled`
(`log_shipping_enabled` in config.yaml) is also actually read as of the
same change** — ANDed with a non-empty `cfg.LokiURL` (previously,
shipping was gated only by `LokiURL != ""`, and the
`LogShippingEnabled` field had no effect at all).

**`agent:update` — actually enforced as of a later release** (see
"Self-update with ring rollout" above) — both the CLI `sencai-agent
update` and the server-push `update_available` path refuse to proceed
without this grant.

**`agent:status` — deliberately left UNGATED, a decision, not an
oversight.** `sencai-agent status` is a purely local, read-only
diagnostic command (config, cert validity, TCP-dial reachability of the
gateway) run with privileges that already require root/shell access on
the host — so gating it wouldn't deny anything exploitable remotely, and
the default capability set after enrollment is `["monitor"]`
(`agent:update`/`agent:status` aren't granted automatically), so gating
this specific CLI command would break it for literally every freshly
enrolled agent with no security benefit (nothing leaves the host via
`status`). If a genuine remote "status report" feature is ever built
(none exists today — the capability was purely aspirational), this
capability is ready for it; gating the local CLI printout itself without
such a real target would be a regression, not a fix.

**`secret:deliver` — host secret delivery, in the whitelist since
2026-09-14 and wired to the WebSocket the same day; never yet run against a
real agent-gateway, sencai-backend or systemd host.** It is the capability for writing a
Secret Injection value of type `file` or `env_var` onto this host (host
secret delivery contract v2, §5). It is deliberately narrow and is **not**
`fs:write`, which stays banned: it may write only (a) files strictly under
path prefixes that the host's own policy file
`/etc/sencai-agent/secret-delivery.yaml` allows (a file the agent only ever
reads — never `config.yaml`, which the agent rewrites on every
`capabilities_update`), minus a compiled-in denylist, and (b) Sencai-owned
EnvironmentFiles plus a runtime drop-in for systemd units that same local
policy allows. Treat it as equivalent in sensitivity to `exec`.

What exists today in `internal/secretdelivery` — first the foundations, each
pinned by tests against bytes an independent implementation produced:

- `validate.go` — the shared §3.3 rules (document ids, file paths and the
  42-entry hard denylist, modes, owner/group, units and their denylists,
  env var names and their denylists, restart policies) and
  `CanonicalListHash`; `TestHostListHashes` pins all five lists to the
  hashes sencai-backend and the frontend pin.
- `target.go` — `TargetSHA256` and `SerialKey` (§3.4,
  `TestHostTargetSHA256Golden`).
- `seal.go` — `OpenHostMaterial` (§5.5): checks `alg` and `value_version`,
  rebuilds the AAD from the agent's own id, the command id and the decoded
  target (the target hash is computed, never taken from a frame), zeroes
  the shared secret and derived key. `TestHostSealGoldenVector`,
  `TestHostAndK8sMaterialCannotBeSwapped`. It does not import `internal/k8s`
  (client-go must stay out of the host binary); the k8s constants the
  domain separation test needs are copied.
- `proof.go` — `SignProof` (§5.6): RSA-PSS, SHA-256, salt length exactly 32,
  with the agent's mTLS key (`ProofSigner` accepts what
  `tls.LoadX509KeyPair` loads). `TestHostProofGoldenVector` verifies the
  contract's Appendix A fixture signature and a fresh signature of ours with
  the fixture certificate. The fixture key is TEST ONLY and lives only in
  `internal/secretdelivery/testdata/`; `TestPoPFixtureOnlyInTestFiles`
  fails if any other non-test file in the repo contains its modulus.
- `result.go` — the 36-code allow-list with each agent code's status and
  `FormatResultMessage` (redacts a held value raw, base64 and hex before
  sanitising and cutting to 500 bytes). `TestHostResultCodeSetHash`;
  `TestEveryDeclaredCodeIsInTheContractSet` parses the package source so a
  code a later handler invents fails before the backend stores it as
  `unknown`.

Then the writers and their state (Linux-only files carry `_linux`; on any
other GOOS `unsupported_other.go` refuses every operation so the binary still
builds). `Host` in `host_linux.go` is the API the frame handler will call:
`PrepareApply` (everything that needs no value — policy, payload shape, local
gates, a non-creating walk, the manifest decision), `Apply` (takes ownership of
the value and zeroes it), `Delete`, `ReportTargets`, `SystemdAvailable`,
`ManifestError`, `RevokeCleanup`.

- `payload.go` — strict §3.2 decoding, the same shapes and field set as
  sencai-backend (`TestHostPayloadFieldSet`). Deliberate difference: `Validate`
  checks shape only; the denylists are local gates, so a reserved path or a
  denied unit/name is answered with its own code, not `refused_invalid_payload`.
- `policy.go` / `policy_linux.go` — `/etc/sencai-agent/secret-delivery.yaml`,
  read-only for the agent. Absent = disabled with no `config_error`. Otherwise it
  must be a regular file (lstat first, then `O_NOFOLLOW|O_NONBLOCK`, so a FIFO
  never blocks), owned by root, not group/world writable, ≤ 16 KiB, strict YAML
  (unknown keys, duplicate keys and a second document refused). The first error
  becomes `config_error` (≤ 255 bytes); nothing panics (fuzzed). Prefixes get the
  §3.3 rules plus count/duplicate/nesting and a `statfs` `ST_RDONLY` check on the
  deepest existing ancestor, done last. The loader re-reads at most once per
  10 s, only when the fingerprint changed — and the fingerprint deliberately adds
  **ctime, mode and owner** to the contract's (inode, size, mtime), because a
  `chmod 666` changes none of those three and must still disable delivery.
  ⚠️ yaml.v3 decodes `enabled: yes`/`no` into a bool (measured: `yes` → true).
- `fs_linux.go` — the walk and the atomic write. Every component is opened
  relative to its parent's fd with `openat2(RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS)`,
  falling back to `openat(O_NOFOLLOW|O_DIRECTORY)` only on ENOSYS. Two measured
  gotchas: directories are opened `O_RDONLY`, not `O_PATH`, because `fsync` on an
  `O_PATH` fd is EBADF; and the fallback reports a symlink as **ENOTDIR**, not
  ELOOP, so a failed open is classified with `fstatat(AT_SYMLINK_NOFOLLOW)` —
  without that a symlink would read as "not a directory". A directory swapped for
  a symlink after it was opened changes nothing (the write stays in the directory
  that was opened and checked); one swapped before is refused
  (`TestFileApplySymlinkSwapBetweenWalkSteps`). Writes: `O_EXCL|O_NOFOLLOW` temp
  file, `fchown`, `fchmod`, `fsync`, `renameat2(RENAME_NOREPLACE)` for a new name
  (link+unlink where the filesystem lacks the flag), `fsync` of the directory.
- `file_linux.go` — §5.7. Longest prefix wins; the prefix's last component is
  created 0711 when missing (its parent must exist), and the prefix and every
  directory below it must be root-owned and not group/world writable. An existing
  name is overwritten only when the manifest records it for THIS injection; a
  symlink, non-regular file or hardlinked file is refused; a recorded file whose
  dev/ino/ctime changed is replaced and the text says so. Owner `root` is 0 with
  no lookup (the image has no `/etc/passwd`); an all-digit owner is an id and is
  never looked up as a name. Created directories are never removed. A directory
  missing ABOVE the prefix's last component, which the apply never creates, is
  refused by `PrepareApply` before any material is requested; it used to fail
  only after the value had been released.
- `envfile.go` / `env_linux.go` — §5.8, exact env file and drop-in bytes
  (golden tests). The env file is shared by every variable of a unit, so a
  rewrite moves `env_file_ino`/`dropin_ino` on **every** entry of that unit —
  otherwise the other injections turn "modified". On the last removal the
  drop-in goes **before** `daemon-reload` and the env file after it: the drop-in's
  `EnvironmentFile=` has no `-`, so a drop-in pointing at a missing file makes the
  unit fail to start. A removal's try-restart re-checks the CURRENT
  `try_restart_units` and follows the restart policy the delivery RECORDED, not
  the one in the delete command (see the command-integrity note below).

  Suppose the unit's env file was replaced locally (another inode). The agent
  never reads, rewrites or removes that file:
  - For the unit's last removal, the agent still removes the Sencai drop-in,
    reloads systemd and runs the restart step, so the unit stops loading that
    file. It answers `refused_not_owned` and writes no tombstone.
  - While other injections still use the unit, nothing changes, and the answer is
    the same.

  The failed code is deliberate. The file may still hold the value, and a
  completed code would let the platform confirm the removal and destroy the
  stored value.

  systemctl runs with a fixed two-variable environment; a value never reaches its
  argv or env.
- `manifest.go` / `manifeststore_linux.go` — §5.11, `/etc/sencai-agent/secret-deliveries.json`.
  Strictly parsed; anything this agent could not have written (symlink, not
  root-owned, group/world writable, bad JSON or entry) disables delivery and the
  file is never reset. Every update re-reads under one mutex and writes
  atomically; tombstones pruned at 30 days / 1000. `already_current` uses
  `entry.generation ≤ payload.generation` (v2) and raises the stored generation,
  but only within 1024 generations and only with the recorded restart policy.
  Otherwise the apply fetches material.

  Two more rules narrow forged commands (see the note below):
  - a delete more than 1024 generations ahead is refused with
    `refused_invalid_payload`;
  - a tombstone is recorded at most one generation above the recorded one, and
    not at all for an injection this host never recorded.
  A local third state, `incomplete`, marks a target written by a command whose
  later step failed (daemon-reload, directory sync): it keeps ownership, is never
  `already_current` and is never reported, so the next delivery repeats every step.
- `cleanup_linux.go` — §5.10 `RevokeCleanup`: only when the snapshot is usable
  and `cleanup_on_revoke` is true (the capability check is the caller's), 30 s
  budget, files one by one, a unit's variables in one pass (one reload, one
  restart), logs `injection id: code` only.

Choices a later reader could trip over: a delete is decided (superseded /
already_absent) BEFORE the local gates, so a delete with nothing to do completes
even if the prefix list changed; a file delete of a recorded file under a prefix
the policy no longer lists is `refused_path_not_allowed`; an env delete does not
require the unit to still be in `env_units`. A manifest write that fails right
after a NEW file was created removes that file again, but one that fails after an
EXISTING env file was replaced cannot be undone — deliveries to that unit are then
`refused_not_owned` until an operator removes the env file and drop-in. Redaction
is literal, so a very short value also removes letters from a result text.

Tests run on a temporary root with the test process's uid as "root"; subtests
that chown to another uid run only as root, which `./scripts/go-docker.sh` is.
`TestHostSecretValuesNeverLeak` searches result messages, the manifest after every
step, logs, systemctl argv/env and the report for canaries (raw, four base64
forms, hex) and fails on `[redacted]` in a message. Eighteen targeted mutations
(dropped owner/mode check, plain rename instead of NOREPLACE, no hardlink or
symlink refusal, env file removed before reload, restart ignoring the current
policy, same-generation `already_current`, fingerprint without ctime, `root`
looked up, value in a result text, `$` accepted unescaped, manifest ownership
unchecked, value not zeroed, …) each made its test fail.

Then the protocol that makes it run — `handler.go` and `report.go` in
`internal/secretdelivery`, glue in `internal/ws/secretdelivery.go`:

- **Routing.** `readLoop` hands `secret_delivery` to `Handler.Handle` and
  `secret_material` / `secret_material_refused` to `Handler.DeliverMaterial`; both
  return at once. The command runs in its own goroutine; a material answer is a
  non-blocking send to that command's buffered-1 channel, and one nobody waits for
  is logged `ws: secret_material for unknown command, dropped command_id=<id>`. A
  frame that fails to decode and may be a secret delivery frame is logged with a
  fixed text, never its decode error (a JSON error can quote input).
- **One command.** Gate (§5.1: `secret:deliver` granted AND the policy usable, else
  `refused_disabled` before the payload is even decoded) → strict decode →
  per-target lock keyed by the §3.4 serial key (per unit for env vars) → one of 4
  slots → gate again (waiting can take long) → `PrepareApply` → material →
  capability checked once more → `Apply`. A delete skips material. Everything runs
  inside a 90 s budget, waiting for the lock or a slot included. A frame for a
  command id still in flight is ignored; the same id arriving later runs again.
- **Material (§5.4).** One X25519 key per command, reused by every attempt; each
  attempt signs a fresh proof. Status 0/429/502/503/504 or 20 s of silence →
  retry after 1 s, then 2 s, at most 3 attempts, then `material_error`. Other 4xx
  and 501 → `material_refused`. Any other status → `material_error`. Wrong
  `alg`/`value_version`, or an AAD that does not authenticate (material for another
  host, command, target or generation) → `material_error`, no retry. A request
  frame that could not be written counts as status 0.

  Sealed material that arrives after its attempt stopped waiting is opened and
  used, instead of asking again. A second request would meet the platform's
  one-release-per-dispatch fence and end `material_refused`. Only a late refusal
  is dropped before the retry.
- **Results.** `secret_delivery_result` with a `result` proof over
  `status "\n" message`. If the frame cannot be written it is tried twice more,
  2 s apart, then dropped: the backend offers a dispatched command again after
  10 min, and the manifest turns the repeat into `already_current`. A panic below
  the handler becomes `fs_error` without the panic value.
- **Report (§5.9).** Built from the policy re-read at that moment, the host's
  targets/systemd/manifest state and `capability_granted_locally`; `config_error` is
  the policy's error, else the manifest's; every list is an array. A loop per
  connection sends it 5 s after connecting, every 5 min, after every command and
  after `secret:deliver` flips in a `capabilities_update`, but never twice within
  65 s.

  Why 65 s: the gateway drops a report that its read loop reaches less than 60 s
  after the previous one, and that loop can be held up. At exactly 60 s a report
  could be dropped, and the host's state could reach the platform up to 5 min late.
  The agent therefore keeps 5 s of margin.

  ⚠️ The contract sizes a full
  report at about 50 KiB, but with every list at its maximum length (20 × 255-byte
  prefixes, 50 × 240-byte units in both unit lists) 500 targets make about 80 KiB.
  The builder therefore drops targets until the report fits 64 KiB, present ones
  first; a dropped target keeps its last state on the platform
  (`TestMaxSizeReportAccepted`).
- **Capabilities.** `handleCapabilitiesUpdate` now replaces `cfg.Capabilities`
  under `capsMu`, and handler goroutines read it through `capabilityGranted`. The
  older readers on other goroutines (log shipper, probes) still read it without
  that lock — not changed here.
- **Revoke.** `handleRevoke` calls `Handler.Revoke` first: new frames are dropped,
  running commands are cancelled (they report `timeout: … being revoked`), the
  handler waits up to 10 s for them, and — only with `secret:deliver` granted —
  runs `RevokeCleanup`, which itself needs a usable policy with
  `cleanup_on_revoke: true`. Only then is `/etc/sencai-agent` removed, because that
  removes the manifest. `removeDataDir`/`stopService` are fields, so a test never
  touches the real directory or systemd.
- **Signer.** `Run` keeps the private key `buildTLSConfig` loaded;
  `secretdelivery.ProofSigner` accepts only RSA of at least 2048 bits. Without a
  usable key, secret delivery frames are dropped with a log line (the platform
  refuses a result without a proof) and no report is sent.

Tests:

- `handler_test.go` — a fake host and a fake gateway that verifies every proof with
  the Appendix A certificate and seals with the real construction. Covers the gate,
  payloads, the full status table, material bound to something else, budget,
  de-dup and redispatch, the 4-slot cap, per-unit serialisation, revoke, result
  resend, no signer, panic, a late sealed answer, and the report's signature,
  cadence and margin over the gateway's limit.
- `report_test.go` — key set, precedence, bounds, the largest report.
- `handler_linux_test.go` — the real writers on a temporary root, and a leak search
  over frames, logs, messages, the manifest and systemctl argv/env.
- `internal/ws/secretdelivery_test.go` — a real WebSocket pair: the read loop does
  not block, unknown and malformed material is dropped quietly, revoke ordering,
  the capability push reaching the report, and a leak test over the captured `log`
  output and every frame of a delivery that includes a 503 retry.

Seventeen targeted mutations each made their test fail.

What is **not** established: none of this has run against a real agent-gateway,
sencai-backend or systemd host. Under the shipped unit (`ProtectSystem=full`,
`ReadWritePaths=/etc/sencai-agent /usr/local/bin`), `/run` and `/var` stay writable; the default
prefix, `/run/sencai-agent/env` and `/run/systemd/system` rely on that. This is
reasoned from systemd's documented semantics, not measured on a host.

The code had a code review on 2026-09-14, and its findings were fixed on
2026-09-15. It has not had a security review. The whitelist comment used to carry the contract's
design-review date as if it were a security review; it now says that no security
review has happened.

**What is signed, by whom, and what is not (rewritten 2026-11-27, DOC-35; the text it replaces described the state before
signed commands and before CSR enrolment).** Two signatures travel in opposite directions and prove different things.

1. **Agent → gateway: the proof** (`proof.go`, RSA-PSS with the agent's mTLS key) on `secret_material_request`,
   `secret_delivery_result` and `secret_delivery_report`. It proves that the sender holds this agent's private key and
   that the message is fresh (`proof_ts`). It says nothing about commands the agent receives.
2. **Backend → agent: the `signed_command` envelope** (`internal/fleetsig`, ECDSA P-256, see "Signed commands" below). Both
   `secret_delivery` (`command_type` apply or delete plus a strict JSON payload of at most 2048 bytes) and `secret_material`
   (the sealed value: `alg`, `epk`, `nonce`, `ct`, `value_version`, `rpk_sha256`, the hash of the key this agent asked with)
   are envelope kinds, signed by sencai-backend through Vault Transit (`sencai-backend/internal/fleetsign`). The signature
   covers the exact payload bytes; the envelope is bound to this agent (`aid`) and organisation (`oid`), lives 3600 s
   (delivery) or 300 s (material), cannot be replayed (`jti`, and `cid` for one-shot commands) and the decision is written to
   disk before the handler runs. A gateway, the network or a leaked `AGENT_GATEWAY_SERVICE_SECRET` can neither alter a
   delivery or its sealed value nor invent one.

**What the proof covers since CSR enrolment (SEC-17, agent v0.3.7).** `sencai-agent enroll` makes the RSA key on the host
(`newEnrollKey`) and sends a certificate signing request; the gateway signs the public key (subject and extensions of the
request are ignored, the common name is the agent id the gateway chose) and the agent refuses a certificate that does not
match its key. The key never leaves the host, so a gateway compromised after enrolment, or while the agent enrolled, cannot
ask for material in this agent's name. This is no longer an open point for an agent enrolled this way. It still is for:
(a) an agent enrolled before v0.3.7, whose key the gateway made and returned (re-enrol it); (b) a gateway that answers
without CSR support: `enroll` then still uses the key it returns, with a warning on stderr. The production gateway refuses
that path: `AGENT_ENROLL_LEGACY_KEYGEN=false` in `orchestration/kubernetes/base/agent/agent-gateway-deployment.yaml`
answers `400 CSR_REQUIRED`; unset or any other value leaves the transitional path open.

**What the envelope covers, and when.** Once the agent enforces signed commands, an unsigned `secret_delivery` or
`secret_material` frame is refused (`Gate`, reason `unsigned_refused`) and the only way to reach the secret handlers is a
verified envelope. That closes the forged-command points this section used to list as open (a forged delete in sequence, a
forged apply that raises the recorded generation so the platform's next command ends as `superseded_noop`): both needed an
unsigned frame. The agent enforces when `command_signing` is `required`, or the one-way latch exists (after the first
committed signed non-trust envelope), or the mode is `auto` and the sunset compiled in by `.gitlab/ci/release.yml` (build date plus
30 days) has passed (`Verifier.enforceLocked`). `enroll` defaults to `required` for a build with production fleet keys and to
`auto` only for a development build or when `config.yaml` already says `auto`.

**What is still open (re-assessed 2026-11-27).**

- **An agent in `auto` that has not latched and has not reached its sunset still accepts unsigned frames**, including
  `secret_delivery`. For such an agent the old statement holds: a compromised gateway can push a delivery or removal to any
  connected agent that has the `secret:deliver` grant, bounded by the narrowing below. The platform counts these agents:
  `sencai_fleet_agents_by_mode{mode=~"auto|none",ratchet="0"}` and the alert `FleetAgentsAcceptUnsignedCommands` (24 h).
- **The platform is the trust anchor.** Whoever can make sencai-backend sign, or reaches the Vault Transit key
  `fleet-command` or the fleet roots, can sign a delivery with a value of their choice. The value is sealed to the agent's
  key, but it passes through sencai-backend in plaintext before it is sealed: Sencai Secret Injection is encrypted in
  transit and at rest, not zero-knowledge. The signature proves the command came from the platform, not that the customer
  wanted it; the customer's intent is checked by sencai-backend (permission, the `secret:deliver` grant), not by the agent.
- **A build carrying the published TEST fleet keys** (`EmbeddedHasTestKeys()`) cannot verify real envelopes; the release
  guard (`check-fleet-keys.sh --release`) refuses such a tag unless the repository variable `FLEET_ALLOW_TEST_KEYS` waives it
  for a pre-production tag.
- **Not examined here:** the behaviour of the signing state file after a restore of the host from a backup older than the
  last decision (replay set and latch). Do not claim it either way.

What a forged apply could do without material, narrowed on 2026-09-15 and still in force as a second layer (it matters for
the unlatched `auto` case above):

- a delete more than 1024 generations ahead of the recorded generation is refused and changes nothing;
- a tombstone is at most one generation above the recorded one, so an accepted forged removal does not turn later
  deliveries into `superseded_noop`;
- `already_current` needs the recorded restart policy and stays within the same bound;
- a removal restarts by the recorded policy, not the command's.

A forged apply still cannot deliver a value: the platform releases material only for its own current command, and the
material is itself an envelope kind.

---

## Signed commands (`internal/fleetsig`)

Everything privileged a gateway can ask of this agent is accepted only inside a
`signed_command` frame. The package is a pure library (clock, store and keys injected, no
global state); `internal/ws/fleet.go` is the glue. Read the package comment, then
`verify.go` (the algorithm, steps numbered as in the design), `filestore_linux.go` (the state
file) and `internal/fleetsig/testdata/fleet-vectors-v1.json` (the normative vectors,
`vectorsSHA256` in `vectors_test.go`; the same file is copied into the gateway and backend
repositories and the three must stay identical).

**Flow in `readLoop`.** Only `type` is read from an unverified frame. `signed_command` goes to
`Verifier.Process` (strict decode, key lookup, signature in the domain of the key's class, only
then the body; target, time, replay/version; the decision is written, then the handler runs).
Any other frame goes through `Verifier.Gate`: a privileged unsigned type is refused once the
agent enforces signed commands (or when the `Client` has no verifier at all — only tests build
such a `Client`). `ws.Client.dispatchSigned` rebuilds the `serverMsg` from the VERIFIED args
(`exec` and `runbook`: `cid` becomes `result_id`/`execution_id`) and calls the unchanged
handlers; their local capability gates stay as the second layer.

**Rules that are easy to break:**
- `Config.Capabilities`/`Config.Probes` are read only through `effectiveCaps()`/`effectiveProbes()`
  (a tripwire test lists the few legacy exceptions; add to it only with a justification).
- A rejected or unwritable decision never runs the command; accepted means "on disk" (degraded mode
  excepted, see CHANGELOG). Do not move the commit after the handler.
- The latch (`command-signing.lock`) is separate from the state file on purpose and is created only
  after a successfully committed non-trust envelope; nothing remote removes it.
- Never log text taken from an envelope unquoted or untruncated (`%q`, `trimLog`): `by.sub` may
  contain spaces and `=`.
- `internal/update/cosign.pub` (release) and the fleet keys are disjoint; `check-fleet-keys.sh` and a test enforce it.
- Since 2026-11-04 the embedded keys are production keys (see "Embedded fleet keys" below). A build that
  carries the published TEST keys (the key files as they were before that date) is recognised by
  `EmbeddedHasTestKeys()`, which drives the startup warning, `signing status`, the `enroll` default
  (`auto` for a test-key build) and the release guard; such a build cannot verify anything real.
- `autoSunsetUnixStr` is set only by `-ldflags -X` in `.gitlab/ci/release.yml`; `0` means no sunset.
- `min_version` rises when the running build verifies a signed envelope; it is the anti-downgrade
  floor of the commanded update. It is not a substitute for the planned `update-pending` marker.

**The `scan` kind (VM-204, `command_proto` 2).** `{"scans":["inventory"|"patches", ...]}`
(ascending, no duplicates, closed set), lifetime <= 300 s, single-use command id, refused while an
update drains. `ProtoVersion` is 2: the backend sends it only to agents reporting 2 or more (an
older agent would answer `bad_payload`). There is no legacy frame for it; an unsigned `scan` is an
unknown type and is ignored. `ws/scan.go` checks the local capability per scan (`inventory:scan`,
`patch_management:scan`) and calls the `scanrun.Runner` that `cmd/start.go` also feeds from its
daily timer. A request during a running scan is coalesced into ONE follow-up run that starts after
it (not attached to the running scan, which began before the request). Nothing is acknowledged
back; the agent only logs `started` / `coalesced` / `refused`. The scans install and remove nothing
and change no setting, but they are not free of effect on the host: the inventory scan reads the
package database (and asks endoflife.date for end-of-life dates), the patch scan runs `apt-get
update` on apt hosts (refreshes the package lists, takes the apt lock, up to 2 minutes). The
embedded command keys carry no scope, so the production key can send `scan`; a scoped extra key
delivered by a trust update (for example the short quarantine-only JIT keys) cannot (`scope_violation`).

**Dedicated key for the fix kinds (SEC-83).** A command key added by `trust_update` whose scope names `patch_preview`, `patch_apply` or `gate_check` (valid now, not revoked) takes that kind away from every unscoped key (`dedicatedKeyFor` in `verify.go`, `scope_violation`); `fleet-trust --add-key scope=` accepts the three names. No wire change. Revoking or expiring the dedicated key gives the kind back to the unscoped keys, so add it with `naf` 0. Design and the backend half: sencai-backend `internal/fleetsign/KEY-SEPARATION.md`.

**Command protocol levels (VM-A02, `command_proto` 3).** Levels are cumulative and monotone: level N
verifies every kind introduced at levels <= N and none above. 1 = the kinds of `fleet-vectors-v1.json`,
2 = also `scan` (VM-204), **3 = also `patch_preview`, `patch_apply`, `gate_check`** (VM-A02; `ProtoVersion = 3`).
The backend sends the three kinds only to an agent that reports 3 or more (`planV2`); a build below 3
answers `bad_payload` to every one of them, which `TestPatchKindsAreRefusedByABuildThatPredatesThem`
and a replay of the real level 1 and level 2 sources prove. The three kinds exist only signed: there is no
legacy frame, an unsigned frame of those names is an unknown type and ignored. Args are exact member sets
(`args_patch.go`, regexes and bounds of fix-design 7.2, cross-field rules included: window span 60..86400 s,
`window_end` after the envelope `iat`, `min_remaining_s` within the span, no duplicate `name:arch`, `allow_deps`
disjoint from the items, `post_scan` true, `args` only on `probe` checks). `patch_apply` and `gate_check` wait for
an update drain, `patch_preview` does not. Normative vectors: `testdata/fleet-vectors-patch-v1.json`
(`patchVectorsSHA256`), generated once by `scripts/gen-patch-vectors` with its own TEST keys (the private halves
of the v1 keys are held by nobody); the same bytes live in sencai-backend `internal/fleetsign/testdata/` and
agent-gateway `internal/server/testdata/`. A `trust_update` that scopes a key to the new kinds is `bad_payload`
for a build below 3, so scope a production key to them only once the fleet runs this release.
**Interactive shell kinds (OPS-125, `command_proto` 5, reported since F2).** `shell_open` (60 s, `cid == args.sid`,
`by.act` user and `by.sub` a Keycloak UUID, args `sid`, `relay_pub`, `email`, `cols`, `rows`, `max_s`, `idle_s`, no
`local_user`) and `shell_close` (300 s, `sid` or `*`, a closed `reason` vocabulary) are verified in
`internal/fleetsig/args_shell.go`, dispatched in `internal/ws/shell.go` and `ProtoVersion` is 5 (a test pins it);
the backend sends them only to an agent that reports 5. The stream cryptography is `internal/shell`; the whole contract is
`docs/AGENT-SHELL-PROTOCOL.md`, the vectors are `testdata/fleet-vectors-shell-v1.json` (`shellVectorsSHA256`, copies in
sencai-backend and agent-gateway) and `internal/shell/testdata/shell-stream-vectors-v1.json` (copy in
ssh-proxy-service `src/tests/fixtures`), generated once by `scripts/gen-shell-vectors` and `scripts/gen-shell-stream-vectors`.
See "Interactive shell" below for what the agent does with them.
`internal/ws/gatecheck_handler.go` still holds the refusal-only stub of `handleGateCheck` (VM-A07). The handlers
belong on `Client.rootContext()` (the process context `Run` was started with), never on the connection
context. `Verifier.AuthenticatedNow()` is the clock the apply window uses.

**Patch apply v2 (VM-A01, fix-design 8).** Read this before touching any of it; it runs as root on customer hosts.

- *Shape.* `handlePatchApply` (ws/patchv2.go) does steps 1 to 8 of fix-design 8.5.1 on the root context in a goroutine
  (capability, apt, cid shape, window against `AuthenticatedNow()`, journal `accepted`, spec, helper start) and
  returns. It never runs apt. `patchjournal.Starter` starts `sencai-agent patch-run --spec <file> [--config <path>]`
  as a transient systemd unit (`systemd-run --collect --property=Type=exec KillMode=process TimeoutStopSec=<max_run_s + 1800>`; finite, never `infinity`: a stop request waits for the helper that long, then systemd kills the helper process only, `KillMode=process` leaves apt and dpkg alone) when
  `/run/systemd/system` and `systemd-run` exist, else as a `setsid` child (reaped by a goroutine, no parent-death
  signal). **No fallback from the first to the second**: under the shipped unit a child of the agent would inherit
  `ProtectSystem=full`/`NoNewPrivileges` and fail halfway into `apt-get install`.
- *The helper* (`patchv2.Helper.Main`, cmd/patchrun.go, hidden) refuses unless: root, the spec is `<patch dir>/<cid>.spec.json`
  (regular, our owner, 0600, one link, no symlink), `created_at` within 300 s of the wall clock, the args pass the strict
  decoder again and match the spec window. Then: flock `<patch dir>/patch.lock` (waited for up to 150 s, polling every 2 s, because a patch scan or a preview holds the same lock while it refreshes the package lists; the wait ends early on a stop request (`helper_stopped`) or when the signed window no longer allows the start (the window reason); only after the whole wait `another_apply_running`; the lock lives in the
  root-only 0700 patch directory, opened with the journal's owner/link/`O_NOFOLLOW` checks; a lock file of ours whose mode is merely wrong, e.g. made under an unusual umask, is set to 0600 instead of refusing for ever, any other deviation is an error. It used to be
  `/var/lock/sencai-patch.lock`, in a sticky world-writable directory where any local user could create the file first and block
  every apply. The same lock is taken, without waiting, by `patch_preview` and by the `apt-get update` of the patch scan
  (`patch.UpdateLock`, set in `cmd/start.go`: busy means the refresh is skipped), so the package lists never change under a running
  apply), window against the WALL clock, `apt-get update`, two simulations (the second with exact `name=version`, its verdict counts),
  disk space, then, in this order and with nothing changed yet: a snapshot of the installed packages, a THIRD `apt-get -s` of the exact
  install command (its transaction hash must equal the approved one, else `transaction_changed`), `apt-mark showauto`, the window again
  (`outside_window`/`window_too_short`: the update and the simulations can take minutes), a stop request check (`helper_stopped`),
  `policy-rc.d` defer (marker `# sencai-patch-defer <cid>`, created with link(2) so a policy of the host's that appears at any moment is
  never overwritten; a foreign one is left alone), install, **policy-rc.d removed as soon as apt returns**, restore the automatic marks,
  a second snapshot (a package outside the simulated transaction, compared by NAME so an amd64-to-all upgrade is part of it, that is new, gone or at another version makes the result `failed`/`transaction_exceeded`, with the
  names in the excerpt; both snapshots take every dpkg row whose files are on the disk whatever its state, so a package that was `triggers-pending` and that apt configures during the install is not a change), verify, `dpkg --audit`, restart detection, final. SIGTERM/SIGINT/SIGHUP are recorded (never forwarded to apt or
  dpkg): before the install begins they end the run as `refused`/`helper_stopped`; once apt runs the helper finishes the transaction,
  writes the result (the excerpt says the signal was received) and exits. Nothing ever signals apt or dpkg, also not at `max_run_s`
  (only `overran_max_run`; the progress with `overrun:true` is written when the overrun is first seen and then at most every 60 s).
- *Install argv* is exactly `-y -q --only-upgrade --no-install-recommends -o Dpkg::Options::=--force-confold -o
  Dpkg::Options::=--force-confdef -o DPkg::Lock::Timeout=300 -o Acquire::Retries=2 -o APT::Get::Remove=false install --
  name[:arch]=<simulated version>...` for EVERY `Inst` line of the second simulation (items and dependencies; `name:arch` only for a
  foreign architecture), so apt can resolve nothing else and may remove nothing. Tests assert there is no `-f`,
  `--allow-downgrades`, `--allow-remove-essential`, `--force-yes`, `dist-upgrade`, `full-upgrade`, `autoremove` and no shell. Names come from
  the decoder (no trailing `-` or single `+`); versions in the argv come from apt's own output and are re-validated by the parser
  (`Unparsed > 0` fails the simulation). A NEW dependency named under `--only-upgrade` is an ignored request that apt then satisfies as a
  dependency (installed automatic, measured in Debian 13).
- *Why the automatic marks are restored.* Measured in Debian 13: `apt-get install --only-upgrade zlib1g=...` turns an
  automatic package into a manual one. Naming dependencies too marks them manual, so the helper records `apt-mark showauto` first and runs `apt-mark auto` afterwards for every
  NAMED package that was automatic (foreign architectures as `name:arch`, the spelling `showauto` uses).
- *Why `--allow-change-held-packages` is in the SIMULATION only.* With `-y`, apt aborts the whole simulation on a held
  package (`E: Held packages were changed`), which would hide every other item. The simulation shows the transaction, the
  hold set (`apt-mark showhold` plus the "held packages will be changed" block) is intersected with it, and a held
  package refuses the run (`held_package`). The real install does not carry the flag.
- *Journal, single writer.* After the helper started only the helper writes a journal (progress, final); the agent writes it when
  it creates it and when it has PROVEN the helper dead (`patchjournal.Probe`: `systemctl is-active` for the unit, or
  `/proc/<pid>` start time plus `patch-run` in cmdline; 15 s in a row; a setsid helper that never recorded a pid is given 60 s) and then
  writes `interrupted`/`helper_exited`. A final is terminal; `jwriter.update` re-reads the file before every write and
  stops if it is final. The check-then-write is not atomic (accepted: it needs a misjudged liveness and a collision).
  `result_seq` rises on every write. The reporter (`ws/patchreport.go`, started in `Run`, independent of the session)
  sends the current state when `result_seq > last_sent_seq`, after every (re)connect, and re-sends an unacknowledged final
  every 60 s until `result_ack{kind:"patch_apply_result",cid,seq}`. Acks are unsigned and can only stop a resend; an ack
  for a sequence the agent never produced, for another kind or for an invalid cid is ignored.
- *Post-apply rescan.* `post_scan` (`scheduled`|`skipped`) is decided once, when the final is first sent, and stored in
  `<cid>.ack`; `PostApplyRescan` calls `Request()` on the registered `scanrun.Runner`s AFTER the final was handed to the
  connection, once (`Scanned`).
- *Policy-rc.d.* Removed by the helper as soon as apt returns (a defer is only the net for a panic) and, if a helper dies, by `patchRecoverOnStart` / after a synthesised
  final, but only when no live helper owns the marker.
- *Added reason codes* (not in fix-design 8.2; **for the owner of the backend reason vocabulary**; all match `^[a-z0-9_:]{1,48}$`):
  `apt_simulation_failed` (refused/failed: apt could not simulate), `apt_install_failed` (failed: the install exited non-zero), `transaction_changed`
  (refused: the transaction differs right before the install), `transaction_exceeded` (failed: a package outside the simulated transaction
  changed), `helper_stopped` (refused: a stop signal before the install, or while waiting for the lock), `helper_exited` (interrupted: the
  helper was proven dead without a result); added result members:
  `service_restarts_effective`, `restart.unreadable`. The backend must treat an unknown reason as class H (10.4.2a).
- *Legacy.* `apply_patches` (unsigned, or via the signed kind `patches`) answers `patch_apply_result{cid:<result_id>,
  status:"refused", reason:"blanket_upgrade_retired"}` and nothing else; `patch.Apply` and `patch/window.go` are gone.
- *Wire contract.* `internal/wirecontract` is a test-only copy of what sencai-backend's `internal/fixattempt` accepts (enumerations,
  patterns, member names; the source files are cited in its header). Every message the agent can send is run through it
  (`internal/ws/wirecontract_test.go`, `TestHelperResultsKeepTheWireContract`, `TestPreviewOriginFitsTheBackendPattern`). Two classes of bug
  it catches: a value outside an enumeration (400, the final is resent for 7 days and never acknowledged; the refusals of the agent main
  process once said `helper:"none"`) and text the backend silently drops (an origin or a unit/library name outside its pattern turns a
  succeeded apply into `apply_items_missing`; origins, unit names and library names are sanitised on the agent side).
  `"none"` still exists inside a journal (a journal that never had a helper) and is mapped to `""` on the wire.
- *Backend caps.* `internal/wirecontract` also carries the list caps of the ingest (items 200, deps 400, units 50, libs per unit 5, reboot packages 50, held 400, excluded hits 400, excerpt 65536 B, audit 8192 B) and the contract tests fail above them. The agent cuts there itself (`deps_changed`, preview `held` and `excluded_hits`; units, libs and reboot packages were already capped; the items cap is the decoder's 200), so nothing is dropped silently by the backend.
- *Reporter.* Every tick prunes delivered (24 h) and expired (7 days) journals and releases the work counter of every final, whatever their
  number; it then reports at most 20 journals, not-final first and then unacknowledged finals, each newest first. A directory listing is
  sorted by random command id, so the old "first 20" could leave a new apply unreported and the self-update drain (`busy()`) unreleased.
- *Tests.* Unit: `go test ./...` (fake apt, fake helper, real websocket pairs). Integration:
  `scripts/integration-debian13.sh` (throwaway `debian:13` container with a local flat apt repo built by
  `scripts/test-apt-repo/build-repo.sh`; refuses to run outside a container) proves the parser and the verdicts against the
  real apt/dpkg, the helper end to end, the helper surviving SIGKILL of its starter and ignoring SIGTERM, a websocket killed
  mid-install and an agent restart mid-install with delivery after the reconnect, and a killed helper reported as
  interrupted. **Not proven:** `systemd-run` under the shipped hardened unit (no systemd in the container), `lock_timeout`
  against a real unattended-upgrades, a real reboot, a real customer host, the real backend and gateway end to end.

**Rescans after an apply go through the SAME runners (contract with the fix program, D23).** The
post-apply rescan of the fix program (`PostApplyRescan`, fix-design D23 / 8.5.5) must call
`Request()` on the `scanrun.Runner` objects that `cmd/start.go` registers (the same ones the daily
timer and the on-demand `scan` command use, `client.SetScanRunner`), and must NOT call
`inventory.Collect` / `patch.Scan` itself. A second code path that collects on its own lets two
scans of one kind run side by side and loses the coalescing guarantee (one run per kind at a time;
a request that arrives during a run queues exactly one follow-up that starts after the request,
which is also the scan whose `collected_at` can be later than the apply's `finished_at`).

**First scans.** `scanrun.Periodic` starts the first inventory / patch / CIS scan 60 to 120 s /
2 to 4 min / 3 to 6 min after the first gateway connection (`Client.FirstConnected`): the base delay
plus a random share of the SAME base delay (`scanrun.NewSchedule`, so a fleet behind one gateway that
restarts together does not scan in the same seconds), falls back to the old process-start deadlines
(10 / 5 / 15 min) if the gateway is never reachable, then repeats every 24 h plus a fresh random
0 to 5 % (the phases of a fleet keep spreading instead of staying locked). The first RESULT of a
process is offered again every 30 s, at most 10 times, when the upload was refused only because the
capability lease has not arrived yet (`scanrun.Reporter`, `ws.ReportCapabilityMissing`): the lease
is pushed after the connection, and a quick scan at +60 s may be finished before it. A restart starts
the schedule again, so restarting an agent is a way to get data fast. Config:
`first_scan_inventory_seconds`, `first_scan_patches_seconds`, `first_scan_cis_seconds`;
environment `SENCAI_FIRST_SCAN_INVENTORY_SECONDS`, `_PATCHES_SECONDS`, `_CIS_SECONDS` (win over the file;
1..86400, anything else is ignored with a log line).

### Embedded fleet keys (2026-11-04, VM-206)

`internal/fleetsig/fleet-roots.pub` holds two production trust roots and `command-keys.pub` one bootstrap command key
(ECDSA P-256). Their identifiers (the `kid` is the SHA-256 of the SPKI DER) are listed in `RELEASE.md`, section 6;
`signing status` prints the first 16 hex characters of the trusted command key's `kid`.

- **Custody.** The two roots were generated on the maintainer's machine on 2026-11-04 (OpenSSL, P-256). Before the
  first customer host is enrolled their private halves must be moved to separate offline media and every other copy
  wiped; nothing here claims that has happened. While both remain on one machine, compromise of that machine means
  both roots are compromised, and both roots can sign a `trust_update` that adds an attacker's command key to every
  agent that trusts them, i.e. root on every such host; for a host in `required` mode there is no remote way back,
  because the update command is itself a signed command.
- **The command key cannot order anything.** The bootstrap command key has no private half: it was destroyed at
  generation. It exists to satisfy the release guard and the self-test. A host running this build in `required` mode
  (the `enroll` default for a production-keyed build) therefore stays at `["monitor"]`: heartbeat and metrics only,
  no scans, exec, patching or log shipping, until it receives a signed capability lease from a key it trusts.
- **How the production command key (Vault Transit) arrives:** either a later release compiles its public half into
  `command-keys.pub` (the simplest, and the only way that needs no tooling), or a `trust_update` signed by **both**
  roots adds it (the operator tool `cmd/fleet-trust` assembles, signs and verifies that frame, see below; the backend also
  needs the `fleet-trust` ConfigMap mounted at `FLEET_TRUST_DIR`, `/etc/fleet-trust`, and delivery of the frame has the gaps
  listed in `RELEASE.md` section 7). A development host can trust a dev key
  today without any of that: `SENCAI_AGENT_ALLOW_EXTRA_KEYS=true` in the service environment and
  `extra-command-keys.pub` in the config directory (`install.sh --extra-keys-dir`).
- **Protocol level.** This build reports command protocol level 3 (`scan` and the patch v2 kinds); see "Command
  protocol levels" above. A host on an older release must be updated before the backend can send it a patch v2 kind.

**Not implemented here (from the same design, deferred):** the second trust-update channel (hourly
download from locations independent of the gateway), `update-pending` + return to `.bak` +
selftest inside the update healthchecks. (`jti` in result frames exists since VULN-38: `internal/ws/jti.go` remembers the envelope id of each verified command and `Client.writeJSON`/`writeFrame` add it to the result frames; the gateway and backend compare it.) (The backend signer, the gateway relay
and the `fleet-trust` tool exist since VM-207; the signer and relay live in the other repositories.)

**`cmd/fleet-trust` (VM-207b, 2026-11-05) - the operator tool for a `trust_update`.** A separate `package main` in this
module, deliberately NOT built into either image and not by `.gitlab/ci/release.yml`; it runs where the root keys are.
`build` / `sign` / `verify` / `show`, README in the directory, procedure in `RELEASE.md` section 7. Facts that matter when
touching it or `internal/fleetsig/trust.go`:

- `verify` and the preflight of `build` call `fleetsig.New(...).Process(frame)`; the tool has no copy of the verification.
  Anything it does re-implement (the scope list `scopeKinds`, the add-key rules in `makeAddKey`) is pinned to the agent by a test,
  but a new command kind in `args.go` has to be added to `scopeKinds` by hand.
- The kid of the primary root is INSIDE the signed payload (`kid` must equal the outer `kid`), so `build` takes `--primary-root`
  and a different root cannot become primary later. The other roots sign the same payload bytes as cosignatures.
- `add_keys` replaces the whole added set (`processTrust`: `ns.Trust = Trust{... Extra: adds}`), revocations accumulate. `build` refuses
  epoch 2+ without `--carry-keys-from` or `--replace-added-keys`.
- Private keys: file or stdin only, never environment or argv; nothing about a key is printed. Tests use throwaway keys in `t.TempDir()`.
- `build` refuses an update that leaves fewer than 2 roots unless `--i-understand-single-root` (the agent then accepts the next change of trust with ONE signature, `trust.go`: `nBefore < 2 -> required = 1`).
- `sign` never signs unconfirmed (review debt 1, fixed): every signature needs `--expect-sha256 <hash>` or, at a terminal (`env.interactive`, `term.IsTerminal(stdin)`),
  typing the first 12 characters of the payload sha256; no flag and no terminal (or `--key -`, which uses stdin for the key) refuses. Tests use `runSign` (adds the flag) or `runTTY`.
- The partial document (`sencai-fleet-trust-partial/1`) is the tool's own working format; only the finished frame is a wire format.

## Interactive shell (OPS-125)

A person with the permission `fleet.exec:shell` opens an interactive terminal on a host through the agent: the host dials
OUT (`wss://<gateway>/shell/<sid>`), so no inbound port, VPN or sshd is needed. The contract is `docs/AGENT-SHELL-PROTOCOL.md`;
this section is what the agent implements and the traps. **The shell runs as the person's OWN local account, mapped by the
host's administrator; the agent never creates, changes or deletes an account and the platform never names one.**

**Three gates, all must open.** (1) The capability `shell` (whitelisted, sensitive; checked in `Manager.admit` through
`effectiveCaps()`, so it is the verified leased set once signing is enforced, and again every 60 s while a session runs).
(2) A signed `shell_open` for one person (the verifier: signature, single-use `cid == sid`, 60 s, `by.act` user, drain gate).
(3) The host's own `/etc/sencai-agent/shell.yaml` (root-owned, not writable by group or others, no symlink, at most 16 KiB; strict parser in
`internal/shell/policy.go`: unknown key, duplicate key, `yes`/`on`, a quoted number, an anchor, an alias, a second document,
an upper-case e-mail, a non-account value is "disabled", never "defaults"). `users` maps the person's e-mail (from the signed
args) or Keycloak subject (`by.sub`) to an existing account; both keys present must agree; none is `user_not_mapped`. The account
must exist (`getent passwd`, fallback `/etc/passwd`) with a login shell in `/etc/shells` (never `nologin`/`false`), root only with
`allow_root: true`. Effective limits are the smaller of the signed `max_s`/`idle_s` and the file's. The file is read at every open
and every 60 s; a change that forbids a running session ends it with `policy_disabled`. `install.sh --enable-shell` writes only a skeleton
(`enabled: true`, `users: {}`, 0600) and never creates an account; nothing server-side can write the file (the secret delivery
denylist covers `/etc/sencai-agent/`).

**Order on the wire (the part that must not be reordered).** `Manager.Open` returns at once. A refusal (2001 to 2006) still dials,
proves itself, waits for `HELLO_ACK` and sends a sealed `CLOSE` with the code instead of `READY` (the person learns why); no pty is
opened. An accepted open reserves a slot under the manager lock (the limit holds under concurrent opens), dials (30 s), sends `HELLO_AGENT`
with the RSA proof of the mTLS key (`SignProof`, salt 32), and **only after a `HELLO_ACK` whose transcript hash matches (constant time)** opens the pty and
starts the shell, then sends `READY`. A forged ACK, an ACK of the wrong kind or no ACK in 15 s starts nothing. The data
connection uses `Client.currentDialer()`, so it has the same client certificate, the same pinned gateway CA and the same proxy as `/ws`
(`deriveGatewayURL`); the sub-protocol `sencai.agent-shell.v1` must be negotiated.

**Spawn (`internal/shell/spawn_linux.go`).** With systemd (`/run/systemd/system` exists) the shell is a transient unit
`sencai-shell-<sid>` started by `systemd-run` (argv pinned by `TestSystemdRunArgv`). The unit runs as **root** and its one process is `login -p -f <account>` (login(1) of the host,
`-f` because the platform and `shell.yaml` already decided who the person is): `Type=exec`, `TTYPath=/dev/pts/N` (the agent opens the pty and gives the slave to the account),
`KillMode=control-group`, `RuntimeMaxSec=max+60`, `XDG_SESSION_CLASS=none`. login(1) opens the PAM session as root, drops to the account for its login shell and, when the shell
ends, closes the session as root: that is what records the login AND the logout (utmp/wtmp on classic hosts, wtmpdb on Debian 13) as a console login does. Do NOT go back to `--uid=<account>`
with `PAMName=login`: systemd then runs its PAM helper as the account, which cannot write the root-owned wtmpdb, and every session stays "still logged in" in `last` (measured on Debian 13).
The unit is a child of PID 1, so it has neither `NoNewPrivileges` nor `ProtectSystem` of the agent unit: `sudo` and writes to `/etc` work as on any login.
**No fallback to a direct child when systemd runs** (a missing `systemd-run` or `login` is a refusal, `spawn_failed`); only a host without systemd gets the `setsid`
child (own session, the pty as controlling terminal, `Credential` with the account's groups; `Stop` kills the session, not processes that left it with setsid; no login record).
Traps found on real systemd 257 (Debian 13, `scripts/integration-shell-debian13.sh`), all pinned: `pam_systemd` (in every Debian PAM stack) **moves the process into `session-N.scope`, outside the unit's control group**,
so `systemctl stop` ended the shell but not a `nohup`/`setsid` process it left behind: `XDG_SESSION_CLASS=none` (login -p hands it to PAM) keeps the PAM session and the
process in the unit. The price: no logind session (`loginctl`, `XDG_RUNTIME_DIR`, a user manager), and **systemd before 258 logs `pam_systemd: Failed to create session: Invalid session class none` (priority err) once per session**
(the class is valid from 258; the session carries on either way; the only silent alternative is an own PAM service file per host, which was not built). login(1) flushes the terminal and calls `vhangup()` before it starts the shell,
so what the person types in the first moments is lost and the master reads `EIO` once: `outLoop` does not take an `EIO` for the end of the shell while the unit lives in the first `Timers.Hangup` (5 s);
a test types the command again until the shell answers (`shellUp`). Earlier trap: `--working-directory=~` is expanded by `systemd-run` itself (so login(1) now does the `chdir`, no property is needed).

**Session (`session.go`).** Output: the pty master is read only while there is credit (256 KiB per direction, `WINDOW` after 128 KiB consumed; at zero credit the agent stops
reading the pty so the program blocks on its write). Input is queued bounded by the credit it granted and written by one goroutine. Strict sequence numbers and the AEAD tag: any gap,
repeat, bad tag, text message, unknown frame type or a `WINDOW` above the limit ends the session with `CLOSE 1003`. The relay sends `PING` every 20 s; 60 s of silence ends it. Idle and maximum are enforced by the agent
(`monitor`, 1 s tick), and so is the kill marker of the CLI. The end of a session (any cause, the first wins) sends `CLOSE`, closes the connection, stops the unit (`systemctl stop`, systemd kills the whole
control group), closes the pty and removes the record. `closeConn` writes the registry NAME of the code (`idle`, `normal`, ...) as the reason of the WebSocket close frame, in clear, so the gateway can tell the ledger how the session ended (protocol 10.1); advisory, never used for a decision.

**What ends sessions.** `shell_close` (sid or `*`; reasons map to 1010 to 1013), `capabilities_update`/signed caps without `shell` (1011), revoke (1013, before the state is wiped, new opens refused),
an update (1014, BEFORE the binary is replaced; a `shell_open` during the drain is `agent_updating` from the verifier), the agent's exit (1015), a policy that forbids (1016), idle (1001), maximum (1002),
the person closing, the shell exiting (1000, reason `exit=<n>` in the setsid mode and `exit` under systemd, where the unit is collected at once and its status is gone), `sencai-agent shell kill`.

**CLI.** `sencai-agent shell status` prints the policy (file state or why it is unusable, mapped people and accounts, `allow_root`, limits), whether `shell` is granted, and the running sessions from `/run/sencai-agent/shell/<sid>.json`
(0600, cleared at agent start; contains the person's subject and e-mail, no key, no terminal data). `shell kill [sid|--all]` (root only) writes a marker the agent looks at every second (so it reports `admin`) and stops the unit itself, so it works with a hung or dead agent.

**Reporting.** `command_status` carries an informative `shell` member `{enabled, mapped_users, allow_root, max_sessions, active_sessions, error?}` (no names, addresses or keys) so the UI can say "shell ready"; it is never used to authorise.

**Journal.** At open: `shell open sid=%q by=%q email=%q user=%q`, at refusal `shell refused ... code=`, at end `shell close ... code= reason= seconds= bytes_in= bytes_out=`. Values from outside are quoted and clipped. The terminal content is never logged.

**Tests.** `internal/shell/*_test.go` use the real pty and the setsid mode as an unprivileged account (no systemd needed) against `internal/shell/shelltest` (an in-memory connection and a relay that speaks the protocol with the same pure functions); `internal/ws/shell_test.go`
drives the signed frames through the real read loop. `scripts/integration-shell-debian13.sh` (Docker, `debian:13` with systemd as PID 1) runs `-tags integration` tests as a systemd service WITH the agent unit's sandbox and proves what unit tests cannot: the shell is
the person's, outside the sandbox (`NoNewPrivs: 0`, `sudo` writes to `/etc`), PID 1 is its parent, and the end of the session kills `nohup`, `setsid` and subshell leftovers.

## Client certificate renewal (VULN-59)

The mTLS client certificate the gateway issues at enrolment (365 days) is renewed by the agent itself; there is nothing for the operator to do. Code: `internal/ws/certrenew.go` (the loop and the request), `internal/credstore` (the files). The gateway side is `agent-gateway` `POST /renew`, the platform side `sencai-backend` `internal/sencaiagent/certrenewal.go`.

- **When:** at 60-67 % of the certificate's life (a fraction fixed per agent id, `renewDueAt`). **How:** a NEW RSA 2048 key is generated on the host (never reuse the key: the gateway refuses a CSR with the key of the certificate that asks, and the secret delivery proof needs RSA), the CSR goes to `POST {gateway_url}/renew` over mTLS with the CURRENT certificate through the same proxy handling as the WebSocket (`netproxy`). No enrolment token.
- **Install is two-phase.** `credstore.Install` keeps the replaced pair as `cert.pem.prev` / `key.pem.prev` until the new certificate has connected once (`confirmRenewedCert` in `runOnce` deletes it); if the gateway answers 403 to the new certificate in between, `rollbackRenewedCert` puts the old pair back. `credstore.Load` never trusts file names: it uses the first pair whose key matches its certificate and which has not expired, out of the pairs the files can form, so an agent that died half way through a swap still starts (`Recover` at the start of `Run`).
- **Everything that holds the key is reloaded**: the dialer (`setDialer`, read by `Run` for every connection) and the host secret delivery proof signer (`loadProofSigner`). A new place that caches the client key or certificate must be reloaded in `reloadCredentials`, or it keeps presenting the retired one.
- **The session ends on purpose** after a renewal (`errCertRenewed`, no backoff): the old connection presents the old certificate, which the platform retires at the first connection with the new one.
- **Gotchas.** `buildTLSConfig` now reads the pair through `credstore.Load`, not `tls.LoadX509KeyPair` on the two configured paths. A failed WebSocket handshake is a `*dialError` that carries the HTTP status (`errors.As`); its text is unchanged. An agent whose certificate has already expired cannot renew (TLS refuses it first) and has to enrol again; `REENROLL_REQUIRED` means the identity is older than the platform's limit (730 days) and a person has to issue a new enrolment token.

## Gateway CA set (VULN-61)

The agent trusts the gateway's TLS certificate through the CAs in `ca.pem`. Enrolment writes the first one; a root-signed `gateway_ca` frame replaces the whole set, so the CA of the gateway can be rotated without an agent losing its connection. Code: `internal/fleetsig/gatewayca.go` (the verifier rules), `internal/ws/gatewayca.go` (writing `ca.pem`, the verified root, reconcile), `internal/trustpull` (the second source), `cmd/fleet-trust/gatewayca.go` (the operator tool).

- **Why a signed frame and not the `/renew` answer.** `/renew` is authenticated only by a chain to the CA the agent already trusts. A CA that is stolen (the reason to rotate) could hand the agent its own successor that way. The frame is signed by the offline roots, so neither the gateway nor any CA can add or remove a CA by itself.
- **Frame.** `{v, kind:"gateway_ca", kid, epoch, iat, why, args:{ca_set:[PEM,...]}}`, the COMPLETE set (1-4 self-signed CA certificates, valid now, RSA >= 2048 or ECDSA P-256/P-384). Envelope, signatures, epoch and idempotence are those of `trust_update`. **A set with a CA the agent does not trust yet needs min(2, n) different roots; a set that only removes CAs needs one; an empty set is never valid.**
- **No-brick rule.** The set must contain the CA that verified the agent's last successful handshake with the gateway (`would_lose_gateway`); before the first connection it must share a CA with `ca.pem`. So the frame that drops the old CA is accepted only by an agent that has already talked to the gateway through the new one. The root is recorded after every handshake (`NoteGatewayRoot`, `state.gateway_ca.last_root`).
- **Apply.** The verifier decides and commits the state first; `ws` then writes `ca.pem` (tmp file, fsync, rename; the previous one stays as `ca.pem.prev`) and rebuilds the dialer. A crash between the two is finished at the next start (`reconcileGatewayCA`, only while every CA in the file belongs to the set, never over a `ca.pem` that holds an unknown CA, which a new enrolment wrote). The same frame arriving again changes nothing.
- **Two ways in.** The gateway sends the frame at connect (only to agents that report `proto >= 4`), and the agent pulls `<release mirror>/trust/gateway-ca.json` hourly (`gateway_ca_url`, `off` switches it off). Where it came from decides nothing; the signature does.
- **Reporting.** `command_status` carries `ca_epoch` and `ca_fps` (first 16 hex of each CA in `ca.pem`); `sencai-agent signing status` prints the epoch, the number of CAs and the last root. The report is a hint for the operator (the gateway counts agents by epoch to decide when the switch is safe), never proof.
- **Operator.** `fleet-trust ca-build --primary-root ... --epoch N --ca ca1.pem --ca ca2.pem --out FILE`, then `sign` by each root and `verify --in FILE --current-ca ca.pem --last-root SHA256` for a given agent state. The rotation procedure (script, gates, what happens to an agent that was offline across the switch) is in agent-gateway's CLAUDE.md and `orchestration/scripts/rotate-agent-gateway-ca.sh`.
- **Dev.** A dev reference build carries two DEV trust roots (`scripts/gen-dev-fleet-roots.sh`, `build-dev-reference.sh --dev-roots`); they are never in a release and the release guards refuse them.

## Tech stack

| Layer | Technology |
|-------|------------|
| Language | Go 1.27 toolchain, `go.mod` minimum `go 1.26.0` (no separate `toolchain` directive; toolchain moved 1.25 -> 1.27 on 2026-11-27 for the standard-library fixes govulncheck reported; pinned via the `golang:1.27-alpine` image in `scripts/go-docker.sh`, both Dockerfiles and all three CI workflows — raised from 1.22 on 2026-09-10 to pick up a `golang.org/x/net` security bump) |
| CLI | spf13/cobra (host-fleet binary only — `cmd/k8sagent` doesn't use cobra) |
| WebSocket | gorilla/websocket (host-fleet only) |
| Telemetry | shirou/gopsutil/v3 (cpu, mem, disk, host) — host-fleet only |
| Configuration | gopkg.in/yaml.v3 (host-fleet); `cmd/k8sagent` reads only env vars, no config file |
| TLS | stdlib `crypto/tls` (mTLS client cert) — host-fleet only |
| Kubernetes | `k8s.io/client-go` `v0.31.14` (the last version declaring `go 1.22.0` — well under this repo's `go 1.26.0`, builds with no change needed) — `cmd/k8sagent` only |
| Build targets | `Dockerfile` → `sencai-agent`; `Dockerfile.k8sagent` → `sencai-k8s-agent`; both `FROM scratch` |

---

## JSON formats

### Heartbeat (agent → gateway)

```json
{
  "type": "heartbeat",
  "agent_id": "...",
  "timestamp": 1718900000,
  "cpu_percent": 12.5,
  "memory_used_bytes": 1073741824,
  "disk_used_bytes": 21474836480
}
```

### Server-push (gateway → agent)

Capability update:

```json
{ "type": "capabilities_update", "capabilities": ["monitor", "patch_management:apply"] }
```

Custom probe definition update (mirrors the `capabilities_update`
mechanism 1:1, just a different payload shape):

```json
{ "type": "probes_update", "probes": [
  { "id": "...", "name": "keycloak image check", "binary": "docker",
    "args": ["inspect", "--format", "{{.Config.Image}}", "keycloak"],
    "timeout_seconds": 30, "interval_minutes": 60 }
] }
```

Every `binary` is re-validated against `internal/probe.AllowedBinaries`
BEFORE it's written to `cfg.Probes` (`internal/ws/client.go`
`handleProbesUpdate`) — a definition with a disallowed binary is
silently dropped from the list (logged as a warning), the rest of the
batch is processed normally, the same fail-closed discipline as
`capabilities_update`. Persisted to `config.yaml` through the same
mechanism as `capabilities`. The gateway side of this exchange (where
`probes_update` originates — a bridge polls sencai-backend's `GET
/probe-definitions/for-agent/{agentId}` and pushes on change) was, for a
while, the missing half of this handshake: this repo and sencai-backend
both had their side ready before agent-gateway actually relayed
anything.

Update-available notification (self-update, sent by the gateway's bulk
force-update action):

```json
{ "type": "update_available", "version": "v0.5.0", "ring": 100 }
```

Requires a locally granted `agent:update` capability — see "Self-update
with ring rollout" above for the full behavior of
`handleUpdateAvailable` (download+verify+swap, health check, rollback
on failure, `update_result` sent back). `ring` is informational only —
the message is addressed to this specific connection, so the agent
doesn't re-check the ring as a second gate.

Revocation:

```json
{ "type": "revoke", "reason": "customer_requested" }
```

Remote command (`POST /dispatch-exec` on agent-gateway):

```json
{ "type": "exec", "command": "systemctl status nginx", "result_id": "...", "timeout_seconds": 30 }
```

Requires a locally granted `exec` capability (deny-by-default, see
above) — without it, the agent replies with `exec_result` and
`status: "blocked"` and never runs the command. `command` is split
purely on whitespace and run as argv (`exec.CommandContext`), **never**
through a shell — quoting/escaping in `command` doesn't behave like a
shell would, it's just split literally on whitespace.

**Size limits (2026-10-25).** The result of an `exec` is one frame that
agent-gateway limits (`WS_MAX_MESSAGE_BYTES`, 4 MiB by default; an
oversized frame closes the agent's connection), so the agent keeps at most
256 KiB of stdout and, separately, 256 KiB of stderr
(`maxExecStreamBytes`), followed by a marker line `[output truncated: only
the first N bytes were kept]` when output was discarded. The agent also bounds
what it reads: `readLoop` sets `SetReadLimit(4 MiB)`
(`maxServerMessageBytes`), so an oversized server-push frame ends the session
(the agent reconnects) instead of being buffered in memory.

Patch apply. **Retired 2026-11-09 (VM-A01).** The frame `{ "type": "apply_patches", "result_id": "...", "maintenance_windows": [...] }`
(F2.AGT.04) and its signed twin, the kind `patches`, ran `apt-get upgrade -y` for every package with no list. They are
still decoded and now only answer a refusal:

```json
{ "type": "patch_apply_result", "agent_id": "...", "cid": "<result_id>", "result_seq": 1, "final": true, "status": "refused", "reason": "blanket_upgrade_retired" }
```

The replacement is the signed kinds `patch_preview` / `patch_apply` (see "Patch apply v2" above). Their result messages
(`patch_preview_result`, `patch_apply_progress`, `patch_apply_result`) and the gateway's `result_ack` are specified in
fix-design 7.5; the agent's exact shapes are in `internal/patchv2/preview.go` (`PreviewResult`),
`internal/patchjournal/types.go` (`ApplyResult`) and `internal/ws/patchreport.go` (envelope fields).

Network isolation — **live, not just a defined contract.**
sencai-backend's quarantine handlers call agent-gateway's bulk
`quarantine`/`quarantine_release` actions, and the gateway checks the
`quarantine:isolate`/`quarantine:release` capability before dispatching.
`reason` is always an empty string from today's caller (no payload is
sent):

```json
{ "type": "quarantine", "reason": "manual_trigger" }
{ "type": "quarantine_release", "reason": "operator_release" }
```

These require the `quarantine:isolate` / `quarantine:release`
capability respectively (independent grants — one doesn't authorize the
other). The isolation mechanism (iptables OUTPUT DROP + a comment tag)
lives in `internal/quarantine` — it runs on THIS agent's own host, not
on agent-gateway (see that package's doc comment).

**Gateway exception.** `SetQuarantine` always first inserts an `ACCEPT`
rule for `config.Config.GatewayURL`'s hostname (resolved to an IP in Go,
BEFORE any `iptables` change — a DNS lookup is also outbound traffic,
which a blanket `-j DROP` would itself block if already active) and only
then adds `-j DROP` at explicit position 2 (below the exception). The
insertion order is deliberately reversed from the final order in the
chain — `iptables -I OUTPUT` with no number always inserts at the top,
so the most-recently-inserted rule is evaluated first. Without this
exception, quarantine would also cut off the agent's own control WS
channel, and `quarantine_release` would never reach the machine
(permanently cut off). Self-heal: if a `DROP` rule already exists
without the exception (an agent quarantined by an older binary that
predates this fix), `SetQuarantine` only adds the missing exception, it
doesn't re-insert `DROP`.

---

### WS frames (agent → gateway) — acknowledgements/results

```json
{ "type": "exec_result", "result_id": "...", "exit_code": 0, "stdout": "...", "stderr": "...", "duration_ms": 42, "status": "completed" }
```

`status` is one of `completed` (the process finished, exit_code may be
non-zero), `failed` (couldn't be started / timed out), `blocked`
(denied by the local capability gate).

```json
{ "type": "quarantine", "success": true }
{ "type": "quarantine_release", "success": false, "error": "quarantine: iptables -S OUTPUT failed: ..." }
```

Acknowledgements match the `Type` of the message received;
`success`/`error` are extra fields beyond what agent-gateway's current
"quarantine echo" listener reads (just `Type`) — a forward-compatible
extension so an operator can never mistake message delivery for actual
isolation having happened.

**Periodic scan results.** `cmd/start.go`'s three goroutines (patch
scan, software inventory, CIS scan) send their results over the same WS
connection used for `exec_result`/`runbook_result` — no second
transport. Data collection always runs locally regardless of
capability; the capability only gates whether the result gets sent
(deny-by-default, the same pattern as `hasCapability` for exec/runbook
above).

```json
{ "type": "patch_scan_result", "agent_id": "...", "scanned_at": "...", "packages": [...], "package_mgr": "apt", "error": "" }
{ "type": "inventory_result", "agent_id": "...", "collected_at": "...", "packages": [...], "eol_findings": [...], "docker": {"docker_version": "24.0.7", "containers": [{"name": "keycloak", "image": "quay.io/keycloak/keycloak:24.0", "digest": "sha256:...", "status": "Up 3 days"}]}, "kubernetes_version": "", "error": "" }
{ "type": "cis_scan_result", "agent_id": "...", "hardening_score": 68, "total_tests": 208, "warning_count": 3, "suggestion_count": 12, "warnings": [...], "suggestions": [...], "error": "" }
```

Require the `patch_management:scan`, `inventory:scan`, and `cis:scan`
capabilities respectively — without the grant, the message just isn't
sent at all (only logged as "not sent", no explicit rejection ack,
unlike `exec_result`'s `status:"blocked"`, because it isn't refusing an
externally-triggered operation, just not uploading a scan that already
ran locally). The gateway forwards these to sencai-backend's scan-report,
inventory-report, and CIS-scan-report endpoints respectively — wired up
on the gateway side in a later release.

**`inventory_result` is format v2 (contract `inventory-v2`).** The message stays flat and v1 keys keep their
names and meaning; new keys: `format_version` (2; absent = v1 agent), `host` (`os.{id,version_id,version_codename,pretty_name}`,
`arch`, `kernel_release` = the RUNNING kernel, `reboot_required` (omitted when the check itself errors),
`reboot_required_packages` (max 50), `k3s_version`, `containerd_version`), per package `arch`, `src_name`,
`src_version` and (rpm, non-zero only) `epoch`, per container `image_id` and `repo_digests`. `packages[].source` stays
the package MANAGER. `eol_findings` and every list are always arrays (never `null`). The canonical example is
`testdata/inventory-v2.golden.json` (copied byte for byte, sha256 `e4e9d8e3…fd7a131`, pinned by
`TestGoldenFixtureIsTheContractOne`); `internal/ws/inventory_test.go` proves the encoded frame equals it. Rules that
are easy to break: only dpkg state `i` is listed (`rc`/`iU`/`iH` are not software on the disk); the k3s and
containerd binaries are run only from fixed paths (`internal/inventory/host.go`), never via PATH or a shell;
`inventory.Limit` (20 000 packages, 255 bytes per string, cut on a character boundary) and the 4 MiB frame fit in
`ws.EncodeInventoryResult` are applied to what is sent, so both the agent and `sencai-agent inventory` obey them;
Docker image inspection is capped at 200 images and 30 s per scan and a failure leaves `repo_digests: []`.

**Offline spool (`internal/spool`, `internal/ws/deliver.go`).** `SendInventoryResult`,
`SendPatchScanResult` and `SendCISScanResult` go through `Client.deliverResult`: write the frame, and
when that fails (`errNotConnected`, write error) keep it in `<state dir>/spool/<kind>.json`
(`/etc/sencai-agent/spool/`, next to `config.yaml`, so revoke removes it). Only the newest result of a
kind is kept (rename over the old file); `runOnce` starts `flushSpool` after every connect, which sends
what is there oldest first (by mtime, ties in `spool.Kinds` order) and removes each file after a
successful write. `Client.deliverMu` (lock order `deliverMu`, then `mu`) makes "send live and drop the
older spooled one" and the flush exclusive, so a result is never sent twice and an older one never goes
out after a newer one; the scan goroutines of `cmd/start.go` can finish at any instant of a reconnect.
**No end-to-end acknowledgement** exists in this wave (the gateway relays fire-and-forget): a
successful `WriteMessage` counts as delivered, and a result lost after that is not resent. Before a
spooled result is sent it must still pass the capability for its kind, carry this agent's `agent_id`
and fit the 4 MiB gateway frame (`maxResultFrameBytes`); otherwise it is discarded, because it would
fail the same way on every reconnect. The agent runs as root, so the spool is defensive: plain
`Mkdir` (never `MkdirAll`: a revoked agent must not recreate `/etc/sencai-agent`), the directory is
opened with `O_NOFOLLOW|O_DIRECTORY` and everything is done relative to that descriptor, it must be
owned by the agent user with no group/other bits, its parent must not be group/other writable, a file
must be a single-linked regular file owned by the agent user with mode at most 0600 and at most 8 MiB
holding a JSON object of its own kind; anything else is unlinked (the link, never the target) and logged.
`spool_other.go` makes the spool a no-op off Linux. A `Client` built as a literal (older tests) has no
spool and drops offline results as before.

**Proxy (`internal/netproxy`).** The WebSocket dialer (`ws.newDialer`) and the enrollment transport
(`cmd.newEnrollTransport`) use `netproxy.ForRequest`, i.e. `http.ProxyFromEnvironment`: `HTTPS_PROXY`,
`NO_PROXY`, lower-case spellings, and Go's rule that loopback is never proxied. Only an `http://` proxy URL
is accepted (HTTP CONNECT): net/http runs the TLS handshake with an `https://` proxy using the same
`tls.Config`, so the pinned-fingerprint callback of enrollment would check the PROXY's certificate. TLS
to the gateway (mTLS, `ca.pem`, the pin) happens inside the tunnel and is unchanged. Credentials in the
proxy URL are never logged: `netproxy.Describe` prints scheme and host, `netproxy.Scrub` removes the
environment's proxy credentials from error text before `Run` logs it and before `enroll` prints it.
`netproxy.FromEnvironment` is a variable only because net/http reads the environment once per process
and tests need to change it (`proxytest.UseEnv`); nothing else assigns it. `internal/netproxy/proxytest`
(CONNECT proxy, certificate authority) is imported by tests only. Test against `gateway.test`, never
`127.0.0.1`: requests to a loopback address bypass any proxy. **Quarantine behind a proxy (VULN-57):**
`internal/quarantine` asks `netproxy.ForRequest` about the https form of the gateway URL (the question the
WebSocket dialer asks, so `NO_PROXY` and the loopback rule decide the same way) and, when a proxy is used,
adds a second ACCEPT rule for the proxy's IPv4 address and TCP port (80 when the URL names none), tagged
`sencai-quarantine-proxy-<agentID>`; DROP then goes at position 3, not 2. Release reads the address and port
back from the live chain, never from the environment. The proxy is resolved before any rule changes and an
unresolvable proxy refuses isolation (same rule as the gateway). **Residual risk, inherent to an HTTP proxy:**
an isolated host can still use the proxy for whatever the proxy's own access list allows; say so wherever
quarantine is described. Verified on dev 2026-11-26 with two temporary Hetzner servers (agent host and a
tinyproxy that allowed CONNECT only to the gateway port): the old code cut the link through the proxy, the new
one kept it.

**`inventory_result`'s `docker`/`kubernetes_version` fields.** `docker`
is `null`/absent if this host has no reachable Docker Engine (a
missing/unreachable `/var/run/docker.sock`, configurable via
`docker_socket_path`) — that's a normal, common state, not an error. If
Docker is reachable, `docker` is always a non-empty object, even when
`containers` is an empty array — `null` vs. `{"containers": []}` needs
to stay distinguishable, so "Docker isn't here" is never
indistinguishable from "Docker is here and has no containers" (the same
class of bug `internal/cis` scanner.go's hardening-score guard avoids).
`kubernetes_version` is an empty string on a host with no `kubelet` node
agent (the common case for VM/Compose hosts) — it's node-level detection
(does a kubelet run on THIS host?), not a cluster-wide workload
inventory (that's a separate `k8s-agent` process, out of scope for this
document).

**Custom probe result.** `RunDueProbes` (`internal/ws/client.go`),
called from its own goroutine in `cmd/start.go` on a 1-minute ticker,
runs every `cfg.Probes` definition whose `interval_minutes` has elapsed,
and sends the result:

```json
{ "type": "probe_result", "agent_id": "...", "probe_definition_id": "...", "output": "...", "exit_code": 0, "truncated": false, "error": "", "collected_at": "..." }
```

Unlike the patch/inventory/CIS scans above (where the local scan always
runs and only the send is gated), the `probe` capability gates the
EXECUTION itself — without the grant, `RunDueProbes` never calls
`internal/probe.Execute`, no matter what's in `cfg.Probes`.
`internal/probe.Execute` also re-validates `binary` against
`AllowedBinaries` (defense in depth — the same check already happened
when `probes_update` was received above), enforces a rate limit of 6
runs/hour per probe ID (in-memory, mirroring `internal/runbook`'s
per-action limiter), and truncates combined stdout+stderr to 64 KiB with
`truncated: true`. The gateway relays this to sencai-backend's
probe-results endpoint — wired up on the gateway side.

**Self-update attempt result.** `handleUpdateAvailable`
(`internal/ws/client.go`) sends this after an attempt completes
(whether it succeeded or failed):

```json
{ "type": "update_result", "agent_id": "...", "status": "applied", "from_version": "0.4.2", "to_version": "v0.5.0", "error": "" }
```

`status` is one of `applied`/`failed`/`skipped`/`blocked` (see
"Self-update with ring rollout" above for the full behavior). The
gateway today only logs this message as an audit line — sencai-backend
has no dedicated ingest route for update results.

### Host secret delivery frames (contract §4.2)

Gateway → agent (routed by `readLoop`, handled by `secretdelivery.Handler`):

```json
{ "type": "secret_delivery", "command_id": "<doc>", "command_type": "secret_delivery.apply", "payload": { "v": 1, "secret_injection_id": "<doc>", "method": "file", "path": "/run/sencai-secrets/app/db-password", "mode": "0600", "owner": "root", "group": "root", "value_version": 3, "generation": 7 } }
{ "type": "secret_material", "command_id": "<doc>", "alg": "X25519-HKDF-SHA256-AES256GCM-host-v1", "epk": "…", "nonce": "…", "ct": "…", "value_version": 3 }
{ "type": "secret_material_refused", "command_id": "<doc>", "status": 503 }
```

Agent → gateway. Every one carries a proof signed with the agent's mTLS key; the
gateway adds the certificate of the TLS session and relays it to sencai-backend:

```json
{ "type": "secret_material_request", "command_id": "<doc>", "recipient_public_key": "<b64url X25519, no padding>", "proof_ts": 1789000000, "proof_sig": "<b64url RSA-PSS>" }
{ "type": "secret_delivery_result", "command_id": "<doc>", "status": "completed", "message": "applied_created: wrote /run/sencai-secrets/app/db-password (mode 0600, owner root:root)", "proof_ts": 1789000000, "proof_sig": "…" }
{ "type": "secret_delivery_report", "report_b64": "<b64url of the §5.9 report JSON, ≤ 64 KiB decoded>", "proof_ts": 1789000000, "proof_sig": "…" }
```

In `secret_material_refused`, `status` is the backend's HTTP status: `0` means
the backend could not be reached, and `429` means this connection already has 4
material relays in flight. No agent frame carries `payload`, `epk`, `nonce` or
`ct`. Only `secret_material_request` carries key material, and that is a public
key. For what the agent does with each frame, see the `secret:deliver` section
above.

---

## Configuration

`/etc/sencai-agent/config.yaml`:

```yaml
gateway_url: https://agent-gateway:4400
agent_id: <uuid>
cert_path: /etc/sencai-agent/certs/cert.pem
key_path: /etc/sencai-agent/certs/key.pem
ca_cert_path: /etc/sencai-agent/certs/ca.pem
capabilities:
  - monitor
log_shipping_enabled: false
loki_url: ""
log_file_patterns:
  - /var/log/syslog
  - /var/log/messages
  - /var/log/*.log
org_id: ""
docker_socket_path: /var/run/docker.sock
# optional: base seconds after the first gateway connection (defaults 60 / 120 / 180; a random share of the same value is added)
# first_scan_inventory_seconds: 60
# first_scan_patches_seconds: 120
# first_scan_cis_seconds: 180
probes:
  - id: "..."
    name: "keycloak image check"
    binary: docker
    args: ["inspect", "--format", "{{.Config.Image}}", "keycloak"]
    timeout_seconds: 30
    interval_minutes: 60
```

Certs in `/etc/sencai-agent/certs/` (directory `0700`, `key.pem`
`0600`).

---

## Gotchas

- **The first `cpu.Percent` reads 0** — gopsutil computes load relative
  to the previous call; the first sample after process start has
  nothing to compare against. This is expected; later heartbeats carry
  real values.
- **Trust-on-first-use only for enroll** — the gateway presents a
  self-signed server cert on first contact and only sends the CA in the
  response. `enroll` therefore can't verify the server against system
  CAs, but it MUST NOT handle that with unconditional
  `InsecureSkipVerify` (the earlier behavior — a MITM during the enroll
  window could steal the token or substitute its own CA, which the
  agent would then trust for its entire lifetime) — it requires either
  `--gateway-fingerprint <sha256>` (pins the TOFU connection against
  MITM via `VerifyPeerCertificate`, preferred) or an explicit
  `--insecure-tofu` opt-in with a loud stderr warning; without one of
  the two, `enroll` fails immediately at startup (`cmd/enroll.go`).
  **After enrollment**, the client (`start`) verifies the server
  against `ca.pem` (RootCAs) and never uses `InsecureSkipVerify` — if
  loading/parsing the CA **or the client certificate/key** fails, the
  connection fails closed instead of being established
  (`internal/ws/client.go buildTLSConfig`) — the earlier behavior for
  the client certificate only logged a warning and continued without
  mTLS (a silent downgrade to an unauthenticated connection).
- **Runs as root** — gopsutil needs root for system metrics; the
  systemd unit runs as `root` with `CAP_NET_ADMIN` (for future network
  capabilities) and `ReadWritePaths=/etc/sencai-agent /usr/local/bin`.
- **Revoke doesn't exit the process from inside the library** —
  `internal/ws` never calls `os.Exit`; it returns the sentinel
  `errRevoked` up to `cmd/start`, which then exits 0.
- **Reconnect backoff** — starts at 1s, caps at 60s, resets to 1s after
  a connection that stayed up for at least 30s. Context cancellation
  (SIGINT/SIGTERM) always takes priority over a retry.
- **Runbook action parameters are validated strictly (2026-10-25)** —
  `clear_disk_space` only cleans under `/tmp`, `/var/tmp`, `/var/log`,
  `/var/cache` (checked on the symlink-resolved path, `find -xdev`,
  `older_than_days` a whole number 1..3650); `kill_process` takes an exact
  process NAME (`pkill -x`; `sshd`, `sencai-agent`, `systemd`, `init` are
  protected), no longer a `pkill -f` pattern; `restart_service` rejects unit
  names starting with `-` and runs `systemctl restart -- NAME`.
  `run_approved_script` (VULN-72) resolves symlinks (the RESOLVED path must be inside the resolved
  `/etc/sencai-agent/scripts/`), requires a root-only directory chain and a regular, root-owned,
  single-link, executable file not writable by group/others, and executes the open descriptor
  (`$0` is `/dev/fd/3`); dry run applies the same checks (`internal/runbook/approved_script_linux.go`). Every action's
  output is capped at 64 KiB (`internal/outcap`) because a runbook result is one
  WS frame. Tests: `internal/runbook/executor_test.go`.

---

## Building and running

There's no Go toolchain assumed on your machine — `scripts/go-docker.sh`
runs `go` inside `golang:1.27-alpine` with cache volumes, pinned to the
toolchain declared in `go.mod`.

```bash
# tests + vet via the helper (preferred path)
./scripts/go-docker.sh build ./...
./scripts/go-docker.sh vet ./...
./scripts/go-docker.sh test ./...

# both binaries
./scripts/go-docker.sh build -o /tmp/sencai-agent .
./scripts/go-docker.sh build -o /tmp/sencai-k8s-agent ./cmd/k8sagent

# images (two Dockerfiles, two different images)
docker build -t sencai-agent .
docker build -f Dockerfile.k8sagent -t sencai-k8s-agent .

# running the host-fleet agent locally
SENCAI_ALLOW_INTERNAL_GATEWAY=1 ./sencai-agent enroll --gateway https://agent-gateway:4400 --token <token>
./sencai-agent start
./sencai-agent status
```

`cmd/k8sagent` **can't meaningfully run outside a cluster** — it exits
at `rest.InClusterConfig()` with a message saying it's only meant to run
as a pod with a mounted ServiceAccount token. That's correct behavior,
not a bug; test it locally via `internal/k8s/*_test.go`
(`httptest.Server` for the HTTP contract, `client-go/kubernetes/fake`
for the Kubernetes side).

⚠️ **`go build ./...` does not compile test files.** A package whose
`_test.go` file fails to compile passes the build cleanly and its tests
simply **don't run** — a green build and a broken test suite look
identical from the outside. Always run `vet` **and** `test`, not just
`build`.
