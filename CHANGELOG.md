# Changelog — sencai-agent

All notable changes to the Sencai Agent binary.

Format: [Keep a Changelog](https://keepachangelog.com/) | Versioning: [Semantic Versioning](https://semver.org/)

---

## [Unreleased]

### Added (2026-11-01 — VM-301: opt-in cluster inventory in the in-cluster agent, `cmd/k8sagent`; contract "cluster inventory" M3)

- **The in-cluster agent can report what runs in the cluster.** With `SENCAI_INVENTORY_ENABLED=true` it lists nodes, namespaces, running pods (aggregated to workloads with their container images, digests and security flags), and, once VM-302/VM-303 land, network policies, ingresses, RBAC bindings and Argo CD Applications; projects every object down to an allowlist; and uploads the result as a `begin` / size-capped `chunk`s / `commit` snapshot on its own endpoint, `POST /api/v1/k8s-agents/{id}/inventory`, on its own ticker (default 900 s, 60 to 86400), separate from the 30 s heartbeat. An unchanged cluster costs one small request (`begin` carries a content hash that leaves out pod counts; the backend answers `unchanged`). **Off by default:** with the feature off there is no goroutine and no request, and nothing new is read.
- **What leaves the cluster is decided by the types, not by RBAC** (`inventory_project.go`). A LIST of pods returns full Pod objects (env values, args, volumes, secret references, annotations; with `kubectl apply` the whole applied manifest in `last-applied-configuration`). The API's JSON is decoded into structs that have no field for any of that, so it is never decoded, retained, serialised or logged; `labelSubset` keeps six closed label keys and discards every other label while scanning, `presenceSet` only records that `cpu`/`memory` requests exist, `countOnly` only an array's length. `spec.nodeName` is read only to look up the node's `os/architecture` and is never stored. Nothing in the inventory path imports `k8s.io/api/*` or the typed clientset, and nothing in it can reach `Health`.
- **Configuration** (`inventory_config.go`): `SENCAI_INVENTORY_ENABLED`, `_INTERVAL`, `_SECTIONS`, `_NAMESPACES_ALLOW`, `_NAMESPACES_DENY`, `_DRY_RUN` (`off`/`summary`/`print`). A bad value never crashes the agent: the feature stays off and the reason (<= 255 characters) is reported in the heartbeat. Namespace scope: exact DNS-1123 names or one trailing-`*` prefix, <= 50 each, deny wins; an exact allow list is listed namespace by namespace (denied pods never enter memory), exact deny entries become `metadata.namespace!=x` field selectors, and the client-side filter always runs as well. The wire carries only mode, counts and `namespaceFilter.hash` (SHA-256 of the sorted lists), never the names, so swapping `deny:[a]` for `deny:[b]` moves the scope even though the counts are equal.
- **Reads** (`inventory_kube.go`): `Discovery().RESTClient()` with an explicit JSON `Accept`, own pager (`limit`/`continue`, no `resourceVersion`), pod pages of 250, every page read through `io.LimitReader` and refused above 32 MiB, 30 s per page and 5 min per cycle. A 410 restarts a list at most twice (`listAll`), then the section is `error`/`gone_exhausted`. A failed list sends **no** records of that section; a 403 is `forbidden:<resource>` and is reported as such, never as a clean cluster. The cluster `uid` (namespace `kube-system`) comes from its own GET every cycle, whatever the filter and the sections say; a failed GET leaves it empty (the backend reads empty as "unknown", not "changed").
- **Derivations** (`inventory_workloads.go`, `inventory_image.go`): the controller of a pod from its owner references (a `ReplicaSet` named `<deployment>-<pod-template-hash>` is reported as the Deployment with `controllerInferred: true`, no extra RBAC verb), containers merged on `(init, name, image, imageId, platform)` with worst-case flags (`privileged` OR, `runAsNonRoot`/`readOnlyRootFs` false < unset < true, `requestsSet` AND, `capabilitiesAdd` union), workload-level `serviceAccount` (most frequent), `automountToken` (least protective present), `platform` from the node the pod runs on (a DaemonSet over mixed architectures yields one record per platform), and `ParseImage` / `ResolveDigest` (digest kinds `repo_digest`, `spec_pinned`, `config_id`, `none`), which run the 17 shared vectors of `testdata/image-ref-vectors.json`.
- **Wire and limits** (`inventory_wire.go`, `inventory_chunk.go`): wire types for all seven sections are defined once (VM-302/VM-303 do not touch them). `sectionResult.applyLimits` is the single place the limits of §4.6.4 are enforced for every collector: a record with a too long string or a control character is **omitted, never shortened**, an over-limit section keeps its sorted prefix, and either makes the section `partial` so the backend never sweeps it. Chunks are at most 700 KiB and 200 per snapshot, a record is never split, the snapshot in memory is capped at 24 MiB (the largest section is cut and becomes `partial`).
- **Runner** (`inventory.go`, `inventory_client.go`): its own goroutine, first run 30 to 90 s after the credentials appear, interval +-10 %. `Run` publishes `(agentId, connectionToken)` to a `credentialHolder` after every registration, re-registration or reuse of a persisted identity, and the runner reads it for every request, so a rotated token is used at once; a 404 never makes the runner re-register. Reactions follow the table of §4.7 (404 from the backend = suspect token, 60 s doubling to the interval; a non-backend answer = transient with 2 s to 60 s backoff and a 30 min sleep after five in a row; 501/400/429/409/503/413/422 each as specified; 5xx and network errors retried three times at 1, 3, 9 s +-25 %). Redirects are refused, error bodies are sanitised, and only a problem+json answer may say anything about the token. A panic is contained per collector and per cycle and logged without its value.
- **`BackendClient.Heartbeat` gained a parameter and every heartbeat now carries `inventory`** (`InventoryReport`: protocol, enabled, interval, sections, namespace-filter shape, dry run, config error, last result). An agent that knows the feature always sends it, also when it is off; an old backend decodes the heartbeat leniently and ignores it. The existing test call sites were updated for the new parameter.
- **Dry run:** `summary` logs counts per section, `print` additionally logs begin, every chunk and commit exactly as they would be sent, one log line each. Nothing is sent. This is how a customer's security review (and the live leak check on dev) sees the payload.
- **Interim: the netpol, ingress, rbac and argo collectors are stubs** (`inventory_*_stub.go`) that report `disabled`; VM-302/VM-303 replace them and delete the stub in the same commit. A section configured on is listed `enabled` in the heartbeat report but sent as `disabled` until then. The chart/manifest side (new optional ClusterRole, values) is VM-302 in `k8s-agent` and was not touched.
- Shared fixtures, byte-identical to the design (sha256 of the files in `internal/k8s/testdata/`): `cluster-inventory-v1.golden.json` `0fed678027fa906c5098f1cfb6e97c0551bc0167c6985d3b88048a260f1ccb9f`, `image-ref-vectors.json` `9eebf249f6224a0410c89d8b75d6112a3e980127ecf4df910074f90efa799806` (pinned by `TestGoldenFixturesArePinned`). The golden's `contentHash` `3a9b0399...` is reproduced from its own records (`TestContentHashMatchesGolden`), and `buildBegin` reproduces the golden's `begin` member for member.
- Tests (84 new test functions in `internal/k8s/inventory_*_test.go`, plus subtests): golden round trip per record and per request, content hash (golden, pod counts ignored, input order ignored, survives the snapshot pipeline), `TestWireFieldNamesGolden` (`testdata/inventory-wire-fields.golden.txt`, regenerate with `-update-wire-golden`) and a check that every `wire*` type is listed, hash view kept in step with the wire types by reflection, limits and partial marking, workload derivation table (Deployment via hash, ReplicaSet fallback, StatefulSet, DaemonSet, Job, bare Pod, Node-owned, custom and invalid owner kinds), container merge worst case, merge key = backend row key, init containers, platform from node, phase/field-selector queries, namespace filter and its hash, cluster uid from its own GET, pager against a **real client-go REST client** (continue, 410 restart then exhausted, page cap, per-page timeout, status classification), chunker (budget, never splits a workload, reassembles, 200-chunk abort, worst-case records fit), runner reactions for every row of the table, rotated token, panic containment, no Health, off means no goroutine and no request, dry run sends nothing, heartbeat report shape, a whole `Run` end to end, `TestScale10kPods` (10 000 synthetic pods: 0.9 s, peak heap 20 MiB sampled in-process, 4 chunks of at most 700 KiB, 2 500 workloads; skipped with `-short`), and the binding leak tests: `TestProjectionNeverLeaks` (real pipeline over `testdata/kubeapi/*.json`, about 340 distinct `CANARY-` strings in env values, secretKeyRef, envFrom, args, command, volumes, imagePullSecrets, annotations incl. last-applied, other labels, probe headers, podIP, machineID, a node name that is in no node record, a denied namespace, unknown keys at every depth; every request body, the dry-run output in both modes, the log and the heartbeat report must contain none), `TestProjectionIgnoresInjectedKeys` (6 seeds, 50+ random extra keys each, byte-identical output), `TestProjectionStructsHaveNoForbiddenFields`, `TestInventoryFilesDoNotImportCoreV1`, `TestInventoryCollectorsDoNotCallListPagesDirectly` (AST tripwire: a collector must use `listAll`, only `readClusterUID` may call `ListPages`), `TestInventoryFilesDoNotTouchHealth`, `TestRun_ReRegistrationPublishesCredentialsToInventory` (a re-registration reaches the inventory runner's credentials), `TestLabelSubsetKeepsOnlyAllowedKeys`, `TestPresenceSetNeverKeepsValues`.
- Mutation checks, run in a scratch copy. The implementer killed their own mutants, about 30 (listed below, each made a test fail); that list records what was tried and is **not a measure of coverage**. An independent reviewer then ran 26 mutants of their own and **8 survived**: refusing a redirect, token redaction in a problem title, the `maxListPages` guard, the size check on `begin`, the 20 000 workload cap, the chunk-count check on the final flush, the per-workload container cap, and the reason cap. The code is correct for all eight today, but no test pins any of them, so a regression there would pass the suite. The implementer's list: env value flowing into an output field, an env field added to the container projection, no client-side pod filter, no namespace filter, content hash over pod counts, label subset keeping every key, forbidden section keeping its records, token read once per cycle, a `k8s.io/api/core/v1` import, no reset after a 410, foreign-answer counter never reset, unchanged shortcut ignored, a `Health` call, runner started when disabled, dry run that sends, `privileged` merge overwritten instead of OR, `hostNetwork` overwritten, `runAsNonRoot` max instead of min, `requestsSet` OR instead of AND, node name used as platform, Deployment inference without the suffix check, dropped record not marking `partial`, `Ready: Unknown` as false, last instead of first InternalIP, completed pods included, uid read as a list, filter hash that ignores the entries. Three mutants survived the first versions of their tests and the tests were strengthened until they died: the foreign-answer counter that is never reset by a success (not tested), the `privileged`/`hostNetwork` merge that let the last pod win (the privileged pod came last in the test), and a token read once per request instead of per attempt (not a real difference, replaced by the per-cycle mutation above).
- Verified: `go vet ./...` and `go test ./... -count=1` via `scripts/go-docker.sh` (Go 1.25, alpine, as root) all green; `go build ./...` and both binaries (`.` and `./cmd/k8sagent`) build; `gofmt -l .` empty; the timing-sensitive new tests repeated 25 times and the whole `internal/k8s` package (with `-short`) repeated 30 times without a failure (an earlier run of the last-but-one commit failed once in ten because a collector returned map-ordered records; fixed and pinned by `TestCollectorsReturnSortedRecords`).
- Not verified: anything against a **real Kubernetes API server or a real cluster** (the REST client was run against an httptest API server only; `Request.Stream` with an explicit JSON `Accept` on client-go v0.31.14 works there, which settles design item UNVERIFIED 2 for the client side but not for a real server), real `containerStatuses.imageID` shapes of runtimes other than containerd (only the shared vectors), `go test -race` for the inventory code in this change (the alpine image has no cgo; the independent reviewer reports that the only race is a test-only counter in `TestRunnerRetriesOnNetworkErrors` and that production code was race-free under every inventory test), memory under `GOMEMLIMIT=200MiB` and the chart's 256 Mi limit, the 10 000 pod figures against a real API server (the synthetic one serves pages from memory-free templates in the same process, so the measured heap includes the test server), behaviour at client-go's default 5 QPS client-side limit on a large cluster (the tests disable it), the backend side of the contract (VM-304: no backend was involved, only a scripted double), and the netpol/ingress/rbac/argo collectors (VM-302/VM-303).
- Known and accepted, not fixed in this change (debt for a follow-up): (1) a 300 MiB error body from a hostile API server drives client-go's `Stream` `ReadAll` to about 1.6 GiB peak heap; (2) an unbounded `kubernetesVersion` makes `begin` exceed 16 KiB, so the cycle ends `begin_failed`; (3) invalid namespace entries are echoed verbatim in `configError` (log and heartbeat); (4) every transient retry re-runs the whole collection before `begin`.

### Added (2026-10-31 — scan results are kept on disk while offline and sent after the next connect; contract inventory-v2 "Agent delivery")

- **`inventory_result`, `patch_scan_result` and `cis_scan_result` that cannot be written are no longer dropped.** A write that fails (no connection, write error) stores the frame in `/etc/sencai-agent/spool/<kind>.json` (`internal/spool`, `internal/ws/deliver.go`); after every successful connect `runOnce` starts `flushSpool`, which sends what is there oldest first (by modification time) and removes each file after a successful write. Only the **newest** result per kind is kept (a newer one replaces the older by rename), and a result sent live removes an older spooled one of the same kind, so an older result is never delivered after a newer one and none is delivered twice. `Client.deliverMu` makes those two steps exclusive; a scan that finishes while the agent reconnects waits for the flush and goes out after it. A spooled result is checked again before it leaves the host: the capability of its kind must still be granted, it must carry this agent's `agent_id`, and it must fit the 4 MiB gateway frame; otherwise it is discarded with a log line.
- **No end-to-end acknowledgement exists in this wave.** agent-gateway relays a result to sencai-backend fire-and-forget and never answers the agent, so a successful WebSocket write counts as delivered (stated in the code at the delivery point, `deliverResult` / `flushSpool`). A result lost after that write (gateway or backend down at that instant) is not resent; the next daily scan replaces it. A crash between the write and removing the spool file sends the same result a second time after the restart. Real acknowledgement is the later backend/gateway part of VM-203.
- **The spool is safe to use as root.** The directory is made with a plain `mkdir` (never `MkdirAll`: a revoked agent must not recreate `/etc/sencai-agent`), mode 0700 regardless of the umask, and is opened with `O_NOFOLLOW|O_DIRECTORY`; every file operation is relative to that descriptor. It is refused (`ErrUnsafe`, nothing read or written) when it is not a plain directory, is not owned by the agent's user (root in production), has any group/other/setuid/setgid bit, or when its parent is writable by group or others. Files are created `O_EXCL|O_NOFOLLOW` as a temporary file, set to exactly 0600, synced, renamed into place, and the directory is synced; at most 8 MiB. When reading, a file that is a symbolic link, a FIFO or other special file, a directory, hard-linked, owned by someone else, wider than 0600, larger than 8 MiB or not a JSON object of its own kind is unlinked (the link, never its target) and logged; it is never returned and never stops the agent. Temporary files of a crashed write are swept. Off Linux the spool is a no-op and the agent behaves as before.
- Unchanged on purpose: capability gating happens before anything is produced or spooled (an agent without the grant still sends nothing), `revoke` removes the spool with the rest of `/etc/sencai-agent`, and `probe_result`, `update_result`, `patch_apply_result` and every other frame keep the old fire-and-forget `sendResult`. The unit's `ReadWritePaths=/etc/sencai-agent` already covers the spool directory.
- Tests: `internal/spool` (round trip and modes, replacement leaves one file and no temporary file, oldest-first order and tie-break, oversize/empty/invalid/unknown kind refused, exactly 8 MiB accepted, corrupt/truncated/wrong-type/array/trailing-garbage files discarded, oversized file, symlink file with an untouched target and Put over a link, mode 0644/0660/setuid, hard link, FIFO that does not block, directory in place of the file, symlinked spool directory refused by every operation, directory mode and owner, a real chown (root), file owned by another uid, writable parent, missing parent never created, modes under umask 0377, leftover temporary files, concurrent Put/Get never returning a torn result); `internal/ws/deliver_test.go` (a result produced offline is delivered once after connect and not again after a reconnect, newest of two offline results only, resend order, live send drops the stale spooled result, a failing write on a connection the agent still holds is spooled, capability revoked while offline, another agent id, oversize frame, corrupt/symlinked/unsafe-directory spool does not end the session and live sending still works, no spool configured, spool next to the config file and inside the revoke directory, and a concurrency test where three producers send an increasing sequence while the gateway drops the connection every 25 ms: per kind no sequence number twice, increasing order, newest delivered once the link is stable).
- Verified: `go vet ./...` and `go test ./... -count=1` via `scripts/go-docker.sh` (Go 1.25, alpine, as root); `gofmt -l .` empty; `go test -race` for `internal/spool`, `internal/ws`, `internal/netproxy`, `cmd` in `golang:1.25.0` (see the note below on two tests that fail there on a clean `origin/main` too). Mutation checks (each made its test fail): dropping the older-result removal after a live send, keeping the file after a flush, dropping the capability check, dropping the agent-id check, dropping `deliverMu` in the flush (caught by the concurrency test), following symlinks for the directory and for files, skipping the directory mode/owner and parent checks, skipping the file mode check, not setting the exact file mode. One mutation survived and is not observable: `MkdirAll` instead of `Mkdir` (the parent check refuses a missing parent first).
- Not verified: a real systemd host (`ReadWritePaths` covering the spool, the spool across a real `systemctl restart`), a real agent-gateway and sencai-backend (the tests use a fake WebSocket gateway; whether the backend accepts a resent inventory is not tested), running on arm64, 32-bit arm, macOS or Windows (only `go vet` of the touched packages, tests included, was run for linux/arm64, linux/arm, darwin/arm64 and windows/amd64 and passes; the `unix.Stat_t` field widths differ between them, so a run would still be worth doing), behaviour with a full disk beyond the error path (a failing `Put` is logged and the result dropped; tested only with an unsafe directory).
- Pre-existing, not touched: under `go test -race` in the Debian-based `golang:1.25.0` image `TestHandleApplyPatches_MissingResultIDIsIgnored` and `TestHandleApplyPatches_GrantedAndInWindowReportsRealFailure` time out; they do the same on a clean `origin/main` (`b36a8d6`) and pass in the alpine image the project gates use (probably because the Debian image has `apt`, so `patch.Scan` really runs; not investigated further).

### Added (2026-10-31 — `HTTPS_PROXY` / `NO_PROXY` for the gateway link and enrollment; contract inventory-v2 "Agent delivery")

- **The WebSocket dialer and the enrollment HTTP client now honour `HTTPS_PROXY` and `NO_PROXY`** (lower-case spellings too) through `http.ProxyFromEnvironment` (`internal/netproxy`, `ws.newDialer`, `cmd.newEnrollTransport`). Before, neither had a proxy function, so an agent behind a corporate HTTP proxy could neither enroll nor connect. The update download, the Loki and Pushgateway clients and the end-of-life lookup use Go's default transport and already followed the environment. For the service, set the variables in the unit's environment (`systemctl edit sencai-agent`), see README "Behind a proxy".
- **Nothing about the gateway checks is relaxed.** The mTLS handshake, the server certificate check against `ca.pem`, the client certificate and the pinned gateway fingerprint of enrollment all run inside the HTTP `CONNECT` tunnel against the gateway's certificate. Tests with a real local `CONNECT` proxy and TLS servers: the right fingerprint enrolls and the proxy saw the `CONNECT`; a wrong fingerprint is rejected through the proxy and the callback saw the gateway's certificate; a proxy that answers `CONNECT` and terminates TLS itself with its own certificate is rejected by the pin (enrollment) and by the CA check (gateway link, the real gateway sees no connection); a tunnel to a server signed by another CA is rejected; the gateway sees the agent's client certificate through the tunnel.
- **Only `http://` proxy URLs are accepted** (also a bare `host:port`, which Go reads as `http://`). An `https://` or `socks5://` proxy is refused with a message saying so. For an `https://` proxy net/http would run the TLS handshake with the proxy using the same `tls.Config` as the gateway, so the pinned-fingerprint callback would check the PROXY's certificate (and with `--insecure-tofu` nothing would verify the proxy); gorilla/websocket does not speak to an `https://` proxy either.
- **Proxy credentials are never logged.** `http://user:password@host:3128` works (Basic `Proxy-Authorization`, tested against a proxy that answers 407 otherwise), but the startup note and the enrollment line print only `scheme://host:port`, and the error text of a failed connection or enrollment is passed through `netproxy.Scrub`, which removes the credentials of the proxies in the environment (as written, URL-escaped, and the password alone). Tests assert the log after a successful and a 407 connection contains neither the user nor the password. `NO_PROXY` is honoured (a direct connection, the proxy is never asked); Go never proxies a loopback address, which the tests work around by naming the gateway `gateway.test`.
- **`golang.org/x/net` is now a direct dependency** (`go.mod`; it was already in the build as an indirect one): `internal/netproxy/proxytest`, imported by tests only, uses `httpproxy` to read the proxy environment on every request, because net/http reads it once per process and caches it. `netproxy.FromEnvironment` is a variable only for that reason; a subprocess test (`TestProductionDefaultReadsTheRealEnvironment`, one fresh process per environment) proves the production default follows `HTTPS_PROXY`/`NO_PROXY`, the lower-case names, the loopback rule, and that `HTTP_PROXY` alone is not used for `https`.
- **Known gap, not fixed here:** `internal/quarantine` adds its firewall exception for the gateway's address only. On a host that reaches the gateway through a proxy, network isolation therefore also cuts the control channel to the proxy and `quarantine_release` cannot arrive; the `iptables` rules tagged `sencai-quarantine-<agent id>` have to be removed by hand. Documented in README and CLAUDE.md.
- Tests: `internal/netproxy` (the subprocess test above, `Describe`, `Scrub`, a failing proxy function whose error carries the password), `cmd/enroll_proxy_test.go` (pin through the proxy, wrong pin, TLS-terminating proxy, no proxy as baseline, `NO_PROXY`, `https://` proxy refused, credentials), `internal/ws/proxy_test.go` (a full `Client.Run` with a result kept offline delivered through the proxy over mTLS, certificate substitution by the proxy and by a server of another CA, `NO_PROXY`, credentials in the log with right and wrong password, unsupported scheme, the proxy note). Mutation checks (each made its tests fail): no `Proxy` on the dialer, no `Proxy` on the enrollment transport, no fingerprint comparison.
- Verified: as for the entry above (`go vet`, `go test ./...` in alpine, `-race` in `golang:1.25.0`, `gofmt -l` empty).
- Not verified: a real corporate proxy (Squid etc.), proxies that need NTLM/Kerberos or a `407` challenge other than Basic, `socks5://` (refused by design), a real systemd unit with `Environment=HTTPS_PROXY=...`, a real agent-gateway, `install.sh` behind a proxy (it uses `curl`, which reads the environment itself; not run), quarantine behind a proxy (documented gap).

### Added (2026-10-31 — inventory format v2: source packages and host facts, plus `sencai-agent inventory`)

- **The `inventory_result` message is now format v2** (contract `inventory-v2`, additive: every v1 key keeps its name and meaning). Debian tracks vulnerabilities by source package, so a list of binary names and versions cannot be matched (measured on 2026-10-31: 0 findings for `libssl3t64 3.5.1-1` + `libc6 2.41-12`, 90 once the source package was added). New keys: `format_version: 2`; `host` (`os.{id,version_id,version_codename,pretty_name}` from `/etc/os-release` with `/usr/lib/os-release` as fallback, `arch` from `dpkg --print-architecture` / `rpm --eval %{_arch}` of the package manager that actually produced packages, `kernel_release` of the RUNNING kernel from `/proc/sys/kernel/osrelease` with `uname -r` as fallback, `reboot_required` from `/var/run/reboot-required` and `reboot_required_packages` (max 50 lines), `k3s_version` and `containerd_version`); per package `arch`, `src_name`, `src_version` and, for rpm with a non-zero epoch, `epoch`; per Docker container `image_id` and `repo_digests`. `packages[].source` still means the package manager.
- **dpkg** is queried with `${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\t${db:Status-Abbrev}` and only state `i` is kept, so `rc` (removed, configuration files remain), unpacked and half-installed entries are no longer reported as installed software. **rpm** is queried with `%{NAME}`, `%{VERSION}-%{RELEASE}`, `%{ARCH}`, `%{SOURCERPM}`, `%{EPOCHNUM}`; the source package is parsed from the source rpm file name from the right, so names with dashes work (`perl-Digest-SHA-6.02-461.el9.src.rpm`), `(none)` leaves both source fields empty.
- **A fact that cannot be read is empty or omitted, never invented.** `reboot_required` is omitted when the check itself fails for any reason other than "file does not exist" (`false` means the file is absent, not unknown). k3s and containerd are run only from fixed paths (`/usr/local/bin/k3s`, `/usr/bin/k3s`; `/usr/bin/containerd`, `/usr/local/bin/containerd`, `/usr/sbin/containerd`, then k3s's `/var/lib/rancher/k3s/data/current/bin/containerd`) with the single argument `--version`, a 5 s timeout, no shell and no PATH lookup. Docker `repo_digests` come from the Docker API image inspection (`/images/{id}/json`), once per distinct image, at most 200 images and 30 s per scan; an image that cannot be inspected, a locally built one and everything past the bounds keep `repo_digests: []`, and the scan never fails because of it. The image id is checked against `sha256:<64 hex>` before it is put into a request path.
- **Limits** (`inventory.Limit`, applied to everything that is sent): at most 20 000 packages (a longer list is cut and the top-level `error` says how many were found), every string at most 255 bytes cut on a character boundary (invalid UTF-8 is replaced first), and the encoded frame at most 4 MiB, the gateway's read limit (`ws.EncodeInventoryResult` cuts the package list until it fits and names the cut in `error`). `packages`, `eol_findings` and `host.reboot_required_packages` are always arrays, never `null`. **Behaviour change in a v1 key:** `eol_findings` is now always present (`[]` when empty) instead of omitted, to match the canonical fixture; a consumer that reads it as an array is unaffected.
- **`sencai-agent inventory`** prints the exact one-line `inventory_result` message the agent would send. Read-only: no network, no capability check, no enrolment needed (`agent_id` is empty on a host that is not enrolled); `eol_findings` stay empty because they need the network. It prints the message even when it fails and exits non-zero when neither dpkg nor rpm is found. Meant for support and for producing real samples.
- **Seams:** the host reads go through a small `sys` value (command runner, bounded file read, stat) so tests inject command output and files; `ws.SendInventoryResult` now sends the bytes of `ws.EncodeInventoryResult`.
- Tests: `internal/inventory` (dpkg state letters incl. `rc`/`iU`/`iH`/held, multiarch, binNMU source version, empty source expansion, malformed lines; rpm source names with dashes, `(none)`, `.nosrc.rpm`, epoch; quoted/escaped/missing `os-release` fields; version tokens; reboot state incl. a permission error; k3s/containerd order and failing probes; limits and rune-safe cuts; Docker repo digests per image, de-duplication, the 200-image bound, hostile image ids), `internal/ws` (the encoded frame and the frame written to a real WebSocket equal `testdata/inventory-v2.golden.json`, same keys and value types; the fixture's sha256 `e4e9d8e399d589544953019e970334b58b393045c4fd389107e3cec76fd7a131` is pinned; every v1 key still present; omitted blocks are omitted; a maximal 20 000-package message fits 4 MiB), `cmd` (one line, not enrolled, exit status). Twelve targeted mutations (state-letter check, left-to-right source rpm split, reboot error handling, key rename, image bound, package cut, size fit, `omitempty` on `eol_findings`, epoch 0, character-boundary cut, uname fallback, empty-source fallback) each made a test fail.
- Verified: `go vet` and `go test` for `./internal/inventory/... ./internal/ws/... ./cmd/...` via `scripts/go-docker.sh` (Go 1.25), `gofmt -l` empty. **Real hosts:** a static linux/amd64 build run as `sencai-agent inventory` with `--network none` in `debian:13` (78 packages, all installed, 78 `ii` by `dpkg-query`), in a `debian:13` prepared with git/curl/openssh-client/python3 and a removed `cron` left in state `rc` (128 packages = 128 `ii`; `cron` correctly absent; every package has name, version, arch, src_name, src_version; `libssl3t64` → `openssl`, `libc6` → `glibc`, `bash 5.2.37-2+b10` → source version `5.2.37-2`; os `debian`/`13`/`trixie`), in `rockylinux:9` (141 packages, source rpm parsed, epochs reported, real rpm accepted `%{EPOCHNUM}`), and in `golang:1.25-alpine` (no dpkg/rpm: message printed, exit 1).
- Not verified: k3s and containerd version collection and `reboot-required` with a real file on a real host (only fake files and canned command output; the bundled-containerd path `/var/lib/rancher/k3s/data/current/bin/containerd` is from memory of the k3s layout, not checked on a k3s host); Docker `repo_digests` against a real Docker daemon (only a fake daemon on a unix socket); a host with more than 20 000 packages; the gateway and backend side of the contract (separate tasks VM-202/VM-203). `kubernetes_version` detection is unchanged: it looks for a `kubelet` binary, so a k3s host (which embeds the kubelet) still reports it empty, unlike the example in the fixture.

### Added (2026-10-28, `cmd/k8sagent` reports cluster utilisation for capacity forecasting)

- **`internal/k8s/usage.go`:** every heartbeat the in-cluster agent sums node usage from `metrics.k8s.io` and node allocatable CPU/memory and sends them as `usage` (`cpuUsageMillicores`, `cpuAllocatableMillicores`, `memUsageBytes`, `memAllocatableBytes`). All four or none: no metrics-server, no RBAC, a node without a sample, or a fake clientset means the block is omitted, never zeros. The failure is logged once per state change, not every 30 s. Needs `metrics.k8s.io` `nodes` `list` in the ClusterRole (`k8s-agent` chart and manifest, same date); an older ClusterRole just means no usage. Raw REST GET, no new dependency. Tests: `usage_test.go`, `TestHeartbeat_UsageSentOnlyWhenMeasured`.
### Added (2026-10-27 — signed commands: the agent no longer trusts the gateway, the network or a shared secret for what it executes)

- **Every privileged gateway-to-agent message is now accepted only inside a `signed_command` envelope** (`internal/fleetsig`): `exec`, `execute_runbook`, `apply_patches`, `quarantine`, `quarantine_release`, `update_available`, `secret_delivery`, `secret_material`, `revoke`, `capabilities_update` and `probes_update`. The envelope carries an ECDSA P-256 signature over the exact payload bytes (domain prefix `sencai.fleet.cmd.v1\0`, class of key decides the domain), the key id (`kid`), the target agent (`aid`) and organisation (`oid`, pinned on first use), `iat`/`exp` (+300 s / +120 s tolerance), a one-time `jti` (and one-time `cid` for `exec`, `runbook`, `patches`), and for capability and probe sets a monotonic `ver` (ms since epoch, at most one hour ahead of the signed `iat`). A gateway without a key can only drop, delay, reorder (quarantine order is enforced by the agent), eavesdrop or replay-in-vain; it cannot produce a valid command, a capability grant or a revoke.
- **Algorithm and format are fixed by 148 golden vectors** (`internal/fleetsig/testdata/fleet-vectors-v1.json`, pinned by SHA-256) that the tests replay byte for byte on the project toolchain (Go 1.25): all eleven kinds, every negative case with its exact reason code, boundaries of the clock tolerance and TTL, `ver` bound, replay and seen-set limits, lease and retained capabilities, trust_update with cosignatures, legacy/latch/sunset behaviour. Strict decoders (exact member names, duplicates, `null`, invalid UTF-8, base64 alphabet checked first) because `encoding/json` and `encoding/base64` are too forgiving for a security boundary.
- **Keys:** two files compiled in (`internal/fleetsig/fleet-roots.pub`, `command-keys.pub`) plus `extra-roots.pub` / `extra-command-keys.pub` in the config directory, read only when the service environment has `SENCAI_AGENT_ALLOW_EXTRA_KEYS=true` and only if root-owned and not group/other-writable. Roots sign `trust_update` only (revocations, JIT quarantine keys, new keys; a change that widens power needs `min(2, n)` different roots through `cosigs`). The release key (`internal/update/cosign.pub`) is never a fleet key. **The compiled-in keys are currently the published TEST keys** (their private halves were discarded): `scripts/check-fleet-keys.sh --release` and `release.yml` refuse a tag while they are present; the agent logs a warning and `signing status` says so.
- **Modes and the one-way latch.** `command_signing` in `config.yaml`: `auto` (default for an agent upgraded from an older build) or `required` (new enrollments of a build with production keys; `enroll --command-signing`, `install.sh --command-signing`). There is no `off`; an unknown value behaves as `required`. In `auto` unsigned frames still work until the first signed envelope is accepted: the agent then creates `command-signing.lock` (before the command runs) and refuses unsigned privileged frames for good; a stat error other than "does not exist" reads as locked, no remote message removes it. `autoSunsetUnix` is a compiled-in constant (`release.yml` stamps build date + 30 days via `-X`): after it `auto` behaves like `required`, so the window a compromised gateway could keep open has an end. `secret_material_refused` stays unsigned (it changes nothing on the host).
- **Decision before execution, no way to run twice.** The verifier works on a copy of its state and writes it before the command runs (`state_unavailable` if it cannot). State is `command-state.json`, a preallocated 512 KiB file with two slots written in place (`pwrite` + `fdatasync`, CRC, sequence number): a write allocates no block and no inode, so a full disk or exhausted inodes cannot switch the channel off, and a power cut leaves the old or the new state, never a broken one. A damaged, foreign-owned, wrongly sized or symlinked file is set aside as `.corrupt-<unix>` and replaced; a `fence` (now + 300 s) then refuses everything issued before the loss. State of another `agent_id` is cleared and fenced. One mutex covers verification, commit and the file write; `flock` on `command-state.flock` keeps a second agent process out (`start` fails). `runOnce` now waits for its goroutines, so a lingering read loop of the previous connection cannot sit beside the next one.
- **Degraded mode instead of a locked-out host:** if the state cannot be written, `quarantine`, `quarantine_release`, a runbook made only of `clear_disk_space` and `revoke` still run (replay memory only in RAM, no latch created, `command_status.state_degraded`); `exec`, `patches`, `update`, `secret_*`, other runbooks, capabilities and trust_update stay refused (`state_unavailable`).
- **Seen-set that cannot be flooded:** 2048 entries, cleaned only against the authenticated clock (`max_iat`, never the wall clock), the last 256 reserved for `revoke`/`quarantine`/`quarantine_release` (they evict the entry that expires first).
- **Capabilities and probes are signed leases.** Once signed commands are enforced the agent obeys the verified set (always including `monitor`), not `config.yaml`: `ws.Client.effectiveCaps()` / `effectiveProbes()` are the only readers, a tripwire test (`TestConfigCapabilitiesAndProbesAreReadOnlyThroughTheAccessPoint`) fails on any other access to `Config.Capabilities`/`Config.Probes`, and the whitelist still filters every name. When a lease runs out (default 24 h; probes 7 d) the agent keeps `monitor` plus the read-only and protective capabilities of the last verified set (scans, log shipping, probes, quarantine) and drops `exec`, `runbook:execute`, `patch_management:apply`, `agent:update`, `secret:deliver`. Capabilities in the `/enroll` response are ignored when enforced. A trust_update that revokes the key which set a state drops that state.
- **`command_status`** (agent to gateway, unsigned, informational): protocol 1, mode, latch, trust epoch, trusted key prefixes, caps version/expiry, fence, reset/degraded flags, counters per reason and the last eight refusals (reason, kind, cid, jti, clock skew). Sent after connecting, every ten minutes, every minute while the state needs attention, and after a refusal (at most ten per minute). A current gateway ignores the unknown type.
- **`sencai-agent signing status | reset [--yes] [--unlock] | selftest`.** `status` reads the state without side effects; `reset` (root, agent stopped) clears the replay memory, version marks, leases and fence but keeps revocations, epoch, added keys, the organisation pin, `min_version` and the latch (`--unlock` removes the latch, with a warning); `selftest` checks that the compiled-in keys parse, that the verifier accepts a known-answer envelope under an explicit key, that the state directory is writable and that the clock is plausible. `sencai-agent status` and `update` use the verified capability set when enforced.
- **Commanded update (`kind: update`).** The envelope carries the version, ring and the SHA-256 of the binary per architecture; the downloaded file must match it exactly (`update_hash_mismatch`) on top of `checksums.txt` and the unchanged mandatory release signature. `min_version` (persisted, raised to the running version once a build has verified a signed envelope) makes a version at or below it `downgrade_refused`; only the local `SENCAI_AGENT_ALLOW_DOWNGRADE` / `--allow-downgrade` still waive that. The healthcheck compares the token after `version` exactly (a substring match accepted `1.2.30` for `1.2.3`). Before draining, the agent checks that the binary directory is writable (`binary_dir_read_only`); while draining new `exec`/`runbook`/`patches`/`secret_*`/`update` envelopes are refused with `agent_updating` (never revoke, quarantine, capabilities, probes or trust_update), the drain waits up to 60 s for running work, is capped at 10 minutes and is lifted by `defer` on every return path.
- **`secret_material` is bound to the request:** the signed envelope carries `rpk_sha256`, the SHA-256 of the recipient public key this agent sent in `secret_material_request`; material issued for another key is not opened (`rpk_mismatch`).
- **Enrollment:** `enroll` keeps `command_signing` and the settings the response does not carry (log shipping, probes, socket path), never touches the state files, and refuses a certificate whose CommonName is not the reported `agent_id`.
- **Build and install:** `scripts/check-fleet-keys.sh` (real P-256 blocks, at least two roots, no key twice, never the release key; `--release` also refuses the test keys) in `ci.yml` and `release.yml`; the systemd unit (file, embedded copy in `install.sh`, `nfpm` ships the file) now has `ReadWritePaths=/etc/sencai-agent /usr/local/bin` and `After=/Wants=time-sync.target`; `install.sh --command-signing`, and `--extra-keys-dir` (development hosts only).
- **Defaults are today's behaviour:** nothing changes for an agent in `auto` until the first signed envelope is accepted or the compiled-in sunset passes; a development build without the sunset flag has none.
- Tests: `internal/fleetsig` (148 vectors; behaviour tests with generated keys for the latch, persistence before execution, replay across restart, degraded mode, concurrency (32 copies of one envelope, exactly one accepted), kind gate, `min_version`, agent identity change, lost state and fence, lock stat error, sunset, retained capabilities, seen-set flood, panic = refusal, log hygiene, trust_update with own keys and cosigns, revocation dropping state, key file parsing and the release-key separation; file store: creation, slot alternation, torn write, five kinds of damage, no block or inode allocation on save, `ENOSPC`, oversize, latch, process lock; selftest and read-only inspect), `internal/ws` (the real read loop over a real WebSocket against a gateway without a key: forged, tampered, replayed, expired, wrong-agent and wrong-organisation frames, unsigned frames before and after the latch, signed revoke, drain), `internal/update` (pinned hash, floor, exact healthcheck, writable directory), `internal/secretdelivery` (`rpk_sha256`), `cmd` (enroll, reset, local capabilities). Existing tests are unchanged apart from the two `Client` literals that push legacy frames through `readLoop` (they now get a verifier, via a hook in the `newWSPair` helper): a `Client` without a verifier refuses every privileged frame.
- Verified: `go vet ./...` and `go test ./...` via `scripts/go-docker.sh` (Go 1.25, alpine), `-race` for `fleetsig`, `ws`, `secretdelivery` in `golang:1.25.0`, `gofmt` clean, `bash -n` and the negative cases of `check-fleet-keys.sh`, a stamped build (`-X ...autoSunsetUnixStr`) run through `signing status` and `signing selftest`. Not verified: a real systemd host (the unit change, `ReadWritePaths` for `/usr/local/bin`, `time-sync.target` on every distribution), a real agent-gateway and sencai-backend (neither signs yet), an update through the real bucket, btrfs/zfs (preallocation is not guaranteed there; the degraded mode covers it), Go 1.25 `encoding/json` behaviour beyond what the vectors exercise (they pass).
- Not done here (separate work from the same design): the backend signer (Vault Transit), the gateway relay, `fleet-trust` tooling, the second trust-update channel (hourly download independent of the gateway), `update-pending` marker with return to `.bak` and the selftest inside the update healthchecks, the `jti` in result frames, hostile-gateway end-to-end rig, KMS/HSM variants. Until a production root and command key are compiled in and the backend signs, an agent in `required` executes nothing privileged and an agent in `auto` behaves as before.

### Security (2026-10-27 — the whitelist comment no longer overstates what it protects)

- **`internal/whitelist` no longer claims that it "prevents arbitrary code execution even if the control plane is compromised".** The list contains `exec` (root remote exec, as its own entry already said), `runbook:execute`, `probe` and `secret:deliver`, and the capabilities that enable them arrive from the gateway unsigned (enrollment response and `capabilities_update` frames), so the list limits the vocabulary of a compromised control plane, not what it can run. The package comment and `CLAUDE.md` now say that; no behaviour change. The claim becomes true only with signed commands and capabilities (separate work); until then `FLEET_DISPATCH_ENABLED` staying closed in production is the compensating control.
- Verified: `go vet` and `go test ./internal/whitelist/` via `scripts/go-docker.sh`, `gofmt -l` clean.

### Security (2026-10-27 — install.sh refuses to install what it cannot verify)

- **`install.sh` no longer installs on the checksum alone when the host has no signature verifier.** The signature check was mandatory only when `cosign` or `openssl` (with `base64`) was installed; with neither, it printed a warning and installed a binary verified by a SHA-256 checksum that comes from the same bucket as the binary, i.e. one that proves nothing about who built it, and ran it as root. Now the installer exits with status 1 BEFORE downloading anything (the same place that refuses enrollment without a fingerprint, so a refused run leaves the host untouched) and `verify_release_signature` refuses as well when it is reached without a verifier. The explicit opt-in is `--insecure-unsigned` (or `SENCAI_INSECURE_UNSIGNED=true`): a bordered warning on stderr and the old behaviour. The opt-in covers only "no verifier"; a signature that fails to verify still aborts the install. The local-binary path (`install.sh` as a real file next to a `sencai-agent` binary, for dev/CI) is not downloaded and is unaffected. A platform-generated command on a host with openssl (practically every Linux host) is unaffected; minimal containers and appliances without `openssl` need the flag or an `apt/apk install openssl`.
- Docs: `CLAUDE.md` described the install verification as "if `cosign` is installed ... otherwise skipped"; it now describes the pinned key, the openssl fallback and the refusal.
- Verified: `bash -n` and `shellcheck` clean on `install.sh`, `scripts/check-pinned-key.sh`, `scripts/test-install-verify.sh`; `scripts/test-install-verify.sh` (11 cases, 5 new: no verifier refused, flag unset refused, no verifier + flag allowed, the flag does not excuse a failing signature, the flag with a verifier still verifies; against the previous `install.sh` the two refusal cases fail); `install.sh` run as root in `debian:trixie-slim` (no openssl, no cosign) through `bash -s`: exit 1 with nothing created in `/usr/local/bin` or `/etc/sencai-agent`, and with `--insecure-unsigned` and with `SENCAI_INSECURE_UNSIGNED=true` it passes the preflight and goes on to the download. Not verified: a real `curl | bash` against the bucket, real `cosign` on a host, a complete install on a host without a verifier (the container has no `curl`).
- Deploy: the fix reaches hosts only through a new release (the bucket serves `latest/install.sh` from the last tagged release); nothing changes on hosts already enrolled.

### Fixed (2026-10-26, k8sagent: log line for an answer that is not sencai-backend's no longer blames the ingress)

- **Finding:** while the backend is down, the frontend proxy still answers `/api/v1/k8s-agents/*` (403 `Cross-origin request rejected`), and the agent logged `backend returned 403 ... (the ingress is probably not routing the API yet)`. The ingress is fine in that case, so the hint sent the operator to the wrong place.
- **Fixed:** the text now states only what was observed: `the Sencai API did not answer as expected (HTTP <code>, content-type "<type>"); treating it as temporary: <one-line body>`. The surrounding log lines keep saying when the next attempt is (`next attempt in about <time>`). Behaviour is unchanged: rate-limited failure log, return-to-normal line, identity kept, no exit.
- Test: `TestNotFromBackendErrorMessageStatesObservationNotCause` (heartbeat and register variants). The image is not built.

### Fixed (2026-10-26, k8sagent: no more restarts on a cold start of the platform)

- **Finding (from the dev pod logs, 105+ restarts in 41 days):** after a VM start the ingress answers before the route to `sencai-backend` exists. `/api/v1/k8s-agents/*` is then answered by Traefik (404) or by the frontend catch-all (404 with an HTML page; 403 `Cross-origin request rejected (no Origin)` from its CSRF guard). The client read a 404/401/403 heartbeat as "token invalid / agent record gone", discarded a good identity and re-registered; the register call got the CSRF 403, which `RegisterError.Permanent()` called permanent (any 4xx), and the process exited 1.
- **Fixed:** only an answer recognisably from `sencai-backend` (RFC 7807 `application/problem+json`, or JSON with a numeric `status` equal to the HTTP status and a `title`) can mean "token invalid" or "registration refused". Anything else is `ErrNotFromBackend` / a `Foreign` `RegisterError`: transient, identity kept, no re-registration, no exit. A 2xx `text/html` heartbeat answer is also not an acknowledgement. 408, 425 and 429 are never permanent.
- **Fixed:** registration/re-registration backoff is 2 s -> 60 s with +-25% jitter (was 1 s -> 60 s without); failed heartbeats back off the same way on top of the tick (skipped ticks still count as liveness progress, so liveness stays independent of the backend).
- **Fixed:** repeated failures are logged rate limited (first always, then once per `FailureLogInterval` = 5 min with the number held back) and the return to normal is logged once. A foreign answer is shown as one line of at most 120 bytes, not a web page.
- **Not changed, deliberately:** a rejection pronounced by the backend itself (invalid registration token, initial or on re-registration) still exits non-zero; that is invalid configuration and the CrashLoopBackOff is the signal. No `Origin` header is sent on register: the CSRF guard is the frontend's, not the backend's, and this client carries no cookies; the foreign-answer handling makes it unnecessary (reasoning in `CLAUDE.md`).
- Probes (`k8s-agent` repo): `startupProbe` and 10 s probe timeouts, chart 0.7.2.
- Tests: `coldstart_test.go` (registration survives a CSRF-style 403 and succeeds once the backend is up; stored identity survives HTML 404, CSRF 403, empty 404, Traefik 404, proxy 502 with no `/register` call and the stored token is used after recovery; re-registration survives three foreign 403 then succeeds and persists the new identity; a backend-pronounced 403 is still fatal; backoff sequence, jitter bounds, log limiter), `client_test.go` (foreign answers for register and heartbeat, `isBackendResponse`, HTML 200). With `isBackendResponse` forced to `true` six of these fail. Existing tests that stood in for "the backend says the token is dead" now answer with problem+json.
- Verified: `go vet ./...` and `go test ./...` via `scripts/go-docker.sh`. Not verified: a real cold start of the dev VM (it is off), the effect on the restart counter, and that the live Traefik/frontend answers are exactly the shapes above (taken from the logs and from `server/utils/csrf.ts`, not re-measured). The image is not built or pushed.

### Security (2026-10-25 — install.sh: pinned key, mandatory verification, token out of argv, no insecure default)

- **The release signature is verified against a key pinned inside `install.sh`**, not one downloaded from the bucket (`COSIGN_PUBKEY_URL` is removed; `SENCAI_COSIGN_PUBKEY_FILE` overrides the pinned key with a local file for rotations). With `cosign` installed it runs `cosign verify-blob` and a failure aborts the install; without `cosign`, `openssl dgst -sha256 -verify` performs the same ECDSA/SHA-256 check (cosign's `.sig` is a base64 DER signature) and a failure aborts too. Only a host with neither prints a loud warning and relies on the checksum alone. A missing `.sig` aborts when a verifier exists. The key file may hold several PEM blocks (rotation).
- **The enrollment token is never put on a command line.** `install.sh` reads it from `--token-file FILE`, else `SENCAI_ENROLL_TOKEN` / `SENCAI_TOKEN` / `SENCAI_ENROLLMENT_TOKEN`, else `--token` (warns), and passes it to `sencai-agent enroll` through the environment (`SENCAI_ENROLL_TOKEN`). An agent binary that predates that (checked via `enroll --help`) gets `--token` as a loud fallback so the install does not break.
- **No fingerprint, no enrollment.** Without `SENCAI_GATEWAY_FINGERPRINT` the installer exits BEFORE downloading or installing anything, unless `--insecure-tofu` (or `SENCAI_INSECURE_TOFU=true`) is given explicitly. It used to add `--insecure-tofu` by itself and merely warn. The platform-generated command always carries a fingerprint, so it is unaffected; a hand-built one now has to say so.
- **A `sencai-agent` file in the current directory is no longer installed under `curl | bash`.** With the script on stdin `BASH_SOURCE[0]` is empty and "the script directory" became the working directory, so an executable named `sencai-agent` lying there was installed as root without any check. A local binary is now trusted only when `install.sh` itself is a real file next to it (and says so in the log).
- **Release gates for the pinned key.** New `scripts/check-pinned-key.sh`: CI checks that `internal/update/cosign.pub` and the key in `install.sh` are equal EC P-256 keys; `release.yml` runs it with the key exported from KMS before anything is signed or published, so a release signed by a key the shipped agents do not pin is refused (it would be rejected by every updater). `scripts/test-install-verify.sh` tests the openssl verification path against the real-cosign fixture; CI also runs `shellcheck`.
- Verified: `bash -n`, `shellcheck` clean on the three scripts, `check-pinned-key.sh` (also negative: a foreign exported key is refused), and `install.sh` end to end in a root `golang:1.25.0` container against a fake release served via `file://` (stub `systemctl`): refusal without fingerprint leaves nothing installed, unknown argument, missing token file, 0644 token file warning, happy path with token delivered via environment and not in the enroll argv, wrong key / tampered binary with matching checksum / missing `.sig` abort with nothing installed, old-binary fallback, `SENCAI_INSECURE_TOFU`, hostile `sencai-agent` in cwd under a pipe not executed. Not verified: a real `curl | bash` against the GCS bucket, real `cosign` on a host (only openssl was exercised), a signature made by the KMS key.

### Added (2026-10-25 — enroll: token from a file or the environment)

- `sencai-agent enroll` reads the enrollment token from `--token-file <path>`, else `$SENCAI_ENROLL_TOKEN`, else `--token <value>`. `--token` still works but prints a warning: a token on the command line is readable by every local user (`ps`, `/proc/<pid>/cmdline`). `--token` is no longer a required flag at the cobra level; a missing token is still an error. A token file must be a single non-empty line, at most 4 KiB, and a warning is printed when it is group/world readable. This is what lets `install.sh` keep the token out of argv.
- Verified: `go vet`, `go test ./cmd/` (precedence, whitespace trimming, blank sources, unreadable/empty/multi-line/huge files, the warning never echoes the token).

### Security (2026-10-25 — WebSocket read limit, bounded exec output)

- **`readLoop` calls `conn.SetReadLimit(4 MiB)`.** Server-push frames are small (capabilities, probe definitions, a runbook, an exec command, sealed secret material), but gorilla/websocket buffers a frame of any size in memory, so whoever sat on the gateway side of the channel could exhaust the memory of every agent with one message. An oversized frame now ends the session with `websocket: read limit exceeded` and the agent reconnects.
- **`exec` keeps at most 256 KiB of stdout and 256 KiB of stderr** (`outcap`, followed by a `[output truncated ...]` marker). The result travels back as one frame that agent-gateway now limits to 4 MiB by default (and closes the connection when exceeded); unbounded capture would have lost both the result and the connection for a chatty command, and held the whole output in memory. **Behaviour change:** `exec` results longer than 256 KiB per stream are truncated.
- Verified: `go vet`, `go test ./...`. New tests: `exec` output is capped and marked, small output untouched, an oversized frame ends `readLoop` with `ErrReadLimit`, a 1 MiB frame is still read.

### Security (2026-10-25 — runbook actions: parameter limits, bounded output)

- **`clear_disk_space`**: `path` must be under `/tmp`, `/var/tmp`, `/var/log` or `/var/cache`, checked on the symlink-RESOLVED path (`filepath.EvalSymlinks`; a link under `/tmp` pointing at `/etc` is refused, `..` elements are refused, the path must exist); `/`, `/etc`, `/usr`, `/boot`, `/home`, `/root` and every other location are refused. `older_than_days` must be a whole number from 1 to 3650 (default 30; `+5`, `5.5`, `0`, `1e9` and friends are refused). `find` now runs with `-xdev` so it never descends into another mount. Before, `path: "/"` was accepted. Residual: a race on a path component inside a directory writable by other users (`/tmp/<dir>` swapped for a symlink between check and `find`) is not closable from here — point the action at a root-owned directory.
- **`kill_process`**: `params.pattern` is now an exact process NAME (`pkill -x`, previously `pkill -f` on whole command lines): `^[A-Za-z0-9_][A-Za-z0-9_.+@-]{0,63}$`, never starting with `-`, and `sshd`, `sencai-agent`, `systemd`, `init` and the agent's own executable name are refused. **Behaviour change:** command-line patterns such as `java -jar app.jar` no longer work; use the process name.
- **`restart_service`**: a unit name must start with a letter, digit or `_` (before, `-all`, `--force`, `-H` passed), at most 256 characters, and the call is `systemctl restart -- NAME`.
- **Bounded output.** New `internal/outcap`; every action keeps at most 64 KiB of output plus a truncation marker (a dry-run `find` over a large tree used to be captured whole). The result is one frame that agent-gateway limits.
- Verified: `go vet`, `go test ./...`; `internal/runbook` had no tests before. New tests cover the refused paths (incl. symlink escape, through-the-link paths, `..`), real `find` runs that delete only old regular files and never follow a symlink out (also run on Debian GNU findutils/procps), `older_than_days` parsing, the process-name rules and an exact-name kill that leaves a similarly named process alone, unit-name rules and the output cap.

### Security (2026-10-25 — custom probes: per-binary argument policy)

- **A binary allowlist alone gave a probe author root execution.** `ValidateDefinition` only checked `binary`; `docker run -v /:/host --privileged ...`, `docker -H tcp://host:2375 ps`, `kubectl exec`, `kubectl get -o go-template-file=/etc/shadow`, `systemctl restart ...`, `rpm --eval '%(cmd)'`, `rpm -e`, `journalctl --vacuum-size=1M` and `-D /dir` were all accepted. New `internal/probe/argpolicy.go`: the first argument must be a read-only subcommand (docker `ps inspect images version info`; kubectl `get describe version`; systemctl `is-active is-enabled is-failed status show`), every flag must be on the binary's list (nothing that redirects the tool: `-H`, `--host`, `--config`, `--context`, `--kubeconfig`, `--server`, `--root`, `-D`, `--file`, `--eval`, volumes/mounts ...), flag values and positional arguments must be plain tokens (no leading `-`, no shell metacharacters, no control characters, at most 32 arguments of 512 bytes), `--` is refused, `kubectl -o` takes only built-in formats and inline templates (the `*-file=` forms read arbitrary files), `rpm` must be in query mode (`-q ...`) or be exactly `--version` and its `--queryformat` may not contain `%(`. Enforced on `probes_update` and again in `Execute`.
- **Behaviour change:** a probe definition that used a flag or subcommand that is not on the lists (e.g. `docker exec`, `kubectl logs`, `journalctl -f`) is now dropped with a log line, like an unlisted binary. `docker inspect NAME`, `docker ps --format ...`, `kubectl get pods -n NS -o wide`, `systemctl status UNIT`, `journalctl -u UNIT -n 50`, `rpm -q PKG`, `dpkg-query -W PKG` keep working. Growing a list needs a new agent release.
- Verified: `go vet`, `go test ./...`. `argpolicy_test.go` accepts 37 legitimate invocations and refuses 92 dangerous ones (including every example above), the argument limits, and flag values that try to be flags.

### Fixed (2026-10-25 — a rollback could leave the agent binary non-executable)

- **The `.bak` backup was written with `os.Create`, i.e. mode 0644, and `Rollback` renamed it back as it was.** After a failed post-replace healthcheck the agent was therefore restored as a file systemd could no longer start, and the host stayed without an agent. The backup is now created 0755 (explicit `Chmod`, independent of umask) and `Rollback` makes the restored file executable, which also repairs a `.bak` left by an older agent release. A failed `os.Rename` in `AtomicReplace` used to rename the backup over the still-working binary; it now just removes the backup.
- Verified: new tests for the backup mode, rollback from a 0644 backup, an executable binary after the full failed-healthcheck rollback, and an untouched binary after a failed replace (they fail on the previous code). `go vet`, `go test ./...` green.

### Security (2026-10-25 — self-update: pinned signing key, validated version, no downgrade)

- **The release signature is now mandatory and checked against a key compiled into the agent.** `internal/update` embeds `cosign.pub` (`go:embed`; the GCP KMS `agent-signing` public key, EC P-256) and verifies the `.sig` of every downloaded binary in-process: base64 DER ECDSA over the SHA-256 of the file, exactly what `cosign sign-blob --output-signature` writes. Before, the updater skipped the check whenever `cosign` was not on `PATH`, the `.sig` or `cosign.pub` could not be fetched — and it downloaded `cosign.pub` from the same bucket as the binary, so whoever could write the bucket could serve a binary, a signature and a matching key together. Now a missing `.sig`, a build without a usable key or a signature that does not verify makes the update fail. No `cosign` binary is needed on the host any more. **Deviation from the cosign CLI check:** the Rekor transparency-log entry is not consulted (it adds public auditability of the signing key, not authenticity, and would make updates depend on a third party being reachable).
- **`SENCAI_AGENT_ALLOW_UNSIGNED_UPDATE=true`** (agent's own environment, e.g. a systemd drop-in; only the exact value `true`) waives ONLY the two "cannot check" cases (no signature published, no key in this build), logs a WARNING on every use, and is meant for development hosts. A signature that is present and wrong stays fatal even with it.
- **The downloaded file is executed only after it is verified.** The `--version` healthcheck (an exec of the new binary as root) runs after checksum AND signature; tests assert with a marker file that a binary with a bad or missing signature or checksum is never run.
- **`targetVersion` is validated before any network I/O.** It is concatenated into the download URL; it must now match `^v?[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$` (at most 64 characters, no empty prerelease identifier, no overflow), so `..`, `/`, `?`, `#` and friends can no longer point the updater at another object or host. agent-gateway applies the same regex before it pushes `update_available`.
- **Downgrades are refused** (`update.ErrDowngrade`; semver ordering, prerelease below its release, leading `v` optional): a replayed old, validly signed but vulnerable, release can no longer be forced onto an agent. `SENCAI_AGENT_ALLOW_DOWNGRADE=true` (environment) or `sencai-agent update --allow-downgrade` (one manual run) allows a deliberate rollback. The same version in a different spelling (`0.2.0` / `v0.2.0`) is a no-op that downloads nothing. If the running version is not a release version (a local build) the order cannot be checked and the update proceeds with a log line.
- **Key rotation:** `cosign.pub` may hold several PEM public keys; any one of them verifies. Procedure in `RELEASE.md` section 5.
- Verified: `go vet ./...`, `go test ./...` in `golang:1.25-alpine`. New tests cover version validation (23 hostile and 6 valid strings), semver ordering, no request for an invalid version, downgrade refusal and the explicit switches, every signature failure mode (missing, other key, other file, garbage, oversized, no key, placeholder key file), the unsigned waiver and its limits, execution order, that the mirror is asked for exactly binary + checksums + `.sig` (never a key), and interoperability: `internal/update/testdata/blob.bin.sig` was produced by real `cosign sign-blob` (v2.6.5, key from `cosign generate-key-pair`) and verifies. Mutation check: making the signature check a no-op fails 11 of the new tests.
- Not verified: against a signature produced by the real KMS key. The embedded key was copied from `orchestration/kubernetes/base/go-backend/agent-update-signing-configmap.yaml` (exported from KMS key version 1, the version `release.yml` signs with); the release workflow now refuses to publish when the KMS export differs from the pinned key (`scripts/check-pinned-key.sh`, see the install.sh entry). Releases published without `.sig` files, and any version older than the running one, can no longer be installed by the updater.

### Fixed — enroll rejects gateway addresses that cannot work (2026-10-11)

- `enroll` now refuses `--gateway` values naming a cluster-internal host (`agent-gateway`, `*.svc`, `*.cluster.local`) or `agent.sencai.space` (no DNS record) and prints the public fleet gateway to use. Before, those commands (the old backend install-command defaults) failed late with a DNS error. Plain `http://` gateways are now rejected too (they skipped fingerprint pinning and sent the token and private key in cleartext). `SENCAI_ALLOW_INTERNAL_GATEWAY=1` allows cluster-internal names for local development. Test `TestValidateGatewayURL`; verified with `go-docker.sh vet ./...` and `test ./cmd/...`. The agent has no FRONTEND_PUBLIC_URL; deriving the gateway from it is done in sencai-backend `internal/publicurl`.

### Changed — install examples name the real hosts (2026-10-11)

- `install.sh` header/usage, `enroll --gateway` help and `README.md` examples used `https://agent-gateway:4400` (cluster Service name, unreachable from a customer host) and `https://agent.sencai.space/install.sh` (no DNS record). They now show the public fleet entrypoint (`https://fleet.sencai.space:4400`, dev `https://fleet.dev.sencai.space:4400`) and the release mirror `https://storage.googleapis.com/sencai-agent-downloads/latest/install.sh`, and note that the gateway host must be in the gateway certificate's SANs (the post-enrollment WebSocket verifies it). Text only, no behaviour change; the published `install.sh` changes with the next release. Verified: `bash -n install.sh`, `go vet ./cmd/...`, `gofmt -l cmd` empty.

### Fixed — review findings on host secret delivery (2026-09-15)

A code review of the three agent stages (2026-09-14) found two medium and three
low problems. A cross-review with agent-gateway found one more. Each problem in
the code was reproduced with a failing test against the unchanged code before it
was fixed. The sixth finding was a misleading comment, which no test can
reproduce.
Host secret delivery has still not run against a real agent-gateway,
sencai-backend or systemd host, and has not been security-reviewed.

- **A forged `secret_delivery.delete` could remove a delivered value and block
  the injection's later deliveries.** Nothing proves that a command came from
  sencai-backend: whoever holds agent-gateway's service secret can make it push
  one. A delete at generation 4294967295 removed the file. It also left a
  tombstone that turned every later delivery into `superseded_noop`, which the
  platform settles as injected. The real fix needs the backend to confirm a
  command before the host acts on it, which is a contract change. The agent now
  narrows the problem:
  - a delete more than 1024 generations ahead of the generation recorded for
    the injection is refused with `refused_invalid_payload` and changes nothing;
  - a tombstone is recorded at most one generation above the recorded one, and
    not at all for an injection this host never recorded, so an accepted forged
    removal no longer blocks the next delivery;
  - `already_current` needs the recorded restart policy and stays within the
    same 1024 bound; otherwise the apply fetches material;
  - a removal's try-restart follows the policy the delivery recorded, not the
    one in the delete command.

  Still open: a forged delete within the bound still removes a delivered value.
  A forged apply within the bound can still raise the recorded generation, so
  that the platform's next command for that injection ends as
  `superseded_noop`. For a removal, that is a completed result while the value
  stays on the host.
- **Removing a unit's last variable was confirmed after its env file had been
  replaced locally.** systemd kept loading that file. The agent answered
  `not_owned_left_untouched` (completed), left the Sencai drop-in in place and
  ran no daemon-reload. Now:
  - the agent removes the drop-in, reloads systemd, runs the restart step and
    leaves the replaced file alone;
  - it answers `refused_not_owned` and writes no tombstone, so the platform
    keeps the removal unconfirmed until the file is gone;
  - while other injections still use the unit, nothing changes and the answer
    is the same failed code;
  - revoke cleanup follows the same path.
- **A sealed material answer that arrived after its attempt stopped waiting
  was thrown away.** The retry then hit the platform's one-release-per-dispatch
  fence, and the command ended `material_refused` although the value had
  arrived and been audited as released. A late sealed answer is now opened and
  used; only a late refusal is dropped.
- **A file delivery requested material even when a directory above the prefix
  was missing.** It failed with `fs_error` only after the value had been
  released. `PrepareApply` now refuses when the first missing directory lies
  above what the apply may create. It uses the same text as before.
- **The minimum spacing between capability reports is now 65 s instead of
  60 s.** agent-gateway drops a report that its read loop reaches less than
  60 s after the previous one, and that loop can be held up. Reports written
  exactly 60 s apart could therefore be dropped, and the host's state could
  reach the platform up to 5 minutes late.
- The `secret:deliver` whitelist comment no longer says "Security-reviewed".
  The contract was design-reviewed; this code has not been security-reviewed.

### Added — host secret delivery wired to the WebSocket: commands, material, results, report, revoke cleanup (2026-09-14)

Third and last agent stage of host secret delivery (contract v2, §5.1, §5.3,
§5.4, §5.9, §5.10). **A running agent now handles `secret_delivery` frames.** It
still does nothing on a host whose owner has not created
`/etc/sencai-agent/secret-delivery.yaml` with `enabled: true`, or while
`secret:deliver` is not granted: every such frame is answered
`refused_disabled`, with no material request and no filesystem access. Not yet run
against a real agent-gateway, sencai-backend or systemd host.

- `internal/secretdelivery/handler.go` — `Handler`, the command logic:
  - the §5.1 gate;
  - strict payload decoding;
  - a per-target lock keyed by the §3.4 serial key (per unit for env vars);
  - at most 4 commands at once and a 90 s budget per command;
  - in-flight de-duplication (a redispatch of the same id later runs again);
  - signed results, tried again twice if the frame cannot be written;
  - a panic in the host code becomes an `fs_error` result without its value.
- Material flow (§5.4): one X25519 key per command, a fresh RSA-PSS proof on
  every attempt, at most 3 attempts.
  - Retried after 1 s and 2 s: status 0, 429, 502, 503, 504, and no answer
    within 20 s.
  - Other 4xx and 501: `material_refused`, no retry.
  - Anything else: `material_error`.
  - Wrong `alg` or `value_version`, or material sealed for another host,
    command, target or generation (AAD rebuilt locally): `material_error`,
    nothing written.
  - The capability is checked again after material arrives.
- `internal/secretdelivery/report.go` — the §5.9 capability report, including
  `capability_granted_locally`.
  - `config_error` is the policy's error, or else the manifest's.
  - Lists are always arrays and fields are bounded.
  - The report never exceeds 64 KiB: with every list at its longest, 500 targets
    do not fit, so targets are trimmed, present ones first.
  - Sent 5 s after each connect, every 5 min, and after each command and each
    change of the `secret:deliver` grant, never twice within 60 s.
- `internal/ws`:
  - `serverMsg` gains the §4.2 fields;
  - the read loop routes `secret_delivery`, `secret_material` and
    `secret_material_refused` without blocking;
  - a malformed secret delivery frame is logged with a fixed text, never with
    its decode error;
  - the mTLS private key kept by `Run` is the proof signer;
  - a report loop runs per connection;
  - `cfg.Capabilities` is guarded by a lock;
  - `sendResult` now writes through the new `writeFrame`.
- `revoke` stops running deliveries, waits for them (at most 10 s) and runs
  `RevokeCleanup` (when `secret:deliver` is granted and the policy allows it)
  before `/etc/sencai-agent` is removed. The two destructive revoke steps are
  replaceable in tests.
- Tests:
  - handler state machine and the whole material status table;
  - material not bound to the command;
  - budget, de-dup, concurrency cap, per-target serialisation;
  - revoke ordering and result resend;
  - report shape, precedence, bounds, the largest possible report, report
    cadence;
  - ws routing, unknown material, capability push reaching the report;
  - two leak tests: one over every frame and the captured `log` output of a
    delivery run through the real read loop, one over frames, logs, result
    messages, manifest and systemctl argv/env with the real writers.
  - 17 targeted mutations (for example: 429 not retried, capability gate
    removed, de-dup removed, a fifth slot, no per-target lock, a new recipient
    key per attempt, revoke hook removed, a malformed frame logged) each made
    its test fail.

### Added — host secret delivery writers, local policy file, manifest and revoke cleanup (2026-09-14)

Second stage of host secret delivery (contract v2, §3.2, §5.2, §5.7, §5.8,
§5.10, §5.11). **Still nothing in the running agent calls this code**: the
WebSocket handling, the material request and the capability report are the next
stage, so a running agent behaves exactly as before.

- `internal/secretdelivery/payload.go`: strict decoding of the apply/delete
  payloads, same field set as sencai-backend (`TestHostPayloadFieldSet`). Shape
  only — the denylists are local gates, so a denied target gets its own code.
- Local policy file `/etc/sencai-agent/secret-delivery.yaml`, which the agent
  only reads: regular file, root-owned, not group/world writable, ≤ 16 KiB,
  strict YAML, every §5.2 validation rule including the `statfs` read-only mount
  check; an invalid policy disables delivery with a bounded `config_error` and
  never crashes. Re-read at most every 10 s when its fingerprint changed; the
  fingerprint also covers ctime, mode and owner so a `chmod` is noticed.
- File writer (§5.7): symlink-free walk with `openat2` (or `openat`+`O_NOFOLLOW`
  on kernels without it), root-owned non-writable parents, `O_EXCL` temporary
  file, `fchown`/`fchmod`/`fsync`, `RENAME_NOREPLACE` for new names, directory
  `fsync`; refuses symlinks, non-regular and hardlinked targets and files it did
  not record; `root` maps to uid/gid 0 without any account lookup.
- Environment writer (§5.8): exact EnvironmentFile and drop-in bytes, value
  checks, replace semantics across a unit's injections, `daemon-reload`,
  `try-restart` only when asked and allowed; removal takes the drop-in away
  before reloading and re-checks the current `try_restart_units`.
- Manifest (§5.11) with the v2 decision table (`superseded_noop`,
  `already_current` for a lower recorded generation, `already_absent`),
  tombstone bounds, and a local `incomplete` state so a failed daemon-reload is
  retried by the next delivery. A corrupt manifest disables delivery and is
  never reset.
- `RevokeCleanup` (§5.10): removes every delivered file and variable when the
  policy allows it, one reload/restart per unit, logging ids and codes only.
- `Host` is the API the next stage's frame handler will call; on non-Linux
  builds every operation refuses.
- Tests on a temporary root: symlink swaps between walk steps, the
  `RENAME_NOREPLACE` race, hardlinks, insecure parents, foreign files, every
  mode, owner mapping (root-only subtests), idempotency and superseded commands,
  the delete table, env file/drop-in goldens, delete ordering, restart gating,
  policy loader hot reload, and a leak test over messages, manifest, logs and
  systemctl argv/env. `internal/ws/policyfile_test.go` proves a
  `capabilities_update` and a `probes_update` leave the policy file
  byte-identical and add no policy key to `config.yaml`.

### Changed

- `golang.org/x/sys` is now a direct dependency (it was already required
  indirectly at the same version, v0.45.0); go.sum is unchanged.

### Added — host secret delivery foundations and the `secret:deliver` capability (2026-09-14)

First stage of delivering Secret Injection values of type `file` and `env_var`
to the host this agent runs on (host secret delivery contract v2). This stage
is foundations only: **nothing in the agent calls the new package yet**, so no
behaviour of a running agent changes except that a granted `secret:deliver`
capability is now kept instead of dropped.

- `internal/whitelist`: `secret:deliver` is allowed, with a comment on why it
  is narrow and not `fs:write` (files only under prefixes the host's own
  read-only policy file allows, minus a compiled-in denylist; Sencai-owned
  EnvironmentFiles only for units that policy allows) and why it is as
  sensitive as `exec`. `fs:write`, `exec:arbitrary` and `network:scan` stay
  banned, now pinned by `TestExplicitDenialsNeverBecomeKeys`.
- New `internal/secretdelivery` (no `internal/k8s` import):
  - §3.3 shared validation rules with the five list hashes pinned to the
    values sencai-backend and the frontend pin (`TestHostListHashes`);
  - §3.4 target hash and serial key (`TestHostTargetSHA256Golden`; the serial
    key has no contract vector, so its expected values were computed with
    coreutils `sha256sum`);
  - §5.5 opening sealed material, with the AAD rebuilt from the agent's own
    view and the target hash computed rather than accepted
    (`TestHostSealGoldenVector`, `TestHostAndK8sMaterialCannotBeSwapped`,
    every AAD field bound);
  - §5.6 proof-of-possession signing with the mTLS key, RSA-PSS salt length
    exactly 32 (`TestHostProofGoldenVector` verifies the contract's
    Appendix A signature and a fresh one of ours, and proves a
    maximum-salt signature would be refused by the backend's options);
  - §5.12 result codes and `FormatResultMessage`, which redacts a held value
    raw, in four base64 forms and in both hex cases before sanitising and
    truncating (`TestHostResultCodeSetHash`,
    `TestEveryDeclaredCodeIsInTheContractSet`).
- The Appendix A fixture key is TEST ONLY, lives only in
  `internal/secretdelivery/testdata/`, and `TestPoPFixtureOnlyInTestFiles`
  walks the repository to fail if any other non-test file contains its
  modulus (raw, hex, base64) or a chunk of its PEM/certificate encoding.

Not in this stage: the `secret_delivery` frame handler, the local policy file
`/etc/sencai-agent/secret-delivery.yaml`, the file and environment writers,
the manifest, the capability report and revoke cleanup.

The proof does not protect against an agent-gateway compromised while this
agent enrolled: the gateway generates the agent's key and returns it in the
`/enroll` response. That limit is recorded in the package and in `CLAUDE.md`
so no later text claims otherwise.

### Fixed — a map-sharing assertion that could never fail (2026-09-12)

`TestMinimalSecretMeta_DropsEverythingTheHandlersDoNotUse`'s tripwire for a shared **labels**
map asserted nothing. It writes the value `"injected"` under the already-present key `"team"`,
then looked for a key *named* `"injected"` in the input — a key nothing ever creates, so the
check passed under every possible implementation. It now asserts what the write actually
targets: `in.Labels["team"]` must still be `"payments"`.

This is not hypothetical. A `minimalSecretMeta` that returns the input's own labels map and
deletes the non-ownership keys from it (copy-then-delete) mutates the caller's object while
leaving the whole-struct `DeepEqual` perfectly happy — verified by making exactly that change:
the whole `internal/k8s` package stayed green before the fix and fails on it after. The
sibling annotations tripwire was already correct and did fire, which is what hid the gap.

### Changed — "every Secret value read back is zeroed" was an overclaim; both write-path guarantees are now measured (2026-09-12)

`CLAUDE.md` promised that "the decrypted value, the derived key, the shared secret and every
Secret value read back are zeroed after use". Zeroing cannot be that absolute — client-go's
request and response buffers, and anything the Go runtime copied along the way, are out of
reach and never zeroed. The claim is now stated as what it is: **best-effort hygiene for the
values this handler holds**, with the list of what is zeroed (including the Create/Update
answer, which carries every value and used to be discarded unread) and the list of what is
not, side by side.

The redaction sentence was also too narrow. It said the value is stripped, singular; the values
a failing write can leak are every value the Secret held, because an admission webhook's denial
can quote anything from the request or from `oldObject`. Both write paths already redact
against all of them, raw and in standard base64 — the documentation just did not say so.

Two tests now measure the pair, each verified by reintroducing its defect:

- `TestSecretWrites_RedactEveryValueTheSecretHeld` — a webhook denial quoting another
  injection's value, a hand-added key's value and our own stored value, on three paths
  (apply→update, delete→update, delete→DELETE). Dropping either path's redaction put all of
  them in the result and the pod log verbatim; dropping the base64 half left every value's
  wire form in place, which is the form a webhook actually echoes.
- `TestSecretWrites_ZeroTheApiServersCopyOfTheValue` — a reactor hands back the object the
  handler receives, so the test can read its bytes afterwards. All three write sites covered;
  removing any one of the three `zeroSecretData(ret.Data)` calls leaves the plaintext value in
  the heap, which the test prints.

⚠️ **One thing in the review that prompted this turned out to be false and is recorded here so
it is not "fixed" later:** a webhook denying the **DELETE** and echoing `oldObject` *is*
redacted. `deleteManagedSecret` reads no data itself, but `removeOwnedKey`'s deferred redaction
wraps that branch too, and `original` still holds the values at that point. Measured, not
reasoned — it is the third subtest above. What would genuinely have nothing to redact against
is a future "delete a Secret we never read" path; `CLAUDE.md` now names that shape instead of
claiming a gap that does not exist.

### Changed — a false security claim about the metadata read, corrected in `CLAUDE.md`, and the narrowing pinned (2026-09-12)

`CLAUDE.md` said the metadata-only ownership check "is what keeps a customer's own Secrets out
of the agent's memory". **That is not true, and for the common case it is not close.** A
`PartialObjectMetadata` transfers and decodes **every annotation**, and kubectl's client-side
apply stores a complete copy of the object it applied — `data`/`stringData` included, in
plaintext — in `kubectl.kubernetes.io/last-applied-configuration`. For any Secret created with
`kubectl apply`, a metadata GET therefore does bring its values into this process.

`metadataSecretReader` already narrows every read to `minimalSecretMeta`, so nothing downstream
can propagate them; what was wrong was the claim, which promised absence rather than
containment. The paragraph now states the mechanism, names the kubectl annotation explicitly,
and says what narrowing does **not** buy: the transient presence in client-go's response buffer
and in the decoded object, neither of which can be zeroed.

Two things changed besides the wording:

- **`trackerMetadataReader` (tests) now narrows identically.** It was handing tests the full
  `ObjectMeta` via `DeepCopy`, so a test could quietly come to depend on a field production
  drops — and the dropped fields are exactly the interesting ones.
- **The narrowing is now asserted.** `minimalSecretMeta` had no test at all.
  `TestMinimalSecretMeta_DropsEverythingTheHandlersDoNotUse` compares the whole struct with
  `reflect.DeepEqual` (so a field added to the copy later has to fail rather than slip in),
  checks a foreign Secret yields nil maps instead of invented ones, and mutates the returned
  maps to prove they are copies rather than a view of the caller's object.
  `TestSecretMetadataReader_ProductionClientNarrowsWhatItReturns` does the same through the real
  reader against client-go's metadata fake, because the defect to guard against is a reader that
  forwards `obj.ObjectMeta` whole.

Verified by reintroducing each defect: forwarding the full `ObjectMeta`, copying all
labels/annotations while sharing the maps, and letting `managedFields` through — every one of
them failed the new tests, with a foreign Secret's password visible in the failure output.

### Added — the material route's proxy refusal is now asserted, transport by transport (2026-09-12)

`FetchSecretMaterial` refuses a plain-`http://` material fetch that would travel through an
HTTP proxy, and refuses any transport it cannot inspect — but the only test for the transport
rule was `TestMaterialTransportAllowed`, which reasons about the **URL** and can say nothing
about the proxy. The security property was therefore unpinned in exactly the configuration it
exists for: the `k8s-agent` chart's own `extraEnv` example is `HTTP_PROXY`.

`TestFetchSecretMaterial_RefusesAnEffectiveProxy` covers five transports, and counts hits on
both a fake proxy and the fake backend, because the refusal is worth nothing unless **neither**
ever saw the request:

- plain http through a proxy — refused, proxy 0 hits, backend 0 hits, and the message names
  `NO_PROXY`, since refusing without saying how to fix it just strands the operator;
- plain http with the host excluded from the proxy — allowed, and the backend really answers;
- **https** through a proxy — not refused: over TLS the proxy only sees a `CONNECT`, and the
  rule is about a plaintext hop;
- a `RoundTripper` that is not an `*http.Transport` — refused, and never called;
- a **nil** transport — refused, because nil means `http.DefaultTransport` and therefore
  `ProxyFromEnvironment`. This is the production shape (`cmd/k8sagent` passes a nil client), so
  reading "no transport" as "no proxy" would silently exempt the only deployment that matters.
  The environment cannot drive this test — `net/http` reads `HTTP_PROXY` once per process and
  caches it, so `t.Setenv` would only work if this test happened to run first — so it swaps
  `http.DefaultTransport` and restores it in `t.Cleanup`.

Each case was verified by reintroducing a specific defect: deleting the check (the fake proxy
then received the token and the sealed response), treating a nil transport as proxy-free,
letting an uninspectable transport through, and applying the rule to https as well.

No production code changed; `vet`, `gofmt` and the full suite are clean.

### Added — the shutdown-mid-batch contract is now asserted, not just described (2026-09-12)

`runCommands` already refuses to start a command once its context is cancelled, and already
withholds the report of a command that FAILED while the cancellation was in effect — but
nothing tested either branch, so the only thing holding them in place was a comment. The same
went for the "only a deadline is a timeout" rule in `fetchSecretValue` and `kubeFailure`.

Two tests now pin it, both verified by reintroducing the defect and watching them fail:

- `TestRunCommands_ShutdownLeavesUnfinishedWorkForRedelivery` — a batch collected just before
  SIGTERM runs and reports **nothing**; a batch cancelled by its second command reports only
  the first, and the log says out loud that the rest are left for redelivery. Both assertions
  are on what the fake backend actually received, not on the code's shape. Dropping the
  pre-loop guard made the first case run and report both commands and the second case report a
  command the pod had no business finishing; dropping the failed-while-cancelled skip made the
  second case report `cmd-b2` as a terminal failure.
- `TestSecretFailures_OnlyADeadlineIsATimeout` — `timeout` is a claim about the cluster ("retry,
  it may work"), and a cancelled context is a claim about this pod. Reverting either site to
  `ctx.Err() != nil` relabels a rollout as an infrastructure fault: a Forbidden, a Conflict and
  a plain material-fetch failure all came back as `timeout`, which is the label the backend
  stores and the user reads.

No production code changed; `vet`, `gofmt` and the full suite are clean.

### Fixed — a red Secret-delete test that was asserting a false premise (2026-09-12)

`TestSecretDelete_LastKeyDeletesTheSecretWithPreconditions` failed from the moment the Secret
Injection work landed: it demanded ZERO full reads on the delete path, "although the metadata
already said ours was the only key". The test and the code it contradicts arrived in the same
commit, so one of them had to be wrong rather than stale.

The test was. The `sencai.space/injection-keys` annotation lists the keys **this agent
manages**; a Secret's data keys are invisible in a `PartialObjectMetadata`, so "ours is the
only managed key" never implies "ours is the only key". Deleting the whole Secret destroys any
key a human added to it, and the full read is what lets the result say so — a bare "deleted"
would let an operator find out the hard way, which is the same class of defect as reporting a
credential removed while it is still there, only pointing the other way. The read also
re-checks ownership on the exact object the Delete is conditioned on, instead of on
possibly-stale metadata.

Reading is safe at that point in a way it is not before the ownership gate: the Secret is
already proven ours, values are zeroed after use, and a failure's text is redacted of every
value the Secret held. The metadata-first rule protects a Secret that is **not** ours — that
one is never read at all, which `TestSecretDelete_ForeignSecretIsLeftUntouched` pins by
asserting zero typed-client calls of any verb.

So the assertion now requires exactly one read and says why, and a new test earns it:
`TestSecretDelete_ReportsUnmanagedKeysItDestroys` deletes a Secret holding one managed key
plus one hand-added key, and asserts the result reports the hand-added key — and that its
value does not appear in the message. That branch of `deleteManagedSecret` had no test at all;
only the sibling key-removed (Update) path did.

`vet`, `gofmt` and the full suite are clean; no production code changed.

### Fixed

- **[2026-09-11] Both agent images shipped without a CA certificate bundle, so every HTTPS call
  failed — including the k8s-agent manifest's own documented default.** `FROM scratch` contains
  exactly the files copied into it, and neither Dockerfile copied a root store, so a Go binary
  doing TLS found none and every handshake ended in
  `x509: certificate signed by unknown authority` — regardless of how ordinary and publicly
  valid the server's certificate was.

  **This was a first-install blocker, not an edge case.** `k8s-agent`'s shipped manifest
  defaults to `SENCAI_API_URL: "https://app.sencai.space"`; an agent installed exactly as
  documented could never register. It retried forever with a message that reads like a
  *server-side* certificate problem, which is the worst part — it sends whoever installed it
  to inspect the wrong machine.

  **Why it went unnoticed since the image was created on 2026-08-08:** in-cluster Kubernetes
  API calls were unaffected, because `client-go` reads the ServiceAccount CA from its own
  mounted path and never consults the system store. So the agent looked alive — health
  endpoints up, Kubernetes reachable — while the one connection that matters could not be
  made. Found by deploying the image for real rather than by reading it.

  Both `Dockerfile` and `Dockerfile.k8sagent` now copy
  `/etc/ssl/certs/ca-certificates.crt` from the builder stage. Verified by exporting the built
  image and checking the file is present, then by watching a real agent register over `https://`
  where the previous image had looped on TLS failure.

### Added

- **[2026-09-11] Secret Injection `k8s_secret`: the in-cluster agent writes Kubernetes Secrets
  (`k8s_secret.apply` / `k8s_secret.delete`).** Until now an injection with
  `injection_method = 'k8s_secret'` had nothing that could execute it. **Off by default**:
  it runs only with `SENCAI_SECRET_INJECTION_ENABLED=true` and a
  `SENCAI_SECRET_INJECTION_NAMESPACES` list, and every command is checked against that list
  here, whatever the backend asks. `kube-*` and the agent's own namespace are always refused.
  An invalid value **never stops the agent** — the feature stays off, the error is logged once
  and reported on every heartbeat, and monitoring keeps running.

  **The value never travels in the command.** The payload holds identifiers and the pinned
  value version only. When the agent executes an apply it generates an X25519 key pair for that
  one command and asks `POST /api/v1/k8s-agents/{id}/commands/{commandId}/secret-material` for
  the value, which comes back sealed to that key (HKDF-SHA256, AES-256-GCM). The associated
  data — agent, command, injection, namespace, Secret name, key, version, generation — is
  rebuilt from the agent's own view of the command, so material sealed for anything else fails
  authentication instead of being written. `TestSealGoldenVector` pins the construction to a
  vector computed with an independent implementation, and sencai-backend asserts the same
  ciphertext. Material is never fetched over plain `http://` except to loopback or an
  in-cluster `*.svc` address (`refused_insecure_transport`).

  **Only Secrets the agent can prove it created are ever touched.** Ownership is labels
  (`app.kubernetes.io/managed-by=sencai-agent`, `app.kubernetes.io/component=secret-injection`)
  plus the `sencai.space/agent-id` and `sencai.space/writer` annotations, and it is decided from
  **metadata only** (client-go metadata client) — a foreign Secret's data never enters the
  process, because the RBAC `get` verb cannot be narrowed by label. A customer's own Secret
  with the same name is refused (`refused_not_owned`), never overwritten. Keys are owned
  individually (`sencai.space/injection-keys`), so several injections can share one Secret;
  writes rebuild the data from that map (replace semantics), are conditioned on the
  `resourceVersion` that was read, and a delete of the last key uses `UID`+`resourceVersion`
  preconditions.

  **Idempotent under at-least-once delivery:** a redelivered apply is `already_current`, an
  older generation is `superseded_noop` without fetching anything, a redelivered delete is
  `already_absent`. Every result is `"<code>: <text>"` from the backend's allow-list, with the
  value (raw and base64) and the connection token stripped from the text before it is logged
  or reported — asserted by tests that search the captured log and every reported result.

  **The heartbeat now carries a capability report** (`secretInjection`: protocol, enabled,
  namespaces with readiness, `rbacSelfCheck`, `configError`). Readiness is verified per
  namespace with a namespace lookup and one SelfSubjectAccessReview per verb (get, create,
  update, delete), refreshed every 5 minutes inside a 10-second budget; a cluster that forbids
  SelfSubjectAccessReview is reported `unavailable` and its namespaces `unverified` rather than
  silently unusable. The agent writes as the ServiceAccount named in its token's `sub` claim,
  which must live in `SENCAI_NAMESPACE`, otherwise the feature is disabled with a config error.

- **[2026-09-11] The in-cluster Kubernetes agent can now be told to do something.** Until today
  `cmd/k8sagent` had **no command handler of any kind** — it registered, it heartbeated, and
  the platform had no way to ask it for anything. That is why Secret Injection with
  `injection_method = 'k8s_secret'` has had nothing to execute it.

  **Commands arrive on the heartbeat response.** This agent runs inside a *customer's* cluster:
  there is no inbound path to it, no port we may open, and frequently egress-only network
  policy. Anything the platform wants done has to be collected by the agent on a connection it
  opened itself — and it already opens one every `SENCAI_HEARTBEAT_INTERVAL`. Deliberately
  **not** the host-fleet shape (`agent-gateway`, WebSocket + mTLS, push): that agent enrolls
  and holds certificates, this one does neither, and giving it them would be a far larger
  surface for the same result at the cadence a reconcile loop actually needs.

  **Every handler must be idempotent.** Delivery is at-least-once — the backend marks a command
  dispatched when it hands it over, not when it succeeds, and re-offers anything it never got
  a result for. A pod evicted between collecting and reporting therefore sees the same command
  again, so running it twice must be indistinguishable from running it once.

  **What is deliberate rather than incidental:**
  - **A malformed command list never fails the heartbeat.** By the time the body is read,
    liveness has already been reported; failing over a payload problem would mark a healthy
    cluster unreachable. Commands are dropped for that tick and the backend re-offers them.
  - **Commands run inline on the heartbeat goroutine**, not one goroutine each. That bounds
    in-flight work to a single batch and makes "this agent is busy" visible as a late
    heartbeat rather than an unbounded pile of goroutines nobody counts.
  - **A panicking handler becomes a `failed` result**, because the alternative — taking the
    heartbeat goroutine down — would stop the cluster reporting liveness entirely.
  - **An unknown command type is reported as `failed`, naming the type.** Silence would leave
    it `dispatched` until expiry and tell the operator nothing at all, rather than "your agent
    is too old for this".
  - **The result is reported on a context detached from the shutdown**, so an eviction
    mid-command still has a chance to record an outcome instead of a silent redelivery.
  - **Handlers never retry locally.** The agent cannot tell transient from permanent, and a
    local retry loop turns one bad command into a tight loop against the Kubernetes API. The
    backend owns that decision — it has the dispatch count and the operator.
  - **A `409` from the result endpoint is success**, not an error: after an at-least-once
    redelivery, reporting twice is the normal outcome of having done the right thing.

  **`ping` is the only handler today and is not a placeholder.** It is the one command that
  proves the whole channel — enqueue, collect, execute, report — without touching a single
  cluster resource, which is exactly what an operator asking "is this agent actually
  listening?" needs, and it is safe to run against production.

  `BackendClient.Heartbeat` consequently returns `([]AgentCommand, error)` rather than `error`.


### Changed

- **[2026-09-11] Liveness progress is marked before every command.** A full batch of commands
  could outlast the liveness window and get a busy agent restarted as if it were wedged.
  Command handlers now also receive the session (agent id and connection token) the batch
  arrived on.

- **[2026-09-09] Repository is going public — documentation updated to match the state the moment visibility flips, not "eventually".** The owner decided `sencai-agent` should be public: a customer who installs this binary as root should be able to read what it does, not just trust a signed artifact (the same reasoning behind this repo's Apache 2.0 license — see `README.md`'s License section). Every place that told a reader "this repo is private" would go stale the instant visibility changes, so those are corrected here ahead of the switch rather than after.

  **What changed and where.** `README.md` (Installation's apt/rpm and curl sections, the Security/Supply-chain signing-rationale bullet, the License section's "making the source visible" caveat, the RELEASE.md pointer), `CLAUDE.md` ("Distribuce: privátní repo + veřejný GCS mirror" → "Distribuce: veřejné repo + veřejný GCS mirror", plus the keyless-signing rationale in the CI/CD walkthrough), `install.sh` (two comments), and `.github/workflows/release.yml` (two comments — no trigger or permission changes; this workflow was never reachable from a fork PR to begin with, private or public: `release.yml` runs only on `push: tags: v*` / `workflow_dispatch`, and the Workload Identity Federation provider's `--attribute-condition` and the signing service account's `principalSet` binding are both pinned to `assertion.repository == 'sencai-space/sencai-agent'`).

  **GitHub Releases become anonymously downloadable** — they were not before (private-repo release assets require authentication). The public GCS mirror (`gs://sencai-agent-downloads`) stays the *primary* distribution path documented everywhere and the one `install.sh` and the self-updater actually point at, since it is where the binary, `checksums.txt`, `.sig` files and `cosign.pub` all live together for one verification flow — not because GitHub Releases don't work.

  **The keyless-signing rationale needed a real rewrite, not a find-and-replace.** Every place that explained why `cosign sign-blob` uses a GCP KMS key rather than keyless/Fulcio-OIDC gave "the repo is private, keyless would publish its identity to the public Rekor log" as the reason — true then, false the moment the repo is public. Signing stays key-based anyway, for a reason that was always true and just wasn't the one written down: `cosign.pub` is a stable trust anchor a customer downloads once and pins (`cosign verify-blob --key cosign.pub ...`), while keyless requires an online Rekor lookup and certificate-chain verification on every single check — worse for a binary re-verified on every install and every self-update. No signing behavior changed; only the stated reason did.

  **`RELEASE.md` split in two.** It used to contain both the customer-facing release/verification procedure and an operator-only one-time GCP setup runbook (exact `gcloud` commands to create the Workload Identity Federation pool/provider and the release-signing service account, project number, IAM bindings). Neither the commands nor the resource names are secrets by themselves — the values that actually gate the pipeline (`GCP_WORKLOAD_IDENTITY_PROVIDER`, `GCP_SERVICE_ACCOUNT_EMAIL`) are GitHub repository secrets, not anything these commands print directly — but a step-by-step map of internal GCP infrastructure naming a specific project, key ring and service account is not content for a public repository's release doc. That setup runbook moved to the `orchestration` repo's `docs/sencai-agent-release-setup.md` (stays private); `sencai-agent/RELEASE.md` keeps everything a customer or contributor needs — how a release is cut, and how to verify one — plus a one-line pointer that the one-time setup is internal, without a linkable path into the private repo.

  **What is deliberately unchanged: git history.** Two historical commits carry infrastructure identifiers — the GCS bucket name, the KMS key resource path, the release-signing service account email. These are not being scrubbed: `gs://sencai-agent-downloads` is the download address a customer needs, the KMS key path is what a customer's `cosign verify-blob` checks a signature against, and the service account is a bare name with no key material, usable only via the WIF binding pinned to this one repository. Rewriting history to remove them would mean disabling branch protection and force-pushing, for identifiers that are meant to be public in the first place.

### Security

- **[2026-09-10] Go toolchain 1.22 → 1.25 and every known dependency vulnerability closed — `govulncheck` now reports zero.** The two open Dependabot PRs (`golang.org/x/net` 0.26.0 → 0.55.0, `golang.org/x/oauth2` 0.21.0 → 0.27.0) closed all four open advisories on this repo (1 high, 3 moderate), but **merging them as-is would have broken every build.** `x/net@v0.55.0` requires `go >= 1.25`, so Dependabot's PR also raises the `go` directive to 1.25.0 — while both `Dockerfile`s, all three workflows and `scripts/go-docker.sh` still pinned 1.22. Nothing in the PR knows about those five files. They are all moved together here instead.

  **What moved:** `go.mod` (`go 1.22.0` + `toolchain go1.22.12` → `go 1.25.0`), `Dockerfile` and `Dockerfile.k8sagent` (`golang:1.22-alpine` → `golang:1.25-alpine`), `.github/workflows/{ci,release,package}.yml` (`go-version: '1.22'` → `'1.25'`), and `scripts/go-docker.sh`'s pinned image plus its now-false header comment.

  **`golang.org/x/text` went further than Dependabot asked.** The bump pulled it to v0.37.0 transitively, which `govulncheck` then flagged for GO-2026-5970; it is on v0.39.0. `x/sys` and `x/term` moved transitively too.

  **`govulncheck` stays pinned, and the pin was re-measured rather than removed.** The old comment said v1.1.4 was "the last release compatible with the Go 1.22 toolchain"; the obvious follow-up — switch to `@latest` now that we are on 1.25 — was tried and fails immediately: `govulncheck@latest` is v1.8.0 and requires `go >= 1.26`. That is the same trap one version up, and it will recur, because `govulncheck` tracks the newest Go release while this module pins a specific one. Pinned to v1.7.0, the newest release this toolchain can run, with a comment saying to re-measure on the next toolchain move instead of reaching for `@latest`.

  **Verification, and a measurement that was wrong the first time.** The first `govulncheck` run after the bump still reported 6 vulnerabilities, 5 of them in the Go standard library "fixed in go1.25.13". That was a stale local image: `golang:1.25-alpine` had been cached at 1.25.12. After `docker pull`, the same image is go1.25.14 and the scan is clean — **"No vulnerabilities found", 0 affected.** `go build`, `go vet` and `go test ./...` all pass on the new toolchain.

- **[2026-09-01] `install.sh`'s insecure-enrollment warning was easy to miss — one line, on stdout, mid-scroll during `curl | bash`.** It is now a bordered banner on stderr, and is printed a second time as the very last thing the script prints (after "installation complete"), since by then the first warning has usually already scrolled out of view. No behavior change to enrollment itself: `--insecure-tofu` remains the fallback when `SENCAI_GATEWAY_FINGERPRINT` is unset, exactly as `cmd/enroll.go` has required since 2026-07-06 (`3086c01`); this only makes the fallback loud instead of easy to scroll past.

  **The reason every generated install command falls back to `--insecure-tofu` today lives outside this repo.** `sencai-backend`'s `buildInstallCommand()` (`internal/sencaiagent/handler.go:218-228`, called from `GenerateTokenHandler`, `POST /sencai-agents/generate-token`) builds the copy-paste command an operator is shown and never sets `SENCAI_GATEWAY_FINGERPRINT` — there is no fingerprint-shaped env var or config value anywhere in that repo for it to read, and `agent-gateway` never surfaces its own server certificate's fingerprint anywhere either (only per-agent *client*-cert fingerprints exist, a different thing). `install.sh` and `cmd/enroll.go` have supported the fingerprint end-to-end since 2026-07-06 — the generating side has simply never populated it. Not fixed here: this is a `sencai-backend` change, not an `install.sh` one.

  **✅ CLOSED [2026-09-01], in `sencai-backend`, not here.** `buildInstallCommand()` now takes the fingerprint as a required parameter, and `GenerateTokenHandler` fetches it live — a real TLS dial to `agent-gateway` (`agentgatewayclient.BaseURL()`, the SAME address every other outbound call this backend already makes to agent-gateway uses; no new secret, no new env var, no new NetworkPolicy) computing `sha256(DER)` of the leaf certificate it presents (`internal/sencaiagent/gatewayfingerprint.go`) — the exact value this repo's own `cmd/enroll.go` `VerifyPeerCertificate` callback independently recomputes when an operator actually runs the generated command. If that dial fails for any reason, `GenerateTokenHandler` refuses to mint a token or return an install command at all (`503`, per this repo's own no-silent-degradation convention) rather than hand back a command with no fingerprint — so a generated install command falling back to `--insecure-tofu` should no longer be reachable from the UI. `install.sh`'s own fallback/warning behavior (this bullet's first paragraph) is unchanged and still the last line of defense for a command an operator constructs by hand without a fingerprint.

### Fixed

- **[2026-09-01] Two stale claims about the GHCR org fix, found while re-checking every workflow file for the `sencai`/`sencai-space` mix-up.** `.github/workflows/ci.yml`'s `publish-dev` job carried a comment (written 2026-08-08, before the org fix existed) stating `release.yml` "publishes org sencai, not sencai-space ... discrepancy left untouched" — true when written, false since `aac8772` (2026-08-31) fixed `release.yml`'s `IMAGE` var to `ghcr.io/sencai-space/sencai-agent`. Comment corrected to describe the current, already-fixed state. `CLAUDE.md`'s release walkthrough had the same stale `ghcr.io/sencai/sencai-agent:<tag>` line (item 6 of the release steps); corrected to `ghcr.io/sencai-space/...`. No other occurrences of the wrong org found in either this repo or `agent-gateway` (which never had the bug — its `ci.yml` builds the image name from `${{ github.repository }}`, so it can't drift from the actual org).

### Changed

- **[2026-08-31] The release pipeline could never have produced a signed release, and nothing made it say so.** `sencai-agent` has no git tag and no release has ever run, so there is no binary a customer can download — which makes the entire on-host fleet story (monitoring, patching, inventory, runbooks) unreachable in practice. `release.yml` existed and looked complete, but several things in it were wrong in ways that only surface at the moment someone actually tags.

  **Two workflows raced on the same tag.** `release.yml` and `package.yml` both triggered on `v*`, both built artifacts, and both uploaded to the same GitHub Release. `package.yml` additionally signed with a separate GPG key held in repo secrets — a second, independent signing chain to hold keys for. Packaging is now folded into `release.yml` and signed by the same KMS key; `package.yml` is `workflow_dispatch`-only, explicitly unsigned, and uploads to workflow artifacts only — never a Release, never the download bucket.

  **`package.yml` shipped the wrong version in every package it ever built.** It passed `-ldflags "-X main.Version=..."`, but there is no `main.Version` in this module — the version symbol is `github.com/sencai/sencai-agent/cmd.AgentVersion` (`cmd/root.go`). The Go linker silently ignores an `-X` for a symbol that does not exist, so the binary inside every `.deb`/`.rpm` reported `0.1.0-dev` regardless of what the package claimed on the outside. Fixed in both workflows.

  **A manual dispatch would have published under the wrong version.** The version was resolved as `${{ github.ref_name || github.event.inputs.version }}`; `github.ref_name` is never empty (on a `workflow_dispatch` it is the branch, e.g. `dev`), so the `||` never fell through. A manual run would have built artifacts named `dev` and copied them to the `/latest/` path `install.sh` installs from. Version is now resolved once, per event type, and validated against `vX.Y.Z[-prerelease]` — `dev`, `main`, `0.1.0` and `v1.2` are all rejected before anything is built.

  **A prerelease would have overwritten `/latest/`.** Tagging `v0.2.0-rc1` copied artifacts to `/latest/`, which is the default `install.sh` downloads from, so a release candidate would have gone to every new customer install. `/latest/` is now promoted only for stable tags; prereleases publish to their own versioned path and are marked as prereleases on GitHub.

  **The tagged image went to a different GHCR org than every other image.** `release.yml` pushed `ghcr.io/sencai/sencai-agent` while `ci.yml`'s `dev-latest` goes to `ghcr.io/sencai-space/...`. This was recorded in the 2026-08-09 entry below as known-and-unfixed on the grounds that changing an image-publishing path is not a documentation change; it is fixed here, in the workflow that owns it. The tagged image is now also signed by digest and verified.

  **The SBOM was unsigned and unchecksummed.** It was generated after the signing step, so it landed in the release and the bucket covered by neither `checksums.txt` nor a signature. It is now generated before checksums and signed like everything else, as are the `.deb`/`.rpm` packages and the mirrored `install.sh`.

  **Signing is now a gate rather than a step.** The workflow refuses to start if the signing credentials are absent, refuses a non-PEM `cosign.pub`, refuses a zero-byte `.sig`, and — the part that matters — verifies every artifact with `cosign verify-blob --key cosign.pub --signature ...`, the *same command a customer runs*, before publishing anything. Verification uses the exported public key file, not the KMS URI, because verifying against the KMS URI would re-authenticate to GCP and prove nothing about what a customer can actually check. It also asserts the complete artifact set exists and is signed. There is no unsigned fallback path; this binary runs as root on customer hosts.

  **Signing mode is deliberate and must not be "optimised".** Artifacts are signed with the default `--tlog-upload=true`. Both verifiers — `install.sh` and `internal/update/updater.go` — run a bare `cosign verify-blob --key ... --signature ...` with no `--insecure-ignore-tlog`, and cosign v2 requires a transparency-log entry in that mode. Adding `--tlog-upload=false` would produce artifacts that verify perfectly in CI and fail on every customer host. Key-based (not keyless) signing already keeps the repo and workflow identity out of the public log.

  **CI-minutes constraint.** GitHub Actions minutes for this org are exhausted until 2026-09-02 and every commit here carries `[skip ci]`. `release.yml` therefore has no `push`/`pull_request` trigger at all — it runs only for a pushed tag or an explicit dispatch, so a release is a deliberate act and ordinary commits cannot start one. `package.yml`'s tag trigger was removed, which also removes a second run per tag.

### Removed

- **[2026-08-31] The release workflow's final step posted to Strapi, which was deleted on 2026-07-30.** It `POST`ed an `agent-update-policy` to `${STRAPI_URL}/api/agent-update-policies` with a Strapi API token. The step was dead twice over: the service no longer exists, and even before it was deleted this call could never have succeeded — a Strapi API token authenticated as a synthetic service user with no `realm_access.roles`, so the controller's `isSencaiAdmin()` gate rejected it every time. (`sencai-backend/internal/agentupdatepolicy/types.go` documents this independently, having found the same bug from the other side.)

  Not reimplemented against the Go backend: `POST /api/v1/agent-update-policies` is `accessAuthenticated` and platform-admin gated, so it needs a real Keycloak JWT that CI does not have and should not be given. Offering a new root-privileged binary to every customer host is a privileged act that belongs to a signed-in human. The workflow now prints the exact policy payload, including the verified SHA-256, into the run summary, and `RELEASE.md` documents it as an explicit post-release step.

### Added

- **[2026-08-31] `RELEASE.md` — the two `gcloud` commands only the project owner can run, and the release procedure.** Releases have been blocked on two GCP secrets (`GCP_WORKLOAD_IDENTITY_PROVIDER`, `GCP_SERVICE_ACCOUNT_EMAIL`) that nobody had written down how to create. `RELEASE.md` now gives the exact invocations against project `sencaispace`: creating the Workload Identity Federation pool and provider, and creating the `agent-release-signer` service account with `roles/cloudkms.signerVerifier` on the `agent-signing` key, `roles/storage.objectAdmin` on `gs://sencai-agent-downloads`, and `roles/iam.workloadIdentityUser` for the repo's principal set.

  The WIF provider's `--attribute-condition` is called out as load-bearing security rather than boilerplate: without it, any repository on GitHub can mint a token that provider accepts and sign binaries with the Sencai release key. The signing key itself already exists (`EC_SIGN_P256_SHA256`, keyring `sencai-release`, `europe-west3`) and is not created by these commands — they only grant this repo permission to use it. Also documents the artifact set, the six points at which the pipeline refuses to continue, customer-facing verification commands, and read-only precondition checks.

  `README.md` corrected alongside: the GHCR org, the now-false claim that `.deb`/`.rpm` are GPG-signed, the claim that `package.yml` participates in releases, and the CI/CD and Security rows of the tech-stack table.

### Security

- **[2026-08-31] The self-updater's signature check is best-effort, so signing releases is necessary but not yet sufficient.** `internal/update/updater.go` verifies the SHA-256 checksum unconditionally and fail-closed, but `verifyCosignIfAvailable` skips silently when `cosign` is not on `PATH` or when the signature/public key cannot be fetched, and it downloads `cosign.pub` from the same origin as the binary. Whoever can serve that bucket can serve a matching binary, signature and key together, so the signature adds little against the attacker it is meant to stop. `install.sh` has the same property. Closing it means pinning the expected public key (or its fingerprint) into the agent at build time and making verification mandatory — agent code, not release-pipeline code, so it is recorded here rather than changed in this pass.

### Changed

- **[2026-08-09] `README.md` never mentioned the second binary this repo builds (doc-only, no behaviour change).** `cmd/k8sagent` — the in-cluster Kubernetes agent, its own `Dockerfile.k8sagent`, its own `sencai-k8s-agent` image — has existed since 2026-08-08 and appeared nowhere in the README. The only trace was a "Related components" line pointing at the sibling `k8s-agent` repo as "a separate project", which reads as though the code lived there; it does not — that repo ships no source at all. A reader had no way to learn from the README that `go build .` and `docker build .` cover only half of what this module produces.

  Added a "Two binaries in one repo" section contrasting the two (package, Dockerfile, image, where it runs, what it talks to, how it stores state, who deploys it), and corrected the sections that silently assumed the host-fleet binary: Build from source and Docker build now cover both targets and point at `scripts/go-docker.sh`; Configuration gained the Kubernetes agent's env-var contract (verified against `internal/k8s/config.go` — three required, `SENCAI_HEALTH_ADDR` validated to 1–65535, an explicitly empty value disabling the listener) and the two host-fleet config keys that were missing (`docker_socket_path`, `probes`); "How it works" is now explicitly scoped to the host-fleet agent.

  Two facts recorded that were previously undocumented anywhere: `release.yml` publishes **only** the host-fleet image, so `sencai-k8s-agent` has no tagged release path at all and exists only as `dev-latest`; and the two publishing paths disagree on the GHCR org (`ghcr.io/sencai/…` for tagged releases vs. `ghcr.io/sencai-space/…` for `dev-latest`). Both are the state of the code, not doc errors — left unfixed here, since changing an image-publishing path is not a documentation change.

  `CLAUDE.md`: build section rewritten around `scripts/go-docker.sh` and both targets, with a note that `go build ./...` does not compile test files (a package whose tests fail to compile passes the build and its tests simply never run); tech-stack table now marks which entries belong to which binary and records `k8s.io/client-go v0.31.14`.

### Fixed

- **[2026-08-09] `SENCAI_HEALTH_ADDR` validation was not actually fail-closed — `net.SplitHostPort` never checks that the port is a number.** The check added the same day was `if _, _, err := net.SplitHostPort(healthAddr); err != nil`, and `SplitHostPort` only splits on the last colon: `":abc"`, `":-1"`, `":0"`, `":"`, `": "`, `":65536"` and `":99999"` all come back with `err == nil` (verified directly, not assumed). So the documented "an unparseable value fails closed rather than binding somewhere unexpected" was false for every one of them.

  This is not a cosmetic typo check, because nothing downstream reports it either. `cmd/k8sagent` treats a bind error as non-fatal **on purpose** — killing a working agent over a port conflict is the worse outcome — so `":abc"` yields a pod that runs, logs a single line, and fails every probe from then on. `":0"` is worse still: it **binds successfully**, to a random ephemeral port (asserted by a new test, which observed port 39181). The startup banner then says the health endpoints are listening, the kubelet keeps probing the port in the manifest where nothing answers, and the pod restarts forever for a reason its own logs actively contradict.

  `LoadConfig` now parses the port and requires 1–65535. `config_test.go`'s fail-closed table grew from 3 cases to 11 — the 3 original ones were exactly the cases where `SplitHostPort` itself errors (no colon, or too many), which is why the gap survived the test that was supposed to cover it. Reverting the fix makes 7 of the 11 fail, confirming they are a real regression guard rather than restating the implementation. A separate test pins the `":0"` binding behaviour itself, so nobody later relaxes the range check on the grounds that `":0"` parses fine.

### Added

- **[2026-08-09] `cmd/k8sagent` serves liveness/readiness endpoints — the binary had no HTTP surface at all, so the `k8s-agent` Deployment could not have a probe of any kind.** Both deployment artifacts in `k8s-agent` (Helm chart and flat manifest) shipped a container with no `livenessProbe` and no `readinessProbe`, which for this particular workload is the worst possible default: its documented, already-once-real failure mode is a container that starts, stays `Running`, reports Healthy, and does nothing. New `internal/k8s/health.go` adds `Health` (the state behind the probes) and two endpoints on a listener bound to the new `SENCAI_HEALTH_ADDR` (optional, defaults to `:8081`; an *explicitly empty* value disables the listener — `LoadConfig` uses `os.LookupEnv`, so "set to empty" and "not set" are deliberately different inputs, and an unparseable value fails closed rather than binding somewhere unexpected).

  **`/healthz` (liveness)** answers "is the register→heartbeat loop advancing at all?" and is deliberately INDEPENDENT of backend reachability: restarting a pod cannot fix a backend outage, and a liveness probe wired to a remote dependency converts one incident into a fleet-wide CrashLoopBackOff storm that outlives it. Every registration attempt (including each backoff retry, capped at 60s) and every heartbeat attempt marks progress, so only a genuinely wedged process trips it — after `max(4 × heartbeat interval, 2 minutes)` of nothing at all.

  **`/readyz` (readiness)** answers the operationally interesting question — registered AND heartbeats being accepted — and fails after `max(3 × heartbeat interval, 90s)` without an accepted heartbeat, so one dropped beat does not flap the pod NotReady. It is false from process start until an identity exists (fresh registration OR one loaded from the persisted identity Secret; a reused identity counts, or a pod that skipped registration would report NotReady for its whole life). Because there is no Service in front of this workload, readiness costs nothing when it fails and buys two things: a visible, alertable NotReady state, and rollout gating — with the Deployment's `maxUnavailable: 0` / `maxSurge: 1`, a new pod that cannot register never becomes Ready, so a broken build stalls instead of replacing a working pod.

  Neither endpoint returns a static 200; both compute from recorded state, and the JSON body reports counters/ages plus the last heartbeat error (truncated to 256 bytes) so `kubectl describe pod` shows the reason. `Health` never receives, let alone stores, the agentId or either token — the body is readable by anything that can reach the pod IP, and a test asserts none of those field names can appear in it. HTTP is used rather than an `exec` probe because the image is `FROM scratch`: a re-exec'd child could not see the parent's in-memory state and would have to hand-roll an IPC file to answer what two handlers answer directly. A bind failure is logged loudly but is not fatal — the agent's actual job works without probes, and killing a functioning agent over a port conflict is a worse outcome than degraded observability.

  New `internal/k8s/health_test.go` drives the staleness windows through an injected clock (no sleeping): not-ready-before-registration, ready-immediately-after-registration-before-the-first-tick, a single failed beat not flapping, NotReady after sustained silence, recovery, liveness surviving a simulated hour-long backend outage while readiness correctly goes false, liveness failing only on a genuinely wedged loop, the window floors, real 200/503 status codes over `httptest`, error truncation, no credential-shaped keys in the body, and nil-receiver no-ops. `agent_test.go` gained `TestRun_HealthTracksRegistrationAndHeartbeat` (holds the first `/register` open server-side and asserts the pod is NotReady-but-alive while registration is genuinely in flight, then Ready only once a heartbeat was actually accepted) and `TestRun_HealthRecordsRejectedHeartbeat` (a backend that 404s every heartbeat: asserts `heartbeatsOk == 0`, a non-empty recorded error, and that "seconds since last accepted heartbeat" is absent rather than 0 — never-measured must stay distinguishable from measured-zero). `config_test.go` covers the default, the override, explicit-empty-disables, and fail-closed on a non-`host:port` value.

- **[2026-08-08] `cmd/k8sagent` now persists its registration identity across restarts, closing a CrashLoopBackOff that a real production restart (rollout, node upgrade, OOM kill, eviction) would eventually hit.** Before this change, `internal/k8s.Run` registered a brand-new cluster with `sencai-backend` from scratch on EVERY process start, with no memory of a prior registration. Two consequences: (1) the registration token (`SENCAI_REGISTRATION_TOKEN`) has a TTL — default 24h, hard-capped at 7 days server-side (`sencai-backend/internal/k8sagent/regtoken.go`) — so a restart after that window expired made `Register` fail permanently (a 4xx `RegisterError`, `Permanent()==true`), and `cmd/k8sagent/main.go` calls `logger.Fatalf` on that, exiting non-zero with no way to recover on its own — CrashLoopBackOff forever; (2) every restart, successful or not, minted a brand-new server-side cluster record, duplicating the same physical cluster in the fleet view (the server-side half of that dedup problem is out of this repo's scope). New `internal/k8s/identity.go`: `LoadIdentity`/`SaveIdentity` persist the `agentId`+`connectionToken` pair a successful `Register` (or re-`Register`) returns into a Kubernetes Secret in this agent's own namespace, named by the new `SENCAI_IDENTITY_SECRET_NAME` env var (`internal/k8s/config.go`, optional, defaults to `sencai-agent-identity`) — never on disk, since the pod runs with `readOnlyRootFilesystem: true` and only `/tmp` (an `emptyDir`, which does not survive a restart either) is writable. `Run` now reads this Secret FIRST on every start and, if a valid identity is found, skips `Register` entirely and goes straight to the heartbeat loop — a restart no longer depends on the registration token still being valid at all, closing the CrashLoopBackOff class above by construction (nothing calls `Register` with a possibly-expired token unless there genuinely is no valid persisted identity). A heartbeat that comes back `ErrHeartbeatTokenInvalid` (the persisted identity turned out to be stale — e.g. the backend record was deleted or a database was restored) still triggers a fresh `Register`, whose result is written back into the same Secret, discarding the stale identity.

  **Re-registration is now bounded, not an unbounded per-tick retry.** A backend that keeps rejecting a freshly issued connection token would otherwise call `/register` once per `SENCAI_HEARTBEAT_INTERVAL` forever (default 30s, less if an operator lowers it) — a real, sustained flood, not the "one clean recovery" case this mechanism exists for. `agent.go` gained `maxReRegistrationAttempts` (5, a `const` — needing more than a handful of consecutive re-registrations in a row, with no successful heartbeat in between, points at something structurally broken that no amount of client-side retrying can fix) and `ReRegistrationCooldown` (5 minutes, a `var` for test overridability — the minimum spacing between two re-registration ATTEMPTS, deliberately decoupled from `HeartbeatInterval` so the anti-flood pacing holds regardless of how a given deployment configures that interval). The attempt counter resets to 0 on any successful heartbeat (so an isolated, one-off rejection never counts against a later, unrelated one) and lastReRegistrationAt paces attempts at least `ReRegistrationCooldown` apart; exceeding the cap makes `Run` return an error, and `cmd/k8sagent/main.go` exits non-zero — a real, visible CrashLoopBackOff an operator can act on (typically: mint a fresh registration token), instead of the agent quietly hammering the backend forever.

  RBAC needed a real, new, narrowly-scoped grant — the agent previously had no permission to touch Secrets at all. `k8s-agent`'s Helm chart gained `templates/role.yaml`/`rolebinding.yaml` (namespace-scoped `Role`/`RoleBinding`, never a `ClusterRole` — this agent's own identity only ever needs to live in its own namespace) restricted via `resourceNames` to exactly the one named Secret, granting only `get`/`update`/`create` (`patch` deliberately omitted — `SaveIdentity` does a get-then-update, never a patch; `create` cannot itself be scoped by `resourceNames`, a Kubernetes RBAC limitation, but the agent's own code never names any Secret other than the configured one). The flat manifest (`manifest/sencai-agent-deployment.yaml`) got the equivalent `Role`/`RoleBinding` block by hand, plus the matching `SENCAI_IDENTITY_SECRET_NAME` ConfigMap entry — see `k8s-agent/CHANGELOG.md` for the full artifact-level record.

  New tests in `internal/k8s`: `identity_test.go` (`LoadIdentity`/`SaveIdentity` in isolation — missing/partial/wrong-namespace Secret, create-vs-update overwrite, round-trip). `agent_test.go` gained `TestRun_PersistedIdentitySkipsRegistration` (a fake server that `t.Errorf`s if `/register` is ever hit, proving a valid persisted identity is genuinely never re-registered), `TestRun_NoPersistedIdentityRegistersAndWritesSecret` (asserts the Secret's actual content after a fresh registration, not just that `Run` didn't error), `TestRun_HeartbeatTokenInvalidDiscardsIdentityAndReRegisters` (asserts the Secret holds the NEW identity, not the stale one, after a 404-triggered re-registration), `TestRun_RepeatedHeartbeatRejectionDoesNotLoopForever` (a backend that never accepts a heartbeat no matter how many times the agent re-registers — asserts `Run` gives up with a bounded, exact number of `/register` calls rather than running away or hanging), and `TestRun_ConnectionTokenNeverLogged` (captures every log line into a buffer across a scenario exercising both the "reusing persisted identity" and "re-registered" log call sites, asserts neither connection token ever appears as a substring anywhere in the captured output).

- **[2026-08-08] New `cmd/k8sagent` binary + `internal/k8s` package — the in-cluster Kubernetes fleet agent the `k8s-agent` DaemonSet has always claimed to run but never actually did.** `k8s-agent/manifest/sencai-agent-daemonset.yaml` deploys `ghcr.io/sencai-space/sencai-agent:dev-latest` (this repo's own HOST-fleet binary) and sets `SENCAI_API_URL`/`SENCAI_CLUSTER_NAME`/`SENCAI_ORGANISATION_ID`/`SENCAI_REGISTRATION_TOKEN` — none of which that binary has ever read (`grep -rhoE 'os\.Getenv\("[A-Z_]+"\)'` across this whole repo returns exactly one hit, `SENCAI_PUSHGATEWAY_URL`). The DaemonSet has therefore always deployed a container that starts, reports Healthy, and does nothing. `cmd/k8sagent/main.go` is a new, separate `package main` (own build target, `Dockerfile.k8sagent`, published as `ghcr.io/sencai-space/sencai-k8s-agent`) that: fails closed at startup if `SENCAI_API_URL`/`SENCAI_CLUSTER_NAME`/`SENCAI_REGISTRATION_TOKEN` is missing or `SENCAI_HEARTBEAT_INTERVAL` doesn't parse as a positive integer (`internal/k8s/config.go`); registers against sencai-backend's real, verified `POST /api/v1/k8s-agents/register` contract with capped exponential backoff (1s→60s) for transient failures, but fails loudly (non-zero exit, visible as `CrashLoopBackOff`) on a permanent 4xx rejection rather than retrying forever; heartbeats `POST /api/v1/k8s-agents/{id}/heartbeat` with `X-K8s-Agent-Token` (never `Authorization`, never the registration token) every `SENCAI_HEARTBEAT_INTERVAL` (default 30s); re-registers automatically if a heartbeat comes back 404/401/403 (the real backend collapses "no such agent" and "token doesn't match" into an existence-oracle-safe 404 — see `internal/k8sagent/handler.go` in `sencai-backend`, this client treats 401/403 the same way purely as defense-in-depth); collects node/pod/namespace counts via `k8s.io/client-go` (new dependency, `v0.31.14`, the last release still declaring `go 1.22.0` — matches this repo's pinned toolchain with no bump needed) against the in-cluster API (`rest.InClusterConfig()`), using a `List` with `Limit: 1` + `ListMeta.RemainingItemCount` to avoid transferring every object just to count them, falling back to a real unbounded `List` when the server doesn't populate that field; a failed read of one resource type never blocks the others and is sent as an omitted field, never a fabricated `0`. Shuts down cleanly on SIGTERM/SIGINT (`signal.NotifyContext`). RBAC needed no changes — the agent's existing `list`/`watch`-only ClusterRole (SEC-259, no `get` on pods/services/deployments) is already sufficient; nothing in `internal/k8s` ever calls `Get`. 24 test functions in `internal/k8s` (`httptest.Server` for the backend contract, `k8s.io/client-go/kubernetes/fake` for the cluster) cover the fail-closed startup, the exact wire shape of both HTTP calls (headers, JSON field presence/omission), the 404/401/403→re-register path, permanent-vs-transient registration failures, partial-collection-failure never zeroing other fields, and clean shutdown. `k8s-agent/manifest/sencai-agent-daemonset.yaml` and `k8s-agent/helm/sencai-agent/values.yaml` updated to the new image name (see that repo's own CHANGELOG.md) — every env var name is unchanged, so no manifest/ConfigMap changes were needed beyond the image reference itself.
- **[2026-08-08] Self-update is real now — `update.CheckAndApply` was a permanent no-op stub.** It used to log the version/ring and always return `(false, currentVersion, nil)`, so `sencai-agent update` never downloaded, verified, or applied anything despite `VerifyChecksum`/`AtomicReplace`/`Rollback` already being implemented and tested in isolation. `CheckAndApply(ctx, targetVersion, ring)` now downloads `sencai-agent-linux-<arch>` + `checksums.txt` from the same public GCS mirror `install.sh` uses (`update.DownloadBaseURL`, `var` not `const` so it's overridable in tests), verifies the SHA-256 checksum fail-closed (missing/mismatched checksum aborts before anything is replaced), optionally verifies a cosign signature the same best-effort way `install.sh` does (skip if `cosign` isn't installed; refuse if it IS installed and verification fails), healthchecks the downloaded binary (`<binary> --version` must report `targetVersion`) before replacing anything, then `AtomicReplace`s and healthchecks again — a failed post-replace healthcheck triggers `Rollback` and returns an error, never a silent partial success. `internal/ws/client.go` gained a `handleUpdateAvailable` handler for the gateway's `update_available` push (`{"type":"update_available","version":...,"ring":...}`, already sent by `agent-gateway`'s `/bulk-action` `force_update` action, but never handled agent-side until now) — gated by the `agent:update` capability (deny-by-default, same as `runbook:execute`/`exec`), runs the download/replace in a goroutine so it never blocks the WS read loop, and reports the outcome back via a new `update_result` frame. On success the agent exits cleanly via a new `errUpdateApplied` sentinel (mirroring `errRevoked`) so systemd's `Restart=always` brings it back up running the newly-replaced binary. `sencai-agent update` CLI gained a `--version` flag (no auto-discovery of "latest" — see the doc comment on why) and now also requires the `agent:update` capability grant.
- **[2026-08-08] `config.LogShippingEnabled` and the `log_shipping:system`/`log_shipping:app` capabilities now actually gate log shipping.** Both existed in the whitelist/config schema but nothing read them — `logshipper.RunShipper` was gated only by `cfg.LokiURL != ""`. `internal/logshipper` gained `shipOnce` (extracted from `RunShipper`'s loop for direct testability, same rationale as `internal/ws`'s `selectDueProbes`) which re-reads `cfg.LogShippingEnabled`/`cfg.Capabilities` every cycle (live pointer shared with `ws.Client`, so a `capabilities_update` delivered at runtime takes effect without a restart): `LogShippingEnabled` now ANDs with `LokiURL != ""` (previously had zero effect), and `log_shipping:system`/`log_shipping:app` independently gate journald collection vs. file collection respectively (mirroring how `quarantine:isolate`/`quarantine:release` don't imply each other). New `internal/logshipper/shipper_test.go` (package had zero test coverage before).
- **[2026-08-08] Patch management apply is reachable now — `patch.Apply`/`patch.InMaintenanceWindow` had zero call sites.** `cmd/start.go` only ever called `patch.Scan`; the `patch_management:apply` capability was grantable from the admin UI but granting it did nothing. `internal/ws/client.go` gained a `handleApplyPatches` handler for a new `apply_patches` server-push message (`agent-gateway`'s new `POST /dispatch-patch-apply`) — gated by BOTH the `patch_management:apply` capability AND `patch.InMaintenanceWindow(maintenance_windows)` returning true for the current time (an empty/missing `maintenance_windows` means "no window configured", not "anytime" — `InMaintenanceWindow` already returned `false` for an empty slice, this just wires a real caller up to that existing fail-closed behavior). Detects the package manager via a fresh `patch.Scan` immediately before `patch.Apply` (simpler and more reliable than sharing state across the independent 24h scan goroutine). Reports the outcome via a new `patch_apply_result` frame (`completed`/`failed`/`blocked`/`skipped`).
- **[2026-08-08] `capability: agent:update` is now actually checked.** Both the CLI (`sencai-agent update`) and the server-push path (`update_available`, see above) refuse to run without it. `capability: agent:status` was deliberately left unenforced — see `CLAUDE.md`'s whitelist section for the reasoning (gating a purely local, read-only diagnostic CLI command behind a capability that defaults to ungranted on every fresh agent would break basic troubleshooting for zero real security benefit; the capability stays reserved for a genuine future remote-status-report feature, which does not exist today).

### Fixed

- **[2026-08-09] `SENCAI_API_URL`'s basic-auth password reached the pod log through three separate paths — the previous entry's `url.Redacted()` fix only ever covered well-formed URLs.** `SENCAI_API_URL` is operator-supplied and may legitimately carry userinfo (`http://user:password@host`) when the backend sits behind an authenticating proxy, so this is a real credential leak, not a theoretical one. All three paths were reproduced before being changed, each against a URL carrying a marker password.

  **(1) The startup banner.** `cmd/k8sagent/main.go` opened every pod's log, on every restart, with `logger.Printf("starting: … api=%s …", cfg.APIURL)` — the URL verbatim, no redaction at all, the single most-read line this binary emits. **(2) `LoadConfig`'s rejection.** `SENCAI_API_URL %q is not a valid absolute URL` interpolated the raw value, and `main.go` hands that error straight to `log.Fatalf`. **(3) `redactedEndpoint`.** It returned the raw URL whenever `url.Parse` failed (`if err != nil || u.User == nil { return rawURL }`) while its own comment claimed the opposite — precisely inverted, since a URL malformed enough to fail parsing is the one most likely to be malformed *because* a credential was pasted into it.

  Two further bypasses of the same defect surfaced while reproducing (3), both on the paths the fix had to make assertable: `redactedEndpoint` also passed through an **opaque** URL (`svc:pw@host/x` — `url.Parse` succeeds, `u.User` is nil, so a `u.User != nil` test sees nothing to redact), and `Register`/`Heartbeat` wrapped `http.NewRequestWithContext`'s `*url.Error` bare, whose `URL` field is the raw input — so with an unparseable base URL the leak fired *before* `redactedEndpoint` was ever reached. `net/http`'s own `stripPassword` does not help there either: it is a no-op on a URL with no parsed userinfo section.

  New `internal/k8s/redact.go` gives all three call sites one fail-closed `redactURL`: a well-formed URL with no userinfo is returned byte-for-byte (the operator sees what they configured), a well-formed URL with userinfo goes through `url.Redacted()` (username kept, password masked), and anything else — parse failure or opaque — gets a textual scrub that replaces the whole userinfo section with `[redacted]`. The scrub works on the authority only (RFC 3986 terminates userinfo with `@` before the first `/`, `?` or `#`), so an `@` in the path does not cost the operator the hostname, while a password *containing* `@` is still removed in full because the last `@` in the authority wins. No `@` in the authority means no userinfo can exist, so the value is left readable — which keeps `LoadConfig`'s message useful for the ordinary typo. `redactURLError` rewrites a `*url.Error`'s URL field through the same function while preserving the nested cause an operator actually needs.

  The startup line moved into `Config.StartupLogLine` for a specific reason: `main()` is unreachable from a test (it exits at `rest.InClusterConfig` long before it logs anything), so a `Printf` left there could only ever be guarded by a test that re-types the format string and asserts on its own copy. `main.go` now calls the function the test calls. New `TestAPIURLPasswordNeverReachesLog` (in `logleak_test.go`, the file dedicated to captured-log-content assertions) drives all three paths plus a dial failure with three URL shapes — well-formed, opaque, unparseable — asserting on the bytes in the log buffer, per-path for attribution and once over the whole buffer for the actual guarantee. Each subtest also asserts the line it is checking was really emitted, so none of it can pass vacuously. Verified by reverting the fix and re-running: the whole-buffer check and every affected `TestRedactURL` case fail. `redact_test.go` covers `redactURL`/`redactURLError` directly, including the `@`-in-password and `@`-in-path cases.

  Same fix silently improves `/readyz`: `health.go` serves the last heartbeat error in its JSON body, and that error is built from `redactedEndpoint`.

- **[2026-08-09] `internal/k8s`'s backend client followed HTTP redirects, which would have handed this cluster's live credentials to the redirect target.** `Heartbeat` authenticates with a CUSTOM header (`X-K8s-Agent-Token`), and `net/http` strips only `Authorization`/`WWW-Authenticate`/`Cookie`/`Cookie2` when a redirect crosses to another host — every other header is replayed verbatim; a `307`/`308` additionally replays the request body, which on `/register` is the `registrationToken`. Any backend, proxy or hijacked/misconfigured DNS record answering `30x` therefore leaked both secrets to whatever host `Location` named, and the `2xx` at the end of the chain made it look like a healthy heartbeat. Not a hypothetical shape — `dns.hetzner.com` answers with a `301` to a different host. `NewBackendClient` now installs a `CheckRedirect` that refuses every redirect (new exported `ErrRedirectRefused`, named so callers can `errors.Is` it), including over a caller-supplied `*http.Client`, which is shallow-copied first so the caller's own client is never mutated. Verified by removing the guard and re-running the new tests: without it, `Register` through a cross-host `307` *succeeded* against the foreign host and adopted the identity it returned. `TestGoRedirectHeaderStrippingPremise` pins the `net/http` behaviour the reasoning rests on, so a future Go release changing it fails a test instead of silently invalidating a comment.
- **[2026-08-09] A server-supplied error body could write the live connection token into the pod log, once per heartbeat interval, forever.** No code ever logged the token directly (that was already covered by a test), but `Heartbeat`/`Register` embedded the response body verbatim into their error strings and `Run` logs those errors on every failed tick — so any backend, proxy or WAF whose error page quotes the offending request header reflected the credential straight into the log. Both call sites now pass the body through a new `sanitizeErrorBody`, which strips the secret that call sent before truncating the body to 512 bytes (redaction first, so a token past the cut is removed rather than merely hidden; truncation repairs a mid-rune cut so the log line stays valid UTF-8). Today's `sencai-backend` does not reflect either token — checked in `internal/k8sagent/handler.go`, not assumed — but that is the server's property to change, not an invariant a credential holder can lean on. Separately, the `SENCAI_API_URL` this package formats into its own error text is now rendered through `url.Redacted()`, so basic-auth userinfo in that URL no longer lands in the log alongside the `*url.Error` message that `net/http` already redacts itself.
- **[2026-08-09] Corrected a stale comment on a security guardrail in `internal/k8s/agent.go`.** It claimed a failed re-registration is paced by "the outer heartbeat ticker … so this naturally rate-limits to once per `HeartbeatInterval`". That stopped being true when `ReRegistrationCooldown`/`maxReRegistrationAttempts` were added: the attempt counter is incremented and `lastReRegistrationAt` stamped *before* the attempt, so a failure counts against the bound and the next attempt is gated by the cooldown — not by `HeartbeatInterval`, which an operator can set arbitrarily low. The log line said the same wrong thing and now names the cooldown. No behaviour change; the comment was the defect, and a wrong comment on a guardrail is worse than none because the next reader trusts it.
- **[2026-08-08] `AGENT_HTTPS_PROXY`/heartbeat wire-format/`POST /report` documentation corrected — no code change, agent-gateway CLAUDE.md/README.md were describing stale or never-true behavior.** These live in `agent-gateway`, not this repo, but are cross-referenced from here — see that repo's changelog for detail.
- **[2026-08-03] `install.sh` pointed anonymous downloads at a private GitHub repo, and the apt/rpm tip 404s by construction (B2).** `BINARY_URL`/`CHECKSUMS_URL` defaulted to `github.com/sencai/sencai-agent/releases/latest/download/...` — the `sencai-agent` GitHub repo stays private (platform decision), and private-repo release assets are not fetchable without authentication, so every unauthenticated `curl | bash` install was silently guaranteed to fail. Defaults now point at the public GCS mirror `gs://sencai-agent-downloads` (`https://storage.googleapis.com/sencai-agent-downloads/latest/...`), still overridable via the same env vars as before. The apt/dnf/zypper tip previously suggested `signed-by`/`gpg --dearmor` against `github.com/.../releases/.../download/` URLs for a package repository that has never existed — replaced with an honest note that no public apt/yum repository is published yet (signed `.deb`/`.rpm` exist but are attached only to the private repo's GitHub Releases) and that the binary install is the supported path. Added optional cosign key-based verification of the downloaded binary (against the KMS public key mirrored to the bucket as `cosign.pub`) — skipped with a clear log message when `cosign` is not installed; the existing mandatory sha256 checksum check is unchanged and remains the baseline regardless of whether `cosign` is present.
- **[2026-08-03] `AgentVersion` was a hardcoded `const`, so release/Docker builds could never actually stamp a real version into the binary (B18).** `cmd/root.go`'s `AgentVersion` is now a `var` (default `"0.1.0-dev"`, never empty), overridable via `-ldflags -X github.com/sencai/sencai-agent/cmd.AgentVersion=<version>`. `Dockerfile` gained an `AGENT_VERSION` build arg (default `0.1.0-dev`) threaded into `go build -ldflags`. `.github/workflows/release.yml`'s build step was already attempting an `-X main.version=...` override, but `main` has no `version` symbol, so it silently did nothing — fixed to target the real symbol path, and the GHCR image build now passes `--build-arg AGENT_VERSION` too. `sencai-agent --version`/`status`/the startup log all keep printing a non-empty value on builds that skip the ldflags override.
- **[2026-08-03] Release signing switched from cosign keyless (Rekor-public) to key-based GCP KMS signing, and releases now mirror to a public GCS bucket.** `.github/workflows/release.yml` previously used `cosign sign-blob` keyless signing via GitHub OIDC, which publishes the signing repo/workflow identity to the public Rekor transparency log — inappropriate for a private repo. Signing now uses the existing GCP KMS key (`gcpkms://projects/sencaispace/locations/europe-west3/keyRings/sencai-release/cryptoKeys/agent-signing/cryptoKeyVersions/1`, EC_SIGN_P256_SHA256) via `google-github-actions/auth` (Workload Identity Federation, or a service-account-key secret as a fallback — see the workflow file header comment for the exact GitHub secrets an operator must create) and exports `cosign.pub` for downstream verification (no Fulcio cert, since key-based signing doesn't generate one). A new step uploads binaries, `checksums.txt`, `.sig` files, `cosign.pub`, and `install.sh` to `gs://sencai-agent-downloads` under `/<version>/` and `/latest/` — the public mirror `install.sh` and (eventually) the website point at, since the GitHub repo itself stays private. SBOM generation (`anchore/sbom-action`) is unchanged.
- **`nfpm.yaml`/`package.yml` package signing reviewed for consistency — no change needed.** GCP KMS cannot hold an OpenPGP key, so `.deb`/`.rpm` package signing could not honestly move to the KMS key used for binary signing above. `package.yml` already signs packages with a real GPG key (`GPG_PRIVATE_KEY`/`GPG_PASSPHRASE` secrets, detached `.asc`) as a step outside of `nfpm.yaml` itself — `nfpm.yaml` has no signing config of its own and makes no KMS claim, so this was already honest and is left unchanged.
- **[2026-08-03] `README.md`'s deb/rpm/curl installation instructions had the same private-repo problem as B2 above.** Updated to match `install.sh`: the apt/rpm section now notes packages are GPG-signed but attached only to private GitHub Releases (not publicly downloadable) with the binary install as the supported path, and the "Universal (curl)" one-liner now fetches `install.sh` from the public GCS mirror instead of `raw.githubusercontent.com` on the private repo.
- **[2026-08-03] Quarantine's blanket OUTPUT DROP had no exception for the agent-gateway control channel (F6.FLEET.01 B13).** `internal/quarantine.SetQuarantine` previously inserted `iptables -I OUTPUT -j DROP` with no exception at all — once active, the agent's own WSS connection to `agent-gateway` was cut off too, so a `quarantine_release` message could never be delivered and the host stayed isolated permanently until reached out-of-band. `SetQuarantine` now takes the agent's `config.Config.GatewayURL` and always inserts an `ACCEPT` rule for the resolved gateway address *before* the DROP rule (`iptables -I OUTPUT` with no rule number always inserts at chain position 1, so the exception is deliberately inserted *after* DROP is present, landing on top of it — see the function's own doc comment for the full reasoning). The gateway host is resolved to an IP entirely in Go, before any `iptables` invocation, since a DNS lookup is itself outbound traffic the DROP rule would otherwise block; if resolution fails, `SetQuarantine` refuses to isolate the host at all rather than stranding it. Self-heals a host quarantined by a pre-B13 agent binary (DROP present, no exception) by inserting only the missing exception. `ReleaseQuarantine` now removes both rules, reading the exception's exact destination back from the live `iptables -S OUTPUT` listing rather than re-resolving DNS (so a release always matches what was actually inserted, even if the gateway's address has since changed).
- **[2026-08-03] Patch scan, software inventory, and CIS scan results were collected and discarded (F6.FLEET.01 B15).** The three background goroutines in `cmd/start.go` (patch scan every 24h, software inventory every 24h, CIS hardening scan every 24h) logged their results locally and never sent them anywhere — each had a `// TODO: report ... when capability is granted` in place of an actual send. `internal/ws.Client` gained three capability-gated methods (`SendPatchScanResult`/`SendInventoryResult`/`SendCISScanResult`) that write `patch_scan_result`/`inventory_result`/`cis_scan_result` frames over the agent's existing WS connection to agent-gateway — the same transport `exec_result`/`runbook_result` already use, no second channel. The local scan always runs regardless of capability grant; only the send is gated (`patch_management:scan`/`inventory:scan`/`cis:scan`, deny-by-default via `internal/whitelist`) — an agent without the grant scans locally but never uploads anything. New capability `cis:scan` added to the whitelist (no existing capability covered CIS reporting). `internal/cis.ScanResult`/`Finding` gained `json` tags (previously unset, so this JSON payload would have serialized with capitalized Go field names inconsistent with every other wire message in this codebase).

- **[2026-07-11] Client-cert load failure silently downgraded the WS connection to unauthenticated (SEC-194).** `internal/ws/client.go` `buildTLSConfig()` previously logged a `WARNING failed to load client cert/key ... proceeding without mTLS` and continued building a TLS config with no `Certificates` set whenever `tls.LoadX509KeyPair(c.cfg.CertPath, c.cfg.KeyPath)` failed (missing/corrupted cert or key file, e.g. after a botched enrollment or a permissions mistake on `/etc/sencai-agent/certs/`) — the agent would then happily connect to `agent-gateway` without presenting a client certificate at all, silently dropping mTLS client authentication on the root command channel. Now, a cert/key load failure returns an error immediately and no TLS config is built at all (fail-closed, consistent with the existing CA-load fail-closed behavior from SEC-193) — the connection attempt fails loudly instead of downgrading to an unauthenticated channel.
- **[2026-07-11] Runbook subprocess execution had no timeout and could hang the WS client forever.** `internal/runbook/executor.go`'s `Execute()` and its four action handlers (`execRestartService`, `execClearDiskSpace`, `execKillProcess`, `execApprovedScript`) invoked `exec.Command(...).CombinedOutput()` with no deadline — a hung `systemctl restart` on a unit with a blocking `ExecStop`, a `find` walking a stuck network mount, or a `run_approved_script` script that itself hangs, would block the goroutine spawned for the `execute_runbook` server-push message indefinitely, with no way to recover short of restarting the agent. `Execute` now takes a `context.Context` (threaded through from the WS session context in `internal/ws/client.go` `handleExecuteRunbook`, so a dropped connection also cancels in-flight actions) and wraps each subprocess invocation in a fresh `context.WithTimeout(ctx, actionTimeout)` (`actionTimeout = 5 * time.Minute`) via `exec.CommandContext`, guaranteeing every action either completes or is killed within 5 minutes.
- **CLAUDE.md code-structure map reconciled with shipped packages.** The "Struktura kódu" tree was missing `internal/cis`, `internal/logshipper`, `internal/runbook`, `.github/workflows/package.yml`, `nfpm.yaml`, and `scripts/`; the capability whitelist listing was missing `runbook:execute`; the `config.yaml` example was missing the log-shipping fields (`log_shipping_enabled`, `loki_url`, `log_file_patterns`, `org_id`).
- **Enroll bootstrap no longer blindly trusts the gateway TLS certificate.** `cmd/enroll.go`'s TOFU (trust-on-first-use) HTTP client previously set `InsecureSkipVerify: true` unconditionally on every `sencai-agent enroll` invocation, with no gate — an on-path attacker during the enrollment window could impersonate `agent-gateway`, steal the one-time enrollment token, and/or return a malicious `ca_cert` that the agent would then trust for its entire lifetime (`internal/ws/client.go` `RootCAs`). `enroll` now requires either `--gateway-fingerprint <sha256>` (pins the connection to an expected certificate fingerprint via `VerifyPeerCertificate`, obtained out-of-band alongside the enrollment token — preferred) or an explicit `--insecure-tofu` opt-in (prints a loud stderr warning); without one of the two, `enroll` refuses to run. Successful enrollment now also prints the observed gateway certificate fingerprint for post-hoc audit. `install.sh` gained a matching optional `SENCAI_GATEWAY_FINGERPRINT` env var, falling back to `--insecure-tofu` with a warning when unset.

### Added

- **[2026-08-03] Container/Docker BOM collection and operator-defined custom probes (Modul B, agent-side collection).** `internal/inventory.Collect` (called from `cmd/start.go`'s existing 24h inventory goroutine) now also collects a Docker Engine BOM and, if this host runs one, a kubelet node version:
  - New `internal/inventory/docker.go`: `CollectDocker(ctx, socketPath)` talks to the Docker Engine API directly over its Unix socket (`GET /version`, `GET /containers/json?all=true`) via a custom `http.Client` `DialContext` — never shells out to the `docker` CLI, which the host may not even have installed. Returns `(nil, nil)` — not an error — when the socket is missing or unreachable (a host with no Docker is a normal, expected state), but a genuine error once the daemon has already answered `/version` and a later call still fails, so a live-but-misbehaving daemon isn't silently swallowed into "no Docker" either. `ScanResult.Docker` being `nil` vs. a non-nil `*DockerInfo{Containers: []}` is therefore meaningfully different on the wire — "Docker isn't here" is never indistinguishable from "Docker is here with zero containers" (the same class of bug flagged in today's CIS-scanner fix, `internal/cis/scanner.go`'s hardening-score guard).
  - New `internal/inventory/kubernetes.go`: `CollectKubernetesNodeVersion(ctx)` detects whether this host runs a `kubelet` node agent (fixed candidate paths / `/etc/kubernetes` marker / `PATH` lookup) and, if so, invokes it with a single fixed `--version` argument via `exec.CommandContext` — never a shell. Empty string with no error on a non-K8s host (the common case).
  - `internal/config.Config` gained `DockerSocketPath` (defaults to `/var/run/docker.sock` on `Load`) and `Probes []probe.ProbeDefinition` (see below), both persisted the same way `Capabilities` already is.
  - New package `internal/probe`: hardcoded, compile-time-fixed `AllowedBinaries`/`AllowedCatPaths` allowlists (`docker`, `kubectl`, `systemctl`, `journalctl`, `cat` restricted to `/etc/os-release`, `dpkg-query`, `rpm`) and `Execute(ctx, def)`, which re-validates against that allowlist, enforces a per-probe (by ID) rate limit of 6 runs/hour (in-memory, mirrors `internal/runbook`'s pattern), runs `def.Binary` as argv via `exec.CommandContext` (never a shell), and caps combined stdout+stderr at 64 KiB with `Truncated: true` when the real output was longer. A probe definition is *never* free-form remote exec: unlike the existing `exec` capability (documented as intentionally coarse-grained "root remote exec" with no secondary whitelist), a probe can only ever invoke a binary from this fixed set — widening it requires a new agent release, not a server-side/runtime change.
  - `internal/ws/client.go` gained a `probes_update` server-push case (mirrors `capabilities_update`): each incoming `ProbeDefinition` is re-validated against `internal/probe.AllowedBinaries` before being written to `cfg.Probes` — a definition with a disallowed binary is dropped and logged as a warning, the rest of the batch is still applied (fail-closed, same discipline as capability filtering). New `RunDueProbes(ctx)`, called from a new goroutine in `cmd/start.go` on a 1-minute ticker, executes any probe whose own `interval_minutes` has elapsed and reports each result as a new `probe_result` WS frame — gated by the new `probe` capability (`internal/whitelist`). Unlike patch/inventory/CIS scan reporting (where the local scan always runs and only the *upload* is capability-gated), a probe's *execution* itself is gated: without the `probe` capability grant, `RunDueProbes` never calls `probe.Execute` at all, regardless of how many probes are configured.
  - Backend/gateway routes to receive `inventory_report`'s new BOM fields and `probe_result` do not exist yet — this change is agent-side collection and reporting only (`agent-gateway`/`sencai-backend` are out of scope for this change).

- **`exec` and `quarantine`/`quarantine_release` server-push handling (F2.FLEET.07/F2.FLEET.08).** `internal/ws/client.go`'s `readLoop` previously had no `case` for these three message types at all — agent-gateway's `POST /dispatch-exec` already dispatched a `{"type":"exec","command":...,"result_id":...,"timeout_seconds":...}` frame, but the agent silently logged "ignoring unknown message type" and dropped it. `handleExec` now checks the agent's locally-persisted `exec` capability (added to `internal/whitelist/whitelist.go`, defense in depth alongside agent-gateway's own SEC-193 capability gate), runs the command as argv (`exec.CommandContext`, never a shell — split on whitespace, no shell metacharacter interpretation possible), bounds it to a 30s default / 15min hard-capped timeout, and replies with an `exec_result` frame (`exit_code`/`stdout`/`stderr`/`duration_ms`/`status` — `completed`/`failed`/`blocked`) matching agent-gateway's `execResultMessage` exactly. New package `internal/quarantine` reimplements agent-gateway's dead `internal/quarantine` iptables mechanism (OUTPUT DROP + per-agent comment tag) on the correct host — the agent's own, not the gateway's (agent-gateway's copy would only ever isolate the gateway process's own host, see its SEC-168 comment) — Linux-only, idempotent in both directions (checks the live `iptables -S OUTPUT` chain before inserting/deleting, so a duplicate quarantine or a repeated/racing release is always a safe no-op instead of a duplicate rule or a spurious failure), and never treats a missing binary or a permission error as success. Gated by two independent capabilities, `quarantine:isolate` and `quarantine:release`, so a grant of one does not implicitly authorize the other. **Known limitation, out of scope for this repo:** agent-gateway's own `/bulk-action` whitelist does not include `quarantine`/`quarantine_release` as valid actions yet, and `sencai-backend`'s `quarantine-event` handlers are deliberately not wired to dispatch anything to agent-gateway at all (WAVE-21 safety decision — see `sencai-backend/internal/quarantineevent/types.go`) — this change closes only the agent-side link in that chain; end-to-end quarantine still requires those other repos' work, done with the same non-prod/dry-run safeguard that decision calls for.

- **Renovate + `govulncheck` (F4.SECOPS.03).** New `renovate.json` (`gomod` + `docker` managers enabled) — this Go module was previously relying purely on manual/agent-driven dependency updates. `.github/workflows/ci.yml` gains a `govulncheck` step (pinned to `v1.1.4` — the last release still compatible with the repo's pinned Go 1.22 toolchain; `@latest` now requires Go >= 1.25), `continue-on-error: true` for now.

- **Register `agent-update-policy` in Strapi on release (F4.SECOPS.01).** `.github/workflows/release.yml` now POSTs a new `agent-update-policy` record (version, binary URL, SHA-256 checksum, staged rollout percentages) to Strapi after building and pushing the release image, using `STRAPI_URL`/`STRAPI_API_TOKEN` repo secrets. Skips silently (does not fail the release) if either secret is unset. Ports the one step from the now-retired, never-runnable monorepo-root `.github/workflows/sign-agent-release.yml` (root of the monorepo is not a git repository) that had no existing equivalent in this repo's own pipeline.

- **Lynis CIS hardening scan with daily goroutine (F2.AGT.06 + F2.S.02).** New package `internal/cis` with `Run()` (checks Lynis availability via `exec.LookPath`, invokes `lynis audit system --quiet --no-log --no-colors --cronjob`, parses hardening score, test count, warnings, and suggestions from stdout) and `parseLynisOutput()` / `parseFindings()` helpers. `ScanResult` carries `HardeningScore` (0–100), `TotalTests`, `WarningCount`, `SuggestionCount`, and slices of `Finding{ID, Message}`. The `start` command launches a fourth background goroutine that exits early when Lynis is not installed, waits 15 minutes after startup (giving patch+inventory scans a head start), then runs a CIS scan every 24 hours.

- **Log shipping to Loki with PII redaction (F2.AGT.03).** New package `internal/logshipper` with `CollectJournal()` (reads from systemd journald via `journalctl --output=short-iso`), `CollectFiles()` (reads log files matching glob patterns, skipping files unchanged since the last run), `RedactPII()` (five regex patterns covering email addresses, IPv4, MAC addresses, credential key-value pairs, and 16-digit card numbers), and `PushToLoki()` (Loki HTTP push API with `X-Scope-OrgID` multi-tenant header and 10-second client timeout). `RunShipper()` drives the 5-minute ticker loop and returns immediately when `LokiURL` is empty. `cmd/start.go` launches the shipper goroutine after the inventory goroutine. New config fields in `internal/config/config.go`: `log_shipping_enabled`, `loki_url`, `log_file_patterns` (defaults to `/var/log/syslog`, `/var/log/messages`, `/var/log/*.log`), `org_id`.

- **Alert-triggered runbook executor (F2.AGT.07).** New package `internal/runbook` with `Execute(action, dryRun)` function gated by a deny-by-default `AllowedActions` whitelist (`restart_service`, `clear_disk_space`, `kill_process`, `run_approved_script`). Per-action rate limiter caps executions at 5 per hour (in-memory, resets on restart). `run_approved_script` is restricted to scripts under `/etc/sencai-agent/scripts/`. The WS client (`internal/ws`) handles the new `execute_runbook` server-push message type: decodes actions from the enriched `serverMsg` struct, dispatches to `runbook.Execute` in a goroutine so the read-loop is never blocked, and sends a `runbook_result` reply with per-action outcomes and overall success flag. Capability `runbook:execute` added to `internal/whitelist/whitelist.go`.

- **deb/rpm packaging with GPG signing (F2.FLEET.02).** New `nfpm.yaml` drives nfpm v2 to produce `.deb` and `.rpm` packages for linux/amd64 and linux/arm64. New `scripts/postinstall.sh` runs `systemctl daemon-reload && systemctl enable sencai-agent` on package install; `scripts/preremove.sh` stops and disables the service before removal. New GitHub Actions workflow `.github/workflows/package.yml` cross-compiles the binary via `golang:1.22-alpine` in Docker, calls nfpm to build both package formats, and on tag pushes imports a GPG private key (`GPG_PRIVATE_KEY` / `GPG_PASSPHRASE` repo secrets) to produce detached `.asc` signatures, then attaches all artifacts to the GitHub Release. Non-tag (`workflow_dispatch`) builds upload packages as workflow artifacts. `install.sh` now hints at the deb/rpm install path when `apt-get` is detected before falling through to the binary installer. `README.md` has a new Installation section covering deb, rpm, and universal curl methods.

- **Supply-chain security (F2.FLEET.01).** GitHub Actions release workflow (`.github/workflows/release.yml`) cross-compiles linux/amd64 and linux/arm64 binaries, signs each artifact and the `checksums.txt` manifest with `cosign sign-blob` (keyless OIDC), generates `sbom.spdx.json` via `anchore/sbom-action`, publishes a GitHub Release, and pushes the Docker image to GHCR. PR build workflow (`.github/workflows/ci.yml`) runs `go build`, `go vet`, and `go test` on every push to `main`/`dev` and on pull requests. New package `internal/update` with `VerifyChecksum` (SHA-256 validation), `AtomicReplace` (atomic binary swap with `.bak` backup), `Rollback`, and `RingAssignment` (10/50/100% staged rollout by first byte of `agent_id`). New `sencai-agent update` subcommand uses ring assignment and `Updater.CheckAndApply`. New package `internal/whitelist` with deny-by-default `AllowedCommands` map; `ws/client.go` `handleCapabilitiesUpdate` now validates every server-pushed capability through `whitelist.CheckCapability` before persisting — rejected capabilities are logged and discarded.

- **Software inventory collection with EOL detection (F2.AGT.05).** New package `internal/inventory` with `Collect()` (tries `dpkg-query` then `rpm -qa`, returns `ScanResult` with `[]Package{Name, Version, Source}`) and `CheckEOL()` (queries `endoflife.date/api` for known product slugs mapped via `EOLMap`, returns `[]EOLFinding{Package, EOLInfo{EOL, EOLDate, DaysUntil, LTS, Latest}, Urgency}` with urgency levels critical/warning/info). The `start` command launches a background goroutine that waits 10 minutes after startup, then collects inventory and runs EOL checks every 24 hours. Build verified with `golang:1.22-alpine`.

- **Patch management — scan goroutine (F2.AGT.04).** New package `internal/patch` with `Scan()` (detects apt/dnf/zypper, runs the appropriate list-updates command, returns `ScanResult` with package list and severity hints) and `Apply()` (installs all updates; requires `patch_management:apply` capability check before calling). `InMaintenanceWindow()` in `internal/patch/window.go` parses simplified cron expressions (hour + weekday fields) to support scheduled patching windows. The `start` command launches a background goroutine that waits 5 minutes after startup, then scans every 24 hours and logs the result.

- **Prometheus PushGateway integration (F2.AGT.02).** New package `internal/pushgateway` with `Client` type that pushes three gauges (`sencai_agent_cpu_percent`, `sencai_agent_memory_used_bytes`, `sencai_agent_disk_used_bytes`) to a Prometheus Pushgateway on every heartbeat. Integration is opt-in via env `SENCAI_PUSHGATEWAY_URL` — when unset, the agent works exactly as before. Push is dispatched in a background goroutine (`go c.pgClient.Push(sample)`) so network latency to the gateway never delays the WebSocket heartbeat. New dependency: `github.com/prometheus/client_golang v1.20.5`.

---

## [0.1.0] — 2026-06-20

### Added

- Initial release: `enroll`, `start`, `status` CLI commands (F2.AGT.01).
- WebSocket heartbeat loop with exponential reconnect backoff.
- mTLS klientský certifikát vydaný agent-gateway při enrollmentu.
- Hostitelská telemetrie: CPU %, paměť (bytes), disk (bytes), uptime přes `gopsutil/v3`.
- Revoke server-push: smaže lokální stav a (best-effort) zastaví systemd službu.
- Capabilities update server-push: perzistuje aktualizovanou sadu schopností do config YAML.
- Systemd unit `sencai-agent.service` a installer skript `install.sh`.
