# Example gate checks for an Openplatform-like stack

Sample `script` checks for the post-fix gate of a controlled fix (`check_type: script`). They check a single-node
stack of MongoDB (replica set), Kafka, Keycloak and Traefik, run either in k3s (namespace `openplatform`) or in
Docker Compose (`/root/compose.yaml`). They were written and run for the LS-13 reference environment and are
**examples**: names, namespace, credentials and paths are those of that environment, change them for a real one.

| Script | Passes when |
|---|---|
| `op-mongodb-primary.sh` | this node's member of replica set `rs0` is `PRIMARY` |
| `op-kafka.sh` | the broker answers: a topic can be created and deleted |
| `op-keycloak-login.sh` | a password grant of the master realm admin returns an access token |
| `op-smoke.sh` | a MongoDB write and read works and Keycloak serves the realm |
| `op-forced-fail.sh` | never (exit 1): used to rehearse that a failed check stops the rollout |

## Install

Copy all `*.sh` files to `/etc/sencai-agent/scripts/` on the host, owned by root, mode 0755 (the agent refuses a script
that is not root-owned, is writable by others, is hard-linked or sits under a directory that is not root-only).
Then create one `script` gate per file, `phase: post`, `host_scope: each_host`, with
`config: {"script": "/etc/sencai-agent/scripts/<file>"}`, and press "Test now" before using the gate in a plan.

## Trap: PATH

The agent runs a gate script with `PATH=/usr/sbin:/usr/bin:/sbin:/bin` and nothing else (`internal/gatecheck`,
`safePath`). `k3s` (and its `kubectl`) normally live in `/usr/local/bin`, so a script that calls `k3s kubectl` fails with
"command not found" (the gate result then shows the reason `command_not_found` and exit code 127; before agent v0.3.11 it showed only `failed`). `op-common.sh` appends `/usr/local/bin` to its own `PATH`; any
script of yours that needs a binary outside the four default directories must do the same or use an absolute path.
Test a script the way the agent runs it: `env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin /etc/sencai-agent/scripts/<file>`.
