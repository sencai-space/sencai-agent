FROM golang:1.27-alpine AS builder
WORKDIR /app
# Version injected into the binary via -ldflags -X (see cmd/root.go —
# AgentVersion is a `var`, not a `const`, specifically for this override).
# Sensible default if the image is built without --build-arg AGENT_VERSION
# (never an empty string).
ARG AGENT_VERSION=0.1.0-dev
# Unix time after which an agent in command_signing "auto" behaves like "required" (internal/fleetsig.autoSunsetUnixStr). release.yml passes
# build date + 30 days, the same value it stamps into the release binaries; 0 = no sunset, the right default for a local build.
ARG AUTO_SUNSET=0
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w -X github.com/sencai/sencai-agent/cmd.AgentVersion=${AGENT_VERSION} -X github.com/sencai/sencai-agent/internal/fleetsig.autoSunsetUnixStr=${AUTO_SUNSET}" -o /sencai-agent .

FROM scratch

# Tells GHCR which repository this package belongs to. A package linked to a repository
# can be written with that repository's GITHUB_TOKEN (release.yml and ci.yml both push
# this image with it); an unlinked package needs "Manage Actions access" set by hand.
LABEL org.opencontainers.image.source="https://github.com/sencai-space/sencai-agent"

# CA certificate bundle. NOT optional, and the reason is measured rather than
# theoretical: a `FROM scratch` image contains exactly the files copied into
# it, so a Go binary doing HTTPS finds no root store and every TLS handshake
# fails with `x509: certificate signed by unknown authority` — regardless of
# how ordinary and publicly-valid the server's certificate is.
#
# Found 2026-09-11 by deploying this image for real: the k8s-agent manifest's
# own documented default (`SENCAI_API_URL: "https://app.sencai.space"`) could
# never have registered. The agent retried forever with a message that reads
# like a server-side certificate problem, which is the worst part — it sends
# whoever installs it to look at the wrong machine.
#
# In-cluster Kubernetes API calls were unaffected and therefore hid this:
# client-go reads the ServiceAccount CA from its own mounted path and never
# consults the system store.
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=builder /sencai-agent /sencai-agent
ENTRYPOINT ["/sencai-agent"]
