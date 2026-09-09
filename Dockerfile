FROM golang:1.22-alpine AS builder
WORKDIR /app
# Version injected into the binary via -ldflags -X (see cmd/root.go —
# AgentVersion is a `var`, not a `const`, specifically for this override).
# Sensible default if the image is built without --build-arg AGENT_VERSION
# (never an empty string).
ARG AGENT_VERSION=0.1.0-dev
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w -X github.com/sencai/sencai-agent/cmd.AgentVersion=${AGENT_VERSION}" -o /sencai-agent .

FROM scratch
COPY --from=builder /sencai-agent /sencai-agent
ENTRYPOINT ["/sencai-agent"]
