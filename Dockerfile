FROM golang:1.22-alpine AS builder
WORKDIR /app
# Verze injektovaná do binárky přes -ldflags -X (viz cmd/root.go — AgentVersion
# je `var`, ne `const`, právě kvůli tomuto override). Sensible default, pokud
# se image staví bez --build-arg AGENT_VERSION (nikdy prázdný string).
ARG AGENT_VERSION=0.1.0-dev
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w -X github.com/sencai/sencai-agent/cmd.AgentVersion=${AGENT_VERSION}" -o /sencai-agent .

FROM scratch
COPY --from=builder /sencai-agent /sencai-agent
ENTRYPOINT ["/sencai-agent"]
