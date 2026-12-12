# syntax=docker/dockerfile:1
# ---------------------------------------------------------------------------
# BountyHound - all-in-one authorized recon + active scan + logic-agent image
# Multi-stage: build Go tools in a builder, ship a slim runtime.
# ---------------------------------------------------------------------------

# ---------- Stage 1: build the Go toolchain binaries -----------------------
# golang:1-bookworm = newest Go 1.x, so tools that require a recent Go build.
FROM golang:1-bookworm AS gobuild

# naabu needs libpcap to build (SYN scan); build-essential for cgo
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap-dev build-essential git ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# GOTOOLCHAIN=auto lets go auto-fetch a newer toolchain if a module's go.mod
# demands one. Each tool is its own layer so a failure names the culprit and
# successful tools stay cached on rebuild.
ENV GOBIN=/out GOFLAGS=-trimpath GOTOOLCHAIN=auto
RUN mkdir -p /out

RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
RUN go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
RUN go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
RUN CGO_ENABLED=1 go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
RUN go install -v github.com/projectdiscovery/katana/cmd/katana@latest
RUN go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
RUN go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest
RUN go install -v github.com/lc/gau/v2/cmd/gau@latest
RUN go install -v github.com/ffuf/ffuf/v2@latest
RUN go install -v github.com/hahwul/dalfox/v2@latest

# ---------- Stage 2: runtime ----------------------------------------------
FROM python:3.12-slim-bookworm AS runtime

LABEL org.opencontainers.image.title="BountyHound" \
      org.opencontainers.image.description="Authorized recon + active scan + LLM logic agent"

# Runtime deps: libpcap for naabu, git for nuclei template updates, sqlmap,
# tini for clean signal handling, ca-certs, curl, nodejs for the dashboard
# (zero-dep server - no npm needed).
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap0.8 git ca-certificates curl tini sqlmap nodejs \
    && rm -rf /var/lib/apt/lists/*

# Python deps (anthropic optional - only needed for the LLM brain)
RUN pip install --no-cache-dir anthropic

# Go binaries from the builder
COPY --from=gobuild /out/ /usr/local/bin/

# App code
WORKDIR /opt/bountyhound
COPY bountyhound.py agent.py entrypoint.sh ./
COPY scope.example.json identities.example.json requests.example.jsonl ./
COPY web/ ./web/
RUN chmod +x entrypoint.sh bountyhound.py agent.py && \
    ln -s /opt/bountyhound/entrypoint.sh /usr/local/bin/bh

# Pre-pull nuclei templates so the image is "ready to use".
# (Refresh anytime with:  bh update)
# Runs as root; HOME=/root, which matches the runtime user so the tool's
# nuclei calls find these templates. Runs as root because naabu SYN scans
# need raw sockets - fine for a single-tenant pentest box on your own VM.
RUN nuclei -update-templates || true

RUN mkdir -p /work
WORKDIR /work

ENTRYPOINT ["/usr/bin/tini", "--", "/opt/bountyhound/entrypoint.sh"]
CMD ["help"]
