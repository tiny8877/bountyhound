# syntax=docker/dockerfile:1
# ---------------------------------------------------------------------------
# BountyHound - all-in-one authorized recon + active scan + logic-agent image
# Multi-stage: build Go tools in a builder, ship a slim runtime.
# ---------------------------------------------------------------------------

# ---------- Stage 1: build the Go toolchain binaries -----------------------
FROM golang:1.23-bookworm AS gobuild

# naabu needs libpcap to build (SYN scan); build-essential for cgo
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap-dev build-essential git ca-certificates && \
    rm -rf /var/lib/apt/lists/*

ENV GOBIN=/out GOFLAGS=-trimpath CGO_ENABLED=1
RUN mkdir -p /out

# ProjectDiscovery stack + friends. Pinned to @latest; pin to a release tag
# in production for reproducible builds.
RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest && \
    go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest && \
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest && \
    go install -v github.com/projectdiscovery/katana/cmd/katana@latest && \
    go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && \
    go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest && \
    go install -v github.com/lc/gau/v2/cmd/gau@latest && \
    go install -v github.com/ffuf/ffuf/v2@latest && \
    go install -v github.com/hahwul/dalfox/v2@latest

# ---------- Stage 2: runtime ----------------------------------------------
FROM python:3.12-slim-bookworm AS runtime

LABEL org.opencontainers.image.title="BountyHound" \
      org.opencontainers.image.description="Authorized recon + active scan + LLM logic agent"

# Runtime deps: libpcap for naabu, git for nuclei template updates, sqlmap,
# tini for clean signal handling, ca-certs, curl for healthcheck/debug.
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap0.8 git ca-certificates curl tini sqlmap \
    && rm -rf /var/lib/apt/lists/*

# Python deps (anthropic optional - only needed for the LLM brain)
RUN pip install --no-cache-dir anthropic

# Go binaries from the builder
COPY --from=gobuild /out/ /usr/local/bin/

# App code
WORKDIR /opt/bountyhound
COPY bountyhound.py agent.py entrypoint.sh ./
COPY scope.example.json identities.example.json requests.example.jsonl ./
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
