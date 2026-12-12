# BountyHound

End-to-end recon + known-vuln scanning orchestrator for **authorized** bug
bounty / pentest targets. It chains the ProjectDiscovery stack, enforces
scope, rate-limits, and produces one report with a prioritized
**manual-verify queue**.

## What it actually finds vs what it can't

With `--active`, it DOES auto-detect a class of real bugs by throwing
payloads: **reflected/DOM XSS (dalfox), SQLi & SSTI & LFI (nuclei -dast),
open redirect (built-in canary check), SSRF (OOB)**, plus known
CVEs/misconfigs/takeovers/exposed secrets (nuclei passive). These are
confirmed-by-tool but still need a manual repro before you submit.

It CANNOT auto-find IDOR/BOLA, auth bypass, privilege escalation, business
logic, or chained bugs — these need app context no scanner has. For those,
the tool hands you a scoped, parameterized URL list grouped by *likely bug
class* so you go straight to manual testing. Any tool claiming to fully
auto-find these is overselling recon.

## Pipeline
```
scope.json
   └─ subfinder        passive subdomain enum (seeds = in_scope roots)
       └─ [scope filter]   drop anything out of scope
           └─ httpx        live hosts + title + tech + status
               ├─ naabu    (optional) top-1000 port scan
               ├─ gau      historical URLs from wayback/otx/etc
               ├─ katana   active crawl (depth 2)
               │   └─ [scope filter] again
               ├─ nuclei   known vulns/misconfigs (low→critical)
               ├─ [--active] ACTIVE DETECTION on parameterized URLs:
               │     ├─ nuclei -dast   XSS/SQLi/SSTI/LFI fuzzing
               │     ├─ dalfox         reflected/DOM XSS
               │     ├─ open-redirect  built-in canary confirmation
               │     └─ [--sqlmap]     error/boolean SQLi (slow)
               └─ heuristics  flag IDOR/SSRF/redirect/LFI/SQLi candidates
                   └─ REPORT.md + state.json + raw artifacts
```

## Docker (recommended — all tools + prereqs baked in)

One image bundles the whole pipeline (ProjectDiscovery stack, dalfox, sqlmap,
interactsh, nuclei templates, Python + the agent). Build once on your cloud
VM, then run.

```bash
# on a fresh cloud VM with Docker + compose plugin installed:
git clone <your-repo> bountyhound && cd bountyhound   # or scp the folder up
export ANTHROPIC_API_KEY=sk-ant-...        # optional, for the agent --llm brain

docker compose build                        # ~5-10 min first time (compiles Go tools)
docker compose run --rm bountyhound check   # confirm every tool is ready

# edit your configs (they were auto-seeded into ./work on first run):
#   work/scope.json  work/identities.json  work/requests.jsonl

# recon + active bug detection:
docker compose run --rm bountyhound recon -s scope.json -n run1 --active --rate 20

# logic agent (IDOR / access-control / LLM brain):
docker compose run --rm bountyhound agent -s scope.json -i identities.json -r requests.jsonl --llm

# interactive shell inside the box:
docker compose run --rm bountyhound shell
```

Everything you edit and every result lives in `./work/` on the host (mounted
volume), so output survives container restarts and image rebuilds. Refresh
nuclei templates anytime with `docker compose run --rm bountyhound update`.

Notes:
- The container runs as root so naabu SYN scans get raw sockets
  (`cap_add: NET_RAW/NET_ADMIN` in compose). It's a single-tenant pentest box.
- Pin the Go tools to release tags in the Dockerfile for reproducible builds
  before you rely on this in production.

## Install (bare metal, without Docker)
```bash
# Go tools (you likely have most on Kali):
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest
go install -v github.com/projectdiscovery/katana/cmd/katana@latest
go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install -v github.com/lc/gau/v2/cmd/gau@latest
nuclei -update-templates
# BountyHound itself needs only Python 3.8+ (stdlib only).
```

## Use
```bash
cp scope.example.json scope.json   # edit with the program's real scope

# recon + known-vuln scan only (passive-ish):
python3 bountyhound.py -s scope.json -n acme_run --rate 30

# recon + ACTIVE bug detection (XSS/SQLi/redirect/SSRF payloads):
python3 bountyhound.py -s scope.json -n acme_run --active --rate 20

# add port scan, sqlmap, limit nuclei severity:
python3 bountyhound.py -s scope.json --active --sqlmap --ports --severity high,critical
```
Output lands in `runs/<name>/` — start with `REPORT.md`.

## Design choices that keep you out of trouble
- **Scope is enforced at every stage.** Out-of-scope hosts are dropped and
  logged, never probed. Programs ban out-of-scope testing — this protects
  your reputation and payouts.
- **Authorization prompt** on every run (skip with `--yes` in your own cron).
- **Rate limited** (`--rate`, default 50 rps) so you don't hammer prod.
- **Passive-first**: subfinder + gau need no packets to the target.

## Honest limits
- No auth-flow testing, no stateful logic, no exploitation. By design.
- nuclei findings are *candidates* — always confirm manually before you
  submit, or you'll get duped reports and a bad reputation.
- Add your own `gf` patterns / custom nuclei templates to sharpen the
  verify queue over time. That private template set is your real edge.

## Roadmap ideas (ask if you want these built)
- Diffing runs over time (new subdomain/endpoint alerts → Telegram/Slack).
- Feed the verify-queue into VulSight for the source-code side.
- Per-program config profiles + resume/checkpoint.
- Nuclei + custom-template auto-update before each run.
