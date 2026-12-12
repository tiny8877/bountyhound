#!/usr/bin/env bash
# BountyHound container entrypoint. Also installed as `bh` on PATH.
set -euo pipefail

APP=/opt/bountyhound
WORK=${WORK:-/work}

banner() {
  echo ""
  echo "  ####  BountyHound  ####  authorized targets ONLY"
  echo "  recon -> active scan -> logic agent, all in one container"
  echo ""
}

seed_examples() {
  # On first run, drop editable config templates into the mounted volume.
  mkdir -p "$WORK"
  for f in scope.example.json identities.example.json requests.example.jsonl; do
    [ -f "$WORK/$f" ] || cp "$APP/$f" "$WORK/$f" 2>/dev/null || true
  done
}

readiness() {
  echo "  Tool readiness:"
  for t in subfinder dnsx httpx naabu katana nuclei gau ffuf dalfox \
           interactsh-client sqlmap python3; do
    if command -v "$t" >/dev/null 2>&1; then
      v=$("$t" -version 2>/dev/null | head -n1 || true)
      printf "    [ok]   %-18s %s\n" "$t" "$v"
    else
      printf "    [MISS] %-18s\n" "$t"
    fi
  done
  echo ""
  n=$(nuclei -templates-version 2>/dev/null | head -n1 || echo "unknown")
  echo "  nuclei templates: $n"
  [ -n "${ANTHROPIC_API_KEY:-}" ] && echo "  LLM brain: API key present (--llm enabled)" \
                                  || echo "  LLM brain: no ANTHROPIC_API_KEY (deterministic only)"
  echo ""
}

usage() {
  cat <<'EOF'
  Usage (inside container, or:  docker compose run --rm bountyhound <cmd>)

    bh check                 Show tool readiness + template/LLM status
    bh update                Refresh nuclei templates
    bh recon  [args]         Run recon + active scan  (python bountyhound.py)
    bh agent  [args]         Run logic-bug agent      (python agent.py)
    bh web                   Start the dashboard on 127.0.0.1:8080
    bh shell                 Drop into a bash shell

  Typical flow (configs live in the mounted ./work dir on your host):

    1) edit  work/scope.json          (copy from scope.example.json)
    2) bh recon -s scope.json -n run1 --active --rate 20
    3) edit  work/identities.json + work/requests.jsonl
    4) bh agent -s scope.json -i identities.json -r requests.jsonl --llm

  All output is written under ./work/runs/ on your host (persisted via volume).
  You are responsible for written authorization for every in-scope host.
EOF
}

banner
seed_examples

cmd="${1:-help}"; shift || true
case "$cmd" in
  check)   readiness ;;
  update)  exec nuclei -update-templates ;;
  recon)   exec python3 "$APP/bountyhound.py" "$@" ;;
  agent)   exec python3 "$APP/agent.py" "$@" ;;
  web)     exec node "$APP/web/server.js" ;;
  shell|bash) exec /bin/bash ;;
  help|--help|-h|"") usage ;;
  *) echo "  unknown command: $cmd"; echo; usage; exit 1 ;;
esac
