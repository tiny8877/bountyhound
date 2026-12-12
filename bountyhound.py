#!/usr/bin/env python3
"""
BountyHound - End-to-end recon & known-vuln scanning orchestrator for
AUTHORIZED bug bounty / pentest targets only.

It does NOT invent magic exploits. It chains the tools you already use
(ProjectDiscovery stack + friends), enforces scope, rate-limits itself,
and produces one consolidated report with a prioritized "verify manually"
queue. The real bugs (IDOR, auth bypass, logic) are still your job - this
just kills the boring 80% so you spend time on the 20% that pays.

Author scaffold for Kishan. Use only on programs/targets you are
explicitly authorized to test.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# Tool registry: what each stage needs. Install hints are printed if missing.
# ---------------------------------------------------------------------------
TOOLS = {
    "subfinder": "go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest",
    "dnsx":      "go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest",
    "httpx":     "go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest",
    "naabu":     "go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest",
    "katana":    "go install -v github.com/projectdiscovery/katana/cmd/katana@latest",
    "nuclei":    "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
    "gau":       "go install -v github.com/lc/gau/v2/cmd/gau@latest",
    "ffuf":      "go install -v github.com/ffuf/ffuf/v2@latest",
    # --- active detection stage (optional, only with --active) ---
    "dalfox":    "go install -v github.com/hahwul/dalfox/v2@latest",
    "sqlmap":    "pipx install sqlmap  # or: apt install sqlmap",
    "interactsh-client": "go install -v github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest",
}


def c(txt, color):
    codes = {"g": "92", "y": "93", "r": "91", "b": "94", "c": "96", "d": "90"}
    if not sys.stdout.isatty():
        return txt
    return f"\033[{codes.get(color,'0')}m{txt}\033[0m"


def log(stage, msg, color="c"):
    ts = datetime.now().strftime("%H:%M:%S")
    print(f"{c('['+ts+']','d')} {c(stage.ljust(10),color)} {msg}")


# ---------------------------------------------------------------------------
# Scope: THE most important part. Bug bounty programs ban out-of-scope hits.
# This filters every result against your allow/deny lists before touching it.
# ---------------------------------------------------------------------------
@dataclass
class Scope:
    in_scope: list = field(default_factory=list)    # regex patterns for allowed hosts
    out_scope: list = field(default_factory=list)   # regex patterns explicitly banned
    _in_re: list = field(default_factory=list, repr=False)
    _out_re: list = field(default_factory=list, repr=False)

    def compile(self):
        def wildcard_to_re(p):
            # "*.example.com" -> matches sub.example.com and example.com
            p = p.strip()
            if p.startswith("*."):
                base = re.escape(p[2:])
                return re.compile(rf"^(.*\.)?{base}$", re.I)
            return re.compile(rf"^{re.escape(p)}$", re.I)
        self._in_re = [wildcard_to_re(p) for p in self.in_scope]
        self._out_re = [wildcard_to_re(p) for p in self.out_scope]
        return self

    def allows(self, host):
        host = host.strip().lower().rstrip(".")
        if not host:
            return False
        if any(r.match(host) for r in self._out_re):
            return False
        return any(r.match(host) for r in self._in_re)

    @classmethod
    def load(cls, path):
        data = json.loads(Path(path).read_text())
        return cls(
            in_scope=data.get("in_scope", []),
            out_scope=data.get("out_scope", []),
        ).compile()


# ---------------------------------------------------------------------------
# Runner helpers
# ---------------------------------------------------------------------------
import urllib.request as _ur


class _NoRedirect(_ur.HTTPRedirectHandler):
    """Stop urllib from auto-following redirects so we can read Location."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def have(tool):
    return shutil.which(tool) is not None


def run(cmd, outfile=None, timeout=None, quiet=False):
    """Run a shell command, optionally tee stdout to a file. Returns lines."""
    try:
        proc = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        log("timeout", f"killed: {cmd[:70]}", "r")
        return []
    out = proc.stdout or ""
    if outfile:
        Path(outfile).write_text(out)
    if proc.returncode != 0 and proc.stderr and not quiet:
        log("stderr", proc.stderr.strip().splitlines()[-1][:100], "d")
    return [l for l in out.splitlines() if l.strip()]


# ---------------------------------------------------------------------------
# Pipeline
# ---------------------------------------------------------------------------
class BountyHound:
    def __init__(self, args):
        self.args = args
        self.scope = Scope.load(args.scope)
        self.outdir = Path(args.output) / (
            args.name or datetime.now().strftime("%Y%m%d_%H%M%S")
        )
        self.outdir.mkdir(parents=True, exist_ok=True)
        self.rate = args.rate
        self.state = {"started": datetime.now(timezone.utc).isoformat()}
        self.findings = []

    def _f(self, name):
        return str(self.outdir / name)

    def filter_scope(self, hosts):
        kept, dropped = [], []
        for h in hosts:
            bare = re.sub(r"^https?://", "", h).split("/")[0].split(":")[0]
            (kept if self.scope.allows(bare) else dropped).append(h)
        if dropped:
            log("scope", f"dropped {len(dropped)} out-of-scope host(s)", "y")
        return kept

    # -- stages -----------------------------------------------------------
    def stage_subdomains(self):
        seeds = [p[2:] if p.startswith("*.") else p for p in self.scope.in_scope]
        roots = sorted({s for s in seeds if "." in s})
        Path(self._f("roots.txt")).write_text("\n".join(roots))
        log("recon", f"seed roots: {', '.join(roots) or '(none)'}", "b")

        subs = set(roots)
        if have("subfinder") and roots:
            log("subdomains", "running subfinder (passive)...", "c")
            lines = run(
                f"subfinder -dL {self._f('roots.txt')} -silent -all",
                timeout=600,
            )
            subs.update(lines)
        else:
            log("subdomains", "subfinder missing - using roots only", "y")

        subs = sorted(self.filter_scope(subs))
        Path(self._f("subdomains.txt")).write_text("\n".join(subs))
        log("subdomains", f"{len(subs)} in-scope host(s)", "g")
        self.state["subdomains"] = len(subs)
        return subs

    def stage_live(self, subs):
        if not subs:
            return []
        if not have("httpx"):
            log("httpx", "missing - skipping live detection", "y")
            return [f"https://{s}" for s in subs]
        log("live", "probing live hosts (httpx)...", "c")
        Path(self._f("subdomains.txt")).write_text("\n".join(subs))
        lines = run(
            f"httpx -l {self._f('subdomains.txt')} -silent "
            f"-rl {self.rate} -title -tech-detect -status-code -json "
            f"-o {self._f('httpx.jsonl')}",
            timeout=900,
        )
        live = []
        for l in lines:
            try:
                j = json.loads(l)
                live.append(j.get("url"))
            except Exception:
                continue
        live = [u for u in live if u]
        Path(self._f("live.txt")).write_text("\n".join(live))
        log("live", f"{len(live)} live endpoint(s)", "g")
        self.state["live"] = len(live)
        return live

    def stage_ports(self, subs):
        if not self.args.ports or not have("naabu") or not subs:
            return
        log("ports", "scanning top ports (naabu)...", "c")
        run(
            f"naabu -l {self._f('subdomains.txt')} -top-ports 1000 -silent "
            f"-rate {self.rate*10} -o {self._f('ports.txt')}",
            timeout=1200,
        )
        log("ports", f"saved -> ports.txt", "g")

    def stage_urls(self, live):
        if not live:
            return []
        urls = set()
        if have("gau"):
            log("urls", "harvesting historical URLs (gau)...", "c")
            Path(self._f("live.txt")).write_text("\n".join(live))
            urls.update(run(f"cat {self._f('live.txt')} | gau --subs --threads 5",
                            timeout=300))
        if have("katana"):
            log("urls", "active crawl (katana)...", "c")
            urls.update(run(
                f"katana -list {self._f('live.txt')} -silent -jc -d 2 "
                f"-rl {self.rate}",
                timeout=600,
            ))
        urls = sorted(self.filter_scope(urls))
        Path(self._f("urls.txt")).write_text("\n".join(urls))
        log("urls", f"{len(urls)} unique URL(s)", "g")
        self.state["urls"] = len(urls)
        return urls

    def stage_nuclei(self, live):
        if not live or not have("nuclei"):
            log("nuclei", "missing/no targets - skipping", "y")
            return
        log("nuclei", "scanning known vulns/misconfigs...", "c")
        sev = self.args.severity
        lines = run(
            f"nuclei -l {self._f('live.txt')} -silent "
            f"-severity {sev} -rl {self.rate} -c 25 "
            f"-jsonl -o {self._f('nuclei.jsonl')}",
            timeout=900,
        )
        for l in lines:
            try:
                j = json.loads(l)
                info = j.get("info", {})
                self.findings.append({
                    "source": "nuclei",
                    "name": info.get("name"),
                    "severity": info.get("severity", "info"),
                    "url": j.get("matched-at") or j.get("host"),
                    "template": j.get("template-id"),
                })
            except Exception:
                continue
        log("nuclei", f"{len(self.findings)} raw finding(s)", "g")

    # -- ACTIVE DETECTION: this is the part that actually finds bugs -------
    def stage_active(self, urls):
        """Throw real payloads at in-scope parameterized URLs.
        Detects reflected XSS, SQLi, open redirect, SSRF (OOB), and runs
        nuclei's DAST fuzzing. Everything here is CONFIRMED-by-tool but
        still needs your eyes before you submit."""
        if not urls:
            return
        params = [u for u in urls if "=" in u]
        params = self.filter_scope(params)
        if not params:
            log("active", "no parameterized in-scope URLs to test", "y")
            return
        # de-dupe by path+param-names so 1000 near-identical URLs don't explode
        seen, uniq = set(), []
        for u in params:
            key = re.sub(r"=[^&]*", "=", u)
            if key not in seen:
                seen.add(key); uniq.append(u)
        params = uniq
        total = len(params)
        if total > self.args.active_max:
            params = params[:self.args.active_max]
            log("active", f"capping to {self.args.active_max} of {total} URLs "
                          f"(raise with --active-max)", "y")
        Path(self._f("params.txt")).write_text("\n".join(params))
        log("active", f"active-testing {len(params)} URL(s) - may take a few min", "b")

        # 1) nuclei DAST fuzzing (xss, sqli, ssti, redirect, lfi templates)
        if have("nuclei"):
            log("active", "nuclei DAST fuzzing...", "c")
            lines = run(
                f"nuclei -l {self._f('params.txt')} -dast -silent "
                f"-rl {self.rate} -c 25 -jsonl -o {self._f('nuclei_dast.jsonl')}",
                timeout=1200,
            )
            for l in lines:
                try:
                    j = json.loads(l)
                    info = j.get("info", {})
                    self.findings.append({
                        "source": "nuclei-dast",
                        "name": info.get("name"),
                        "severity": info.get("severity", "medium"),
                        "url": j.get("matched-at") or j.get("host"),
                        "template": j.get("template-id"),
                    })
                except Exception:
                    continue

        # 2) dalfox for reflected/DOM XSS
        if have("dalfox"):
            log("active", "dalfox XSS scan...", "c")
            lines = run(
                f"dalfox file {self._f('params.txt')} --silence --no-spinner "
                f"--worker 30 --format json --output {self._f('dalfox.json')} "
                f"--delay {max(1,1000//max(self.rate,1))}",
                timeout=1200, quiet=True,
            )
            dfx = Path(self._f("dalfox.json"))
            if dfx.exists() and dfx.stat().st_size:
                try:
                    for item in json.loads(dfx.read_text()):
                        self.findings.append({
                            "source": "dalfox",
                            "name": f"XSS ({item.get('type','reflected')})",
                            "severity": "high",
                            "url": item.get("data") or item.get("evidence"),
                            "template": "dalfox",
                        })
                except Exception:
                    pass

        # 3) open-redirect: inject a canary host, follow redirect, check Location
        self._check_open_redirect(params)

        # 4) sqlmap (optional, slow, loud) - only if explicitly enabled
        if self.args.sqlmap and have("sqlmap"):
            log("active", "sqlmap (batch, level 1) - slow...", "c")
            run(
                f"sqlmap -m {self._f('params.txt')} --batch --random-agent "
                f"--level 1 --risk 1 --smart --output-dir={self._f('sqlmap')} "
                f"--delay {1.0/max(self.rate,1):.2f}",
                timeout=3600, quiet=True,
            )
            log("active", "sqlmap done -> check sqlmap/ dir", "g")

        log("active", f"total findings now: {len(self.findings)}", "g")

    def _check_open_redirect(self, params):
        """Lightweight, dependency-free open-redirect confirmation."""
        import urllib.parse as up
        import urllib.request as ur
        canary = "bountyhound-canary.example"
        redir_params = re.compile(
            r"(redirect|url|next|return|dest|continue|goto|out|r|u)", re.I)
        hits = []
        tested = 0
        for u in params:
            if tested >= 100:  # safety cap
                break
            parsed = up.urlparse(u)
            q = up.parse_qs(parsed.query)
            changed = False
            for k in q:
                if redir_params.search(k):
                    q[k] = [f"https://{canary}/"]
                    changed = True
            if not changed:
                continue
            tested += 1
            test_url = parsed._replace(query=up.urlencode(q, doseq=True)).geturl()
            try:
                req = ur.Request(test_url, headers={"User-Agent": "BountyHound"})
                opener = ur.build_opener(_NoRedirect())
                resp = opener.open(req, timeout=5)
                loc = resp.headers.get("Location", "")
            except Exception as e:
                loc = getattr(e, "headers", {}) and e.headers.get("Location", "") or ""
            if canary in str(loc):
                hits.append(test_url)
                self.findings.append({
                    "source": "open-redirect-check",
                    "name": "Open redirect (confirmed: canary in Location)",
                    "severity": "medium",
                    "url": test_url,
                    "template": "builtin",
                })
            time.sleep(1.0 / max(self.rate, 1))
        if hits:
            log("active", f"open redirect confirmed on {len(hits)} URL(s)", "g")

    def build_verify_queue(self, urls):
        """Heuristics that flag URLs worth MANUAL testing (not auto-bugs)."""
        q = []
        patterns = {
            "IDOR / BOLA":        r"(id|uid|user|account|order|invoice|doc|file)=\d+",
            "Open redirect":      r"(redirect|url|next|return|dest|continue)=https?",
            "SSRF candidate":     r"(url|uri|path|dest|host|callback|webhook)=",
            "LFI/path candidate": r"(file|path|template|include|page)=",
            "Auth/token in URL":  r"(token|apikey|api_key|auth|session|jwt)=",
            "SQLi candidate":     r"(id|cat|category|product|page|sort)=\d+",
        }
        for u in urls:
            for label, pat in patterns.items():
                if re.search(pat, u, re.I):
                    q.append({"type": label, "url": u})
        # dedupe by (type, path)
        seen, dedup = set(), []
        for item in q:
            key = (item["type"], re.sub(r"=\S*", "=", item["url"]))
            if key not in seen:
                seen.add(key)
                dedup.append(item)
        self.state["verify_queue"] = len(dedup)
        return dedup

    # -- report -----------------------------------------------------------
    def report(self, verify_queue):
        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        self.findings.sort(key=lambda f: sev_order.get(f["severity"], 5))
        md = []
        md.append(f"# BountyHound report — {self.outdir.name}\n")
        md.append(f"_Generated {datetime.now(timezone.utc).isoformat()} • "
                  f"authorized testing only_\n")
        md.append("## Summary\n")
        md.append(f"- Subdomains in scope: **{self.state.get('subdomains',0)}**")
        md.append(f"- Live endpoints: **{self.state.get('live',0)}**")
        md.append(f"- URLs collected: **{self.state.get('urls',0)}**")
        md.append(f"- Automated findings: **{len(self.findings)}**")
        md.append(f"- Manual-verify candidates: **{len(verify_queue)}**\n")

        active_src = {"nuclei-dast", "dalfox", "open-redirect-check"}
        confirmed = [f for f in self.findings if f["source"] in active_src]
        passive = [f for f in self.findings if f["source"] not in active_src]

        md.append("## Confirmed by active testing (verify, then report)\n")
        md.append("> Tool threw payloads and got a positive signal. Reproduce "
                  "by hand before submitting — scanners do throw false "
                  "positives.\n")
        if confirmed:
            md.append("| Severity | Bug | URL | Found by |")
            md.append("|---|---|---|---|")
            for f in confirmed:
                md.append(f"| {f['severity'].upper()} | {f['name']} "
                          f"| {f['url']} | {f['source']} |")
        else:
            md.append("_None detected. (Run with `--active`, or these URLs "
                      "need manual testing — see the verify queue below.)_")
        md.append("")

        md.append("## Known-vuln / misconfig findings (nuclei passive)\n")
        if passive:
            md.append("| Severity | Name | URL | Template |")
            md.append("|---|---|---|---|")
            for f in passive:
                md.append(f"| {f['severity'].upper()} | {f['name']} "
                          f"| {f['url']} | `{f['template']}` |")
        else:
            md.append("_None._")
        md.append("")

        md.append("## Manual-verify queue (where the real bounties are)\n")
        md.append("> These are NOT bugs. They are URLs whose shape suggests a "
                  "bug class worth testing by hand.\n")
        if verify_queue:
            by_type = {}
            for item in verify_queue:
                by_type.setdefault(item["type"], []).append(item["url"])
            for t, urls in sorted(by_type.items()):
                md.append(f"### {t} ({len(urls)})")
                for u in urls[:50]:
                    md.append(f"- {u}")
                if len(urls) > 50:
                    md.append(f"- _…and {len(urls)-50} more (see urls.txt)_")
                md.append("")
        else:
            md.append("_No parameterized URLs flagged._\n")

        md.append("## Artifacts\n")
        for art in ["subdomains.txt", "live.txt", "urls.txt", "params.txt",
                    "nuclei.jsonl", "nuclei_dast.jsonl", "dalfox.json",
                    "ports.txt", "httpx.jsonl"]:
            if (self.outdir / art).exists():
                md.append(f"- `{art}`")

        Path(self._f("REPORT.md")).write_text("\n".join(md))
        Path(self._f("state.json")).write_text(json.dumps(
            {**self.state, "findings": self.findings,
             "verify_queue": verify_queue}, indent=2))
        log("report", f"written -> {self._f('REPORT.md')}", "g")

    # -- driver -----------------------------------------------------------
    def run_all(self):
        self.preflight()
        subs = self.stage_subdomains()
        if not subs:
            log("abort", "no in-scope hosts — check scope.json", "r")
            return
        live = self.stage_live(subs)
        self.stage_ports(subs)
        urls = self.stage_urls(live)
        self.stage_nuclei(live)
        if self.args.active:
            self.stage_active(urls)
        else:
            log("active", "skipped (pass --active to actually test for bugs)", "y")
        vq = self.build_verify_queue(urls)
        self.report(vq)
        log("done", f"all output in {self.outdir}", "g")

    def preflight(self):
        missing = [t for t in TOOLS if not have(t)]
        if missing:
            log("preflight", f"missing tools: {', '.join(missing)}", "y")
            print(c("  install hints:", "d"))
            for t in missing:
                print(c(f"    {t:10s} -> {TOOLS[t]}", "d"))
            print()


def main():
    ap = argparse.ArgumentParser(
        description="BountyHound — authorized recon & known-vuln orchestrator")
    ap.add_argument("-s", "--scope", required=True,
                    help="scope.json with in_scope/out_scope lists")
    ap.add_argument("-o", "--output", default="runs", help="output base dir")
    ap.add_argument("-n", "--name", help="run name (default: timestamp)")
    ap.add_argument("--rate", type=int, default=50,
                    help="requests/sec cap per tool (be gentle)")
    ap.add_argument("--severity", default="low,medium,high,critical",
                    help="nuclei severities")
    ap.add_argument("--ports", action="store_true", help="also run port scan")
    ap.add_argument("--active", action="store_true",
                    help="ACTIVELY test params for XSS/SQLi/redirect/SSRF "
                         "(sends payloads - authorized targets only)")
    ap.add_argument("--sqlmap", action="store_true",
                    help="add sqlmap to active stage (slow, loud)")
    ap.add_argument("--active-max", type=int, default=150, dest="active_max",
                    help="max parameterized URLs to actively test (default 150)")
    ap.add_argument("--yes", action="store_true",
                    help="skip the authorization confirmation prompt")
    args = ap.parse_args()

    print(c("\n  BountyHound — authorized targets ONLY\n", "c"))
    if not args.yes:
        ans = input(c("  Do you have written authorization for every host "
                      "in scope.json? [y/N] ", "y")).strip().lower()
        if ans != "y":
            print(c("  Aborted. Get authorization first.\n", "r"))
            sys.exit(1)

    BountyHound(args).run_all()


if __name__ == "__main__":
    main()
