#!/usr/bin/env python3
"""
BountyHound Agent - LLM-driven logic-bug hunter for AUTHORIZED targets.

This is the "thinks like a human" layer. It does NOT replace you; it does
the identity-aware reasoning a dumb scanner can't:

  1. DETERMINISTIC (no LLM, always runs, near-zero false positives):
       - IDOR / BOLA   : replay owner's requests as a second identity,
                         diff responses, flag cross-account data access.
       - Access control: hit privileged endpoints with a low-priv identity.
     These two alone find the bugs that pay the most, because they use
     the account context a scanner never has.

  2. LLM BRAIN (optional, needs ANTHROPIC_API_KEY):
       - Reads your captured traffic, reasons about the app's workflow like
         a pentester, proposes business-logic abuse cases, executes them
         through a SCOPE-ENFORCED http tool, and interprets the results.

Input: a captured-requests file (export from Burp/mitmproxy/ZAP as JSONL).
Each line: {"method","url","headers","body","label","owner"}
  owner = which identity legitimately owns this request's object.

HONEST LIMITS: this confirms IDOR/BOLA/access-control and surfaces logic
hypotheses. It will not invent novel bug classes or chase deep multi-step
exploits unattended - that frontier still needs you. Authorized use only.
"""

import argparse
import difflib
import json
import os
import re
import sys
import time
import urllib.request as ur
import urllib.error as uerr
from dataclasses import dataclass, field
from pathlib import Path

# reuse the battle-tested scope filter from the recon tool
try:
    from bountyhound import Scope, c, log, _NoRedirect
except Exception:  # standalone fallback
    def c(t, _): return t
    def log(s, m, _="c"): print(f"[{s}] {m}")
    class _NoRedirect(ur.HTTPRedirectHandler):
        def redirect_request(self, *a): return None
    Scope = None


# ---------------------------------------------------------------------------
@dataclass
class Identity:
    name: str
    headers: dict = field(default_factory=dict)   # e.g. Cookie / Authorization
    privilege: int = 0                            # 0=low, higher=more priv

    @property
    def auth_headers(self):
        # only identity-bearing headers get swapped during replay
        keys = ("cookie", "authorization", "x-api-key", "x-auth-token")
        return {k: v for k, v in self.headers.items() if k.lower() in keys}


@dataclass
class Txn:
    method: str
    url: str
    status: int
    body: str
    length: int
    elapsed: float


# ---------------------------------------------------------------------------
class SafeClient:
    """Scope-enforced, rate-limited HTTP client. Every request is checked
    against scope BEFORE it leaves. This is the guardrail."""

    def __init__(self, scope, rate=5, max_body=20000):
        self.scope = scope
        self.delay = 1.0 / max(rate, 1)
        self.max_body = max_body
        self.sent = 0

    def _host(self, url):
        return re.sub(r"^https?://", "", url).split("/")[0].split(":")[0]

    def request(self, method, url, headers=None, body=None):
        host = self._host(url)
        if self.scope and not self.scope.allows(host):
            raise PermissionError(f"OUT OF SCOPE blocked: {host}")
        data = body.encode() if isinstance(body, str) else body
        req = ur.Request(url, data=data, method=method.upper(),
                         headers=headers or {})
        t0 = time.time()
        try:
            opener = ur.build_opener(_NoRedirect())
            resp = opener.open(req, timeout=15)
            raw = resp.read(self.max_body).decode("utf-8", "replace")
            status, hdrs = resp.status, dict(resp.headers)
        except uerr.HTTPError as e:
            raw = (e.read(self.max_body).decode("utf-8", "replace")
                   if e.fp else "")
            status, hdrs = e.code, dict(e.headers or {})
        except Exception as e:
            self.sent += 1
            time.sleep(self.delay)
            return Txn(method, url, -1, f"ERROR: {e}", 0, time.time() - t0)
        self.sent += 1
        time.sleep(self.delay)
        # include redirect Location in body view so agent/diff can see it
        if status in (301, 302, 303, 307, 308):
            raw = f"[REDIRECT -> {hdrs.get('Location','')}]\n" + raw
        return Txn(method, url, status, raw, len(raw), time.time() - t0)


# ---------------------------------------------------------------------------
def similarity(a, b):
    """0..1 how similar two response bodies are, ignoring volatile noise."""
    def norm(s):
        s = re.sub(r"\b[0-9a-f]{8,}\b", "", s)      # tokens/ids
        s = re.sub(r"\d{4}-\d\d-\d\dT[\d:.]+", "", s)  # timestamps
        s = re.sub(r"\s+", " ", s)
        return s.strip()
    return difflib.SequenceMatcher(None, norm(a), norm(b)).ratio()


# ---------------------------------------------------------------------------
class LogicAgent:
    def __init__(self, scope, identities, rate=5):
        self.scope = scope
        self.identities = {i.name: i for i in identities}
        self.anon = Identity("anonymous", {})
        self.http = SafeClient(scope, rate=rate)
        self.findings = []

    # --- 1a. IDOR / BOLA ------------------------------------------------
    def test_idor(self, requests):
        log("idor", f"testing {len(requests)} request(s) cross-identity", "b")
        for r in requests:
            owner = self.identities.get(r.get("owner"))
            if not owner:
                continue
            base_headers = {k: v for k, v in (r.get("headers") or {}).items()}
            # 1) authorized baseline as the real owner
            owner_h = {**base_headers, **owner.auth_headers}
            base = self.http.request(r["method"], r["url"], owner_h, r.get("body"))
            if base.status != 200 or base.length < 20:
                continue  # nothing distinctive to steal

            # 2) missing-auth: can an anonymous client read the owner's object?
            #    (that's a bug in its own right - more severe than IDOR)
            anon = self.http.request(r["method"], r["url"],
                                     base_headers, r.get("body"))
            if anon.status == 200 and similarity(anon.body, base.body) > 0.95:
                self.findings.append({
                    "class": "Missing authentication (object exposed)",
                    "severity": "high",
                    "url": r["url"],
                    "evidence": f"unauthenticated client received '{owner.name}'s "
                                f"object (status 200)",
                    "label": r.get("label", ""),
                })
                log("idor", c(f"FOUND (no-auth): {r['url']}", "r"), "g")
                continue  # already broken; no need to test other identities

            # 3) IDOR/BOLA: does a DIFFERENT authenticated user get owner's object?
            for name, other in self.identities.items():
                if name == owner.name:
                    continue
                atk_h = {**base_headers, **other.auth_headers}
                atk = self.http.request(r["method"], r["url"], atk_h,
                                        r.get("body"))
                sim = similarity(atk.body, base.body)
                if atk.status == 200 and sim > 0.95:
                    self.findings.append({
                        "class": "IDOR / BOLA",
                        "severity": "high",
                        "url": r["url"],
                        "evidence": f"'{other.name}' received '{owner.name}'s "
                                    f"object (status 200, similarity {sim:.2f})",
                        "label": r.get("label", ""),
                    })
                    log("idor", c(f"FOUND: {r['url']} ({other.name} sees "
                                  f"{owner.name}'s data)", "r"), "g")

    # --- 1b. Broken access control -------------------------------------
    def test_access_control(self, requests):
        log("bac", "testing privileged endpoints with low-priv identity", "b")
        privs = sorted(self.identities.values(), key=lambda i: i.privilege)
        if len(privs) < 2:
            return
        low = privs[0]
        for r in requests:
            if not r.get("privileged"):
                continue
            base_headers = {k: v for k, v in (r.get("headers") or {}).items()}
            atk_h = {**base_headers, **low.auth_headers}
            atk = self.http.request(r["method"], r["url"], atk_h, r.get("body"))
            denied = atk.status in (401, 403) or re.search(
                r"forbidden|unauthori[sz]ed|access denied|login", atk.body, re.I)
            if atk.status == 200 and not denied:
                self.findings.append({
                    "class": "Broken access control",
                    "severity": "high",
                    "url": r["url"],
                    "evidence": f"low-priv '{low.name}' reached privileged "
                                f"endpoint (status 200, no deny signal)",
                    "label": r.get("label", ""),
                })
                log("bac", c(f"FOUND: {low.name} reached {r['url']}", "r"), "g")

    # --- 2. LLM brain (optional) ---------------------------------------
    def run_llm_brain(self, requests, max_steps=12):
        key = os.environ.get("ANTHROPIC_API_KEY")
        if not key:
            log("brain", "ANTHROPIC_API_KEY not set - skipping LLM stage", "y")
            return
        try:
            import anthropic
        except ImportError:
            log("brain", "pip install anthropic - skipping LLM stage", "y")
            return

        client = anthropic.Anthropic(api_key=key)
        tools = [{
            "name": "http_request",
            "description": "Send ONE scope-enforced HTTP request to the target "
                           "as a chosen identity. Returns status + body.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "method": {"type": "string"},
                    "url": {"type": "string"},
                    "identity": {"type": "string",
                                 "enum": list(self.identities) + ["anonymous"]},
                    "headers": {"type": "object"},
                    "body": {"type": "string"},
                },
                "required": ["method", "url", "identity"],
            },
        }, {
            "name": "report_finding",
            "description": "Report a confirmed logic vulnerability with evidence.",
            "input_schema": {
                "type": "object",
                "properties": {
                    "bug_class": {"type": "string"},
                    "severity": {"type": "string"},
                    "url": {"type": "string"},
                    "evidence": {"type": "string"},
                },
                "required": ["bug_class", "severity", "url", "evidence"],
            },
        }]

        sys_prompt = (
            "You are a senior web app pentester with explicit written "
            "authorization to test this target. You have multiple user "
            "identities. Think like a human attacker: study the captured "
            "requests, form hypotheses about business-logic and access-control "
            "flaws (price/quantity tampering, coupon replay, state skipping, "
            "parameter pollution, mass assignment, race-adjacent reuse), then "
            "TEST each hypothesis with http_request using different identities "
            "and compare responses. Only call report_finding when the response "
            "evidence actually confirms the flaw. Be rigorous; avoid false "
            "positives. You get limited steps, so prioritize high-value bugs."
        )
        seed = ("Captured traffic (method url label owner):\n" +
                "\n".join(f"- {r['method']} {r['url']} "
                          f"[{r.get('label','')}] owner={r.get('owner','?')}"
                          for r in requests[:40]))
        messages = [{"role": "user", "content": seed +
                     "\n\nStart hunting. Use the tools."}]

        for step in range(max_steps):
            resp = client.messages.create(
                model="claude-opus-4-8", max_tokens=1500,
                system=sys_prompt, tools=tools, messages=messages)
            messages.append({"role": "assistant", "content": resp.content})
            tool_results = []
            stop = True
            for block in resp.content:
                if block.type != "tool_use":
                    continue
                stop = False
                if block.name == "http_request":
                    ident = self.identities.get(block.input.get("identity"),
                                                self.anon)
                    h = {**(block.input.get("headers") or {}),
                         **ident.auth_headers}
                    try:
                        t = self.http.request(block.input["method"],
                                              block.input["url"], h,
                                              block.input.get("body"))
                        out = (f"status={t.status} len={t.length}\n"
                               f"{t.body[:2000]}")
                    except PermissionError as e:
                        out = str(e)
                    log("brain", f"{block.input['method']} "
                                 f"{block.input['url']} as "
                                 f"{block.input.get('identity')}", "c")
                elif block.name == "report_finding":
                    fi = block.input
                    self.findings.append({
                        "class": fi["bug_class"], "severity": fi["severity"],
                        "url": fi["url"], "evidence": fi["evidence"],
                        "label": "llm-confirmed",
                    })
                    log("brain", c(f"LLM FOUND: {fi['bug_class']} @ "
                                   f"{fi['url']}", "r"), "g")
                    out = "recorded"
                else:
                    out = "unknown tool"
                tool_results.append({
                    "type": "tool_result", "tool_use_id": block.id,
                    "content": out})
            if stop:
                log("brain", "LLM finished reasoning", "g")
                break
            messages.append({"role": "user", "content": tool_results})

    # --- report ---------------------------------------------------------
    def report(self, outdir):
        outdir = Path(outdir); outdir.mkdir(parents=True, exist_ok=True)
        md = ["# BountyHound Agent — logic findings\n",
              f"_HTTP requests sent: {self.http.sent} • authorized testing_\n"]
        if not self.findings:
            md.append("No logic bugs confirmed. Feed richer captured traffic "
                      "(more endpoints, object references, privileged routes) "
                      "and re-run.")
        else:
            order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
            self.findings.sort(key=lambda f: order.get(f["severity"], 4))
            for f in self.findings:
                md.append(f"## [{f['severity'].upper()}] {f['class']}")
                md.append(f"- **URL:** {f['url']}")
                md.append(f"- **Evidence:** {f['evidence']}")
                if f.get("label"):
                    md.append(f"- **Source:** {f['label']}")
                md.append("")
        (outdir / "AGENT_REPORT.md").write_text("\n".join(md))
        (outdir / "agent_findings.json").write_text(
            json.dumps(self.findings, indent=2))
        log("report", f"-> {outdir/'AGENT_REPORT.md'}", "g")


# ---------------------------------------------------------------------------
def main():
    ap = argparse.ArgumentParser(description="BountyHound logic-bug agent")
    ap.add_argument("-s", "--scope", required=True)
    ap.add_argument("-i", "--identities", required=True,
                    help="JSON: [{name, headers, privilege}]")
    ap.add_argument("-r", "--requests", required=True,
                    help="JSONL captured requests (method,url,headers,body,"
                         "label,owner,privileged)")
    ap.add_argument("-o", "--output", default="runs/agent")
    ap.add_argument("--rate", type=int, default=5)
    ap.add_argument("--llm", action="store_true", help="also run LLM brain")
    ap.add_argument("--yes", action="store_true")
    args = ap.parse_args()

    if Scope is None:
        print("bountyhound.py must be in the same dir (for Scope)."); sys.exit(1)
    scope = Scope.load(args.scope)
    identities = [Identity(**d) for d in json.loads(Path(args.identities).read_text())]
    requests = [json.loads(l) for l in Path(args.requests).read_text().splitlines()
                if l.strip()]

    print(c("\n  BountyHound Agent — authorized targets ONLY\n", "c"))
    if not args.yes:
        if input(c("  Written authorization for all in-scope hosts? [y/N] ",
                   "y")).strip().lower() != "y":
            print(c("  Aborted.\n", "r")); sys.exit(1)

    agent = LogicAgent(scope, identities, rate=args.rate)
    agent.test_idor(requests)
    agent.test_access_control(requests)
    if args.llm:
        agent.run_llm_brain(requests)
    agent.report(args.output)


if __name__ == "__main__":
    main()
