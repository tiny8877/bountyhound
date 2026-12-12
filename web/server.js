#!/usr/bin/env node
/*
 * BountyHound dashboard - zero-dependency Node backend.
 * Only Node built-ins (http/fs/path/child_process/crypto). No npm install.
 * Binds to 127.0.0.1 by default (set HOST=0.0.0.0 only behind auth).
 * Authorized targets only - the launch endpoint requires an explicit
 * authorization acknowledgement, same as the CLI.
 */
"use strict";
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const { spawn } = require("child_process");

const PORT = process.env.PORT || 8080;
const HOST = process.env.HOST || "127.0.0.1";
const APP = process.env.APP_DIR || "/opt/bountyhound";
const WORK = process.env.WORK || "/work";
const DATA = path.join(WORK, "dashboard");
const PUBLIC = path.join(__dirname, "public");

fs.mkdirSync(DATA, { recursive: true });
fs.mkdirSync(path.join(WORK, "runs"), { recursive: true });

const PROGRAMS = path.join(DATA, "programs.json");
const RUNS = path.join(DATA, "runs.json");
const jobs = {}; // id -> child process (running only)

// --- tiny helpers ----------------------------------------------------------
const load = (f, d) => { try { return JSON.parse(fs.readFileSync(f, "utf8")); } catch { return d; } };
const save = (f, o) => fs.writeFileSync(f, JSON.stringify(o, null, 2));
const sani = (s) => String(s || "").replace(/[^a-zA-Z0-9_.-]/g, "_").slice(0, 60);
const json = (res, code, o) => { res.writeHead(code, { "Content-Type": "application/json" }); res.end(JSON.stringify(o)); };
const body = (req) => new Promise((r) => { let d = ""; req.on("data", (c) => (d += c)); req.on("end", () => { try { r(d ? JSON.parse(d) : {}); } catch { r({}); } }); });

const MIME = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".json": "application/json", ".svg": "image/svg+xml" };
function serveStatic(res, urlPath) {
  const rel = urlPath === "/" ? "/index.html" : urlPath;
  const fp = path.join(PUBLIC, path.normalize(rel).replace(/^(\.\.(\/|\\|$))+/, ""));
  if (!fp.startsWith(PUBLIC) || !fs.existsSync(fp) || fs.statSync(fp).isDirectory()) {
    res.writeHead(404); return res.end("not found");
  }
  res.writeHead(200, { "Content-Type": MIME[path.extname(fp)] || "application/octet-stream" });
  fs.createReadStream(fp).pipe(res);
}

// --- scan launcher ----------------------------------------------------------
function startRun(program, opts) {
  const runs = load(RUNS, []);
  const id = crypto.randomUUID();
  const name = sani(program.name) + "_" + Date.now();
  const dir = path.join(WORK, "runs", name);
  fs.mkdirSync(dir, { recursive: true });
  const scopePath = path.join(dir, "scope.json");
  save(scopePath, { in_scope: program.in_scope || [], out_scope: program.out_scope || [] });

  const args = [path.join(APP, "bountyhound.py"), "-s", scopePath, "-n", name,
    "-o", path.join(WORK, "runs"), "--rate", String(opts.rate || 20), "--yes"];
  if (opts.active) args.push("--active");
  if (opts.ports) args.push("--ports");
  if (opts.severity) args.push("--severity", String(opts.severity));

  const logPath = path.join(dir, "live.log");
  const fd = fs.openSync(logPath, "w");
  const child = spawn("python3", args, { cwd: WORK, stdio: ["ignore", fd, fd] });

  const rec = { id, name, program: program.name, status: "running",
    startedAt: new Date().toISOString(), finishedAt: null, options: opts,
    dir, logPath, pid: child.pid };
  runs.unshift(rec); save(RUNS, runs);
  jobs[id] = child;
  child.on("exit", (code) => {
    const rs = load(RUNS, []); const r = rs.find((x) => x.id === id);
    if (r) { r.status = code === 0 ? "done" : "failed"; r.finishedAt = new Date().toISOString(); r.exitCode = code; save(RUNS, rs); }
    delete jobs[id];
  });
  return rec;
}

// --- router -----------------------------------------------------------------
const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, "http://local");
  const p = u.pathname;
  if (!p.startsWith("/api/")) return serveStatic(res, p);
  try {
    let m;
    if (p === "/api/programs" && req.method === "GET") return json(res, 200, load(PROGRAMS, []));
    if (p === "/api/programs" && req.method === "POST") {
      const b = await body(req); const progs = load(PROGRAMS, []);
      const prog = { id: crypto.randomUUID(), name: b.name || "program",
        in_scope: b.in_scope || [], out_scope: b.out_scope || [] };
      progs.push(prog); save(PROGRAMS, progs); return json(res, 200, prog);
    }
    if ((m = p.match(/^\/api\/programs\/([^/]+)$/))) {
      const progs = load(PROGRAMS, []); const idx = progs.findIndex((x) => x.id === m[1]);
      if (req.method === "PUT") {
        if (idx < 0) return json(res, 404, { error: "not found" });
        const b = await body(req); progs[idx] = { ...progs[idx], ...b, id: progs[idx].id };
        save(PROGRAMS, progs); return json(res, 200, progs[idx]);
      }
      if (req.method === "DELETE") { if (idx >= 0) { progs.splice(idx, 1); save(PROGRAMS, progs); } return json(res, 200, { ok: true }); }
    }
    if (p === "/api/runs" && req.method === "GET") return json(res, 200, load(RUNS, []));
    if (p === "/api/runs" && req.method === "POST") {
      const b = await body(req);
      if (!b.authorized) return json(res, 400, { error: "authorization acknowledgement required" });
      const prog = load(PROGRAMS, []).find((x) => x.id === b.programId);
      if (!prog) return json(res, 404, { error: "program not found" });
      if (!(prog.in_scope || []).length) return json(res, 400, { error: "program has empty in_scope" });
      return json(res, 200, startRun(prog, b.options || {}));
    }
    if ((m = p.match(/^\/api\/runs\/([^/]+)\/log$/)) && req.method === "GET") {
      const r = load(RUNS, []).find((x) => x.id === m[1]); if (!r) return json(res, 404, { error: "nf" });
      let log = ""; try { log = fs.readFileSync(r.logPath, "utf8"); } catch {}
      return json(res, 200, { status: r.status, log: log.slice(-30000) });
    }
    if ((m = p.match(/^\/api\/runs\/([^/]+)\/findings$/)) && req.method === "GET") {
      const r = load(RUNS, []).find((x) => x.id === m[1]); if (!r) return json(res, 404, { error: "nf" });
      let state = {}, report = "";
      try { state = JSON.parse(fs.readFileSync(path.join(r.dir, "state.json"), "utf8")); } catch {}
      try { report = fs.readFileSync(path.join(r.dir, "REPORT.md"), "utf8"); } catch {}
      return json(res, 200, { state, report });
    }
    if ((m = p.match(/^\/api\/runs\/([^/]+)\/stop$/)) && req.method === "POST") {
      const child = jobs[m[1]]; if (child) child.kill("SIGTERM");
      return json(res, 200, { ok: !!child });
    }
    return json(res, 404, { error: "unknown endpoint" });
  } catch (e) {
    return json(res, 500, { error: String(e) });
  }
});

server.listen(PORT, HOST, () =>
  console.log(`BountyHound dashboard -> http://${HOST}:${PORT}  (authorized targets only)`));
