#!/usr/bin/env node
// SPDX-License-Identifier: LicenseRef-PADAM-1.3
"use strict";

const { spawnSync, spawn } = require("child_process");
const fs = require("fs");
const os = require("os");
const path = require("path");

// Real programs behind a name on PATH. 25.12.2026: npm puts its own "padam-mcp" (.cmd/.ps1 on Windows, a link to
// this very file elsewhere) on PATH; the launcher took it for the server, and on Windows spawn failed with ENOENT.
function findAll(cmd) {
  const win = process.platform === "win32";
  // На Windows where проверяет CWD перед PATH — запускаем из tmpdir и фильтруем относительные/CWD совпадения.
  const r = spawnSync(win ? "where" : "which", win ? [cmd] : ["-a", cmd], {
    encoding: "utf8",
    cwd: win ? os.tmpdir() : undefined,
  });
  const lines = r.status === 0 ? r.stdout.split(/\r?\n/).map((s) => s.trim()).filter(Boolean) : [];
  const cwdResolved = path.resolve(process.cwd()).toLowerCase();
  return lines.filter((p) => {
    if (!path.isAbsolute(p)) return false;
    if (win) {
      const dirResolved = path.resolve(path.dirname(p)).toLowerCase();
      if (dirResolved === cwdResolved && cwdResolved !== os.tmpdir().toLowerCase()) return false;
      return /\.exe$/i.test(p);
    }
    try { return fs.realpathSync(p) !== fs.realpathSync(__filename); } catch (_e) { return false; }
  });
}

function ways() {
  const args = process.argv.slice(2);
  const out = [];
  // PADAM_MCP_NPM_SHIM stops a second level of this launcher (16.12.2026: 96 processes in 3 s).
  const own = process.env.PADAM_MCP_NPM_SHIM !== "1" && findAll("padam-mcp")[0];
  if (own) out.push([own, args]);
  const uvx = findAll("uvx")[0];
  if (uvx) out.push([uvx, ["--from", "padam-nocturne", "padam-mcp", ...args]]);
  // Python without PADAM would only print an error: take the first one that has the module.
  for (const py of ["python3", "python", "py"].flatMap(findAll)) {
    if (spawnSync(py, ["-c", "import importlib.util as u,sys; sys.exit(u.find_spec('padam') is None)"], { stdio: "ignore" }).status === 0) {
      out.push([py, ["-m", "padam.mcp_server", ...args]]);
      break;
    }
  }
  return out;
}

const HELP = "install 'uv' (https://docs.astral.sh/uv/) or Python 3.10+ with 'pip install padam-nocturne'.";

function launch(list) {
  if (!list.length) {
    process.stderr.write(`Failed to launch PADAM MCP: ${HELP}\n`);
    process.exit(1);
  }
  const [cmd, args] = list[0];
  const child = spawn(cmd, args, { stdio: "inherit", env: { ...process.env, PADAM_MCP_NPM_SHIM: "1" } });
  child.on("exit", (code) => process.exit(code == null ? 1 : code));
  child.on("error", () => launch(list.slice(1)));      // could not start: try the next way
}

launch(ways());
