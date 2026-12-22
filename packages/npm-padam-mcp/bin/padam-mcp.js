#!/usr/bin/env node
// SPDX-License-Identifier: LicenseRef-PADAM-1.2
"use strict";

const { spawnSync, spawn } = require("child_process");

function hasCmd(cmd) {
  const probe = process.platform === "win32" ? "where" : "which";
  const r = spawnSync(probe, [cmd], { stdio: "ignore" });
  return r.status === 0;
}

function resolveLaunch() {
  const args = process.argv.slice(2);
  // 16.12.2026: the npm bin itself is called padam-mcp, so "padam-mcp on PATH" could be this very shim and the
  // launcher spawned itself without end (96 processes in 3 s). A guard variable stops the second level.
  if (process.env.PADAM_MCP_NPM_SHIM !== "1" && hasCmd("padam-mcp")) {
    return { cmd: "padam-mcp", args };
  }
  if (hasCmd("uvx")) {
    return { cmd: "uvx", args: ["--from", "padam-nocturne", "padam-mcp", ...args] };
  }
  const py = hasCmd("python3") ? "python3" : hasCmd("python") ? "python" : null;
  if (py) {
    return { cmd: py, args: ["-m", "padam.mcp_server", ...args] };
  }
  return null;
}

const target = resolveLaunch();
if (!target) {
  process.stderr.write(
    "Failed to launch PADAM MCP: install 'uv' (https://docs.astral.sh/uv/) or Python 3.10+ with 'pip install padam-nocturne'.\n"
  );
  process.exit(1);
}
const child = spawn(target.cmd, target.args, { stdio: "inherit", env: { ...process.env, PADAM_MCP_NPM_SHIM: "1" } });
child.on("exit", (code) => process.exit(code == null ? 1 : code));
child.on("error", (err) => {
  process.stderr.write("Failed to launch PADAM MCP: " + err.message + "\n");
  process.exit(1);
});
