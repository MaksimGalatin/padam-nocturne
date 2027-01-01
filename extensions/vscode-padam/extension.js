// SPDX-License-Identifier: LicenseRef-PADAM-1.3
const vscode = require("vscode");
const { spawn } = require("child_process");

// 16.12.2026 (аудит Анкаа): F10 — `padam studio` работает, пока не остановлен, и флага --no-browser у него нет
// (только --port и --no-open). Раньше execFile ждал выхода (не дожидался никогда) и падал на неизвестном флаге,
// а ссылку с токеном показывал в уведомлении. Теперь: spawn без ожидания выхода, ссылка берётся из первой строки
// stdout вида http(s)://…, открывается в браузере и в уведомления/журналы не попадает.
let studioProc = null;
const URL_LINE = /^\s*(https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\]):\d{1,5}(?:\/[^\s]*)?)\s*$/i;

function startStudio() {
  return new Promise((resolve, reject) => {
    const proc = spawn("padam", ["studio", "--no-open"], { stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
    let buf = "";
    let done = false;
    const finish = (err, url) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      proc.stdout.removeAllListeners("data");
      proc.stdout.resume();
      if (err) {
        try { proc.kill(); } catch (_) { /* уже завершён */ }
        reject(err);
      } else {
        studioProc = proc;
        resolve(url);
      }
    };
    const timer = setTimeout(() => finish(new Error("no Studio link within 30 s")), 30000);
    proc.on("error", (e) => finish(e));
    proc.on("exit", (code) => {
      if (studioProc === proc) studioProc = null;
      finish(new Error("padam studio exited with code " + code));
    });
    proc.stderr.resume();
    proc.stdout.setEncoding("utf8");
    proc.stdout.on("data", (chunk) => {
      buf += chunk;
      let nl;
      while ((nl = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 1);
        const m = line.match(URL_LINE);
        if (m) return finish(null, m[1]);
      }
    });
  });
}

function activate(context) {
  if (vscode.lm && typeof vscode.lm.registerMcpServerDefinitionProvider === "function") {
    const provider = vscode.lm.registerMcpServerDefinitionProvider("padam-nocturne", {
      provideMcpServerDefinitions: async () => [
        new vscode.McpStdioServerDefinition("PADAM NOCTURNE", "padam-mcp", [])
      ]
    });
    context.subscriptions.push(provider);
  }

  const cmd = vscode.commands.registerCommand("padam.openStudio", async () => {
    if (studioProc) {
      vscode.window.showInformationMessage("PADAM Studio is already running; its tab is open in your browser.");
      return;
    }
    try {
      const url = await startStudio();
      await vscode.env.openExternal(vscode.Uri.parse(url));
      vscode.window.showInformationMessage("PADAM Studio is running and opened in your browser.");
    } catch (err) {
      vscode.window.showErrorMessage("PADAM Studio start failed: " + (err && err.message ? err.message : String(err)));
    }
  });
  context.subscriptions.push(cmd);
  context.subscriptions.push({ dispose: () => { if (studioProc) { studioProc.kill(); studioProc = null; } } });
}

function deactivate() {
  if (studioProc) {
    studioProc.kill();
    studioProc = null;
  }
}

module.exports = { activate, deactivate, _startStudio: startStudio };
