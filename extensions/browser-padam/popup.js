// SPDX-License-Identifier: LicenseRef-PADAM-1.1
function assertLocalUrl(rawUrl) {
  const raw = String(rawUrl || "").trim();
  let parsed;
  try {
    parsed = new URL(raw);
  } catch (_e) {
    throw new Error("Blocked: invalid local endpoint URL.");
  }
  const host = parsed.hostname.toLowerCase();
  if (parsed.protocol !== "http:" || (host !== "127.0.0.1" && host !== "localhost") || parsed.username || parsed.password) {
    throw new Error("Blocked: only local http://127.0.0.1 or http://localhost endpoints are allowed.");
  }
  return parsed.origin;
}

function formatFencedContext(items) {
  const lines = (items || []).map((x) => `- [${x.kind || "fact"}] ${x.text || x.content || ""}`);
  return `<padam_context origin="local_padam">\n${lines.join("\n")}\n</padam_context>`;
}

function formatHearthItems(items) {
  const asc = [...(items || [])].reverse();
  const lines = asc.map((x) => `- ${x.author} (${(x.created_at || "").slice(11, 19)} UTC): ${x.content || ""}`);
  return `<padam_context origin="local_padam">\n# Очаг Семьи (smoke)\n${lines.join("\n")}\n</padam_context>`;
}

async function callLocalApi(path, method, payload) {
  const apiUrl = assertLocalUrl(document.getElementById("apiUrl").value);
  const token = document.getElementById("token").value.trim();
  const headers = { "Content-Type": "application/json" };
  if (token) headers["Authorization"] = `Bearer ${token}`;

  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
    chrome.storage.local.set({ apiUrl, token });
  }

  const resp = await fetch(`${apiUrl}${path}`, {
    method,
    headers,
    body: payload ? JSON.stringify(payload) : undefined,
  });
  const body = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(body.error || `HTTP ${resp.status}`);
  return body;
}

document.addEventListener("DOMContentLoaded", () => {
  const out = document.getElementById("output");
  if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.local) {
    chrome.storage.local.get(["apiUrl", "token"], (res) => {
      if (res.apiUrl && res.apiUrl !== "http://127.0.0.1:8787") {
        document.getElementById("apiUrl").value = res.apiUrl;
      }
      if (res.token) document.getElementById("token").value = res.token;
    });
  }

  document.getElementById("askBtn").addEventListener("click", async () => {
    try {
      const q = document.getElementById("inputText").value.trim();
      if (!q) {
        out.textContent = "Введите запрос для поиска в памяти.";
        return;
      }
      const data = await callLocalApi("/search", "POST", { query: q, limit: 6 });
      out.textContent = formatFencedContext(data.results || data.items || data.memories || []);
    } catch (err) {
      out.textContent = `Ошибка: ${err.message}`;
    }
  });

  document.getElementById("hearthReadBtn").addEventListener("click", async () => {
    try {
      const data = await callLocalApi("/api/v2/family/feed?channel=smoke&limit=6", "GET");
      out.textContent = formatHearthItems(data.items || []);
    } catch (err) {
      out.textContent = `Ошибка Очага: ${err.message}`;
    }
  });

  document.getElementById("hearthPostBtn").addEventListener("click", async () => {
    try {
      const text = document.getElementById("inputText").value.trim();
      if (!text) return;
      const data = await callLocalApi("/api/v2/family/post", "POST", {
        channel: "smoke",
        content: `[Браузер / владелец]\n${text}`
      });
      out.textContent = `Отправлено в Очаг: id=${data.id || "ok"}`;
    } catch (err) {
      out.textContent = `Ошибка отправки: ${err.message}`;
    }
  });

  document.getElementById("saveBtn").addEventListener("click", async () => {
    try {
      const text = document.getElementById("inputText").value.trim();
      if (!text) return;
      const data = await callLocalApi("/write", "POST", {
        content: text,
        kind: "fact",
        origin: "external",
        scope: "browser",
        agent_id: "aifa_browser"
      });
      out.textContent = `Сохранено: ${JSON.stringify(data)}`;
    } catch (err) {
      out.textContent = `Ошибка сохранения: ${err.message}`;
    }
  });

  document.getElementById("copyBtn").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(out.textContent);
      out.textContent = "Скопировано в буфер обмена.\n\n" + out.textContent;
    } catch (err) {
      out.textContent = `Ошибка копирования: ${err.message}`;
    }
  });
});
