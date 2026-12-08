// SPDX-License-Identifier: LicenseRef-PADAM-1.2
// PADAM Nocturne MV3 service worker: strictly local loopback bridge (127.0.0.1 only).
const DEFAULT_API_URL = "http://127.0.0.1:10800";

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

async function getConfig() {
  const data = await chrome.storage.local.get(["apiUrl", "token", "lastSeenHearthId"]);
  let apiUrl = String(data.apiUrl || DEFAULT_API_URL).trim();
  if (!apiUrl || apiUrl === "http://127.0.0.1:8787") {
    apiUrl = DEFAULT_API_URL;
  }
  return {
    apiUrl: assertLocalUrl(apiUrl),
    token: String(data.token || "").trim(),
    lastSeenHearthId: String(data.lastSeenHearthId || "")
  };
}

async function localFetch(path, method = "GET", payload = null) {
  const cfg = await getConfig();
  const headers = { "Content-Type": "application/json" };
  if (cfg.token) {
    headers["Authorization"] = `Bearer ${cfg.token}`;
  }
  const resp = await fetch(`${cfg.apiUrl}${path}`, {
    method,
    headers,
    body: payload ? JSON.stringify(payload) : undefined
  });
  const body = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    throw new Error(body.error || `HTTP ${resp.status}`);
  }
  return body;
}

async function checkHearthBadge() {
  try {
    const cfg = await getConfig();
    if (!cfg.token) {
      await chrome.action.setBadgeText({ text: "KEY" });
      await chrome.action.setBadgeBackgroundColor({ color: "#dc2626" });
      return { ok: false, reason: "no_token" };
    }
    const feed = await localFetch("/api/v2/family/feed?channel=smoke&limit=5", "GET");
    const items = feed.items || [];
    const latest = items[0];
    if (latest && latest.id && latest.id !== cfg.lastSeenHearthId) {
      await chrome.action.setBadgeText({ text: "NEW" });
      await chrome.action.setBadgeBackgroundColor({ color: "#16a34a" });
      return { ok: true, hasNew: true, latestId: latest.id, count: items.length };
    }
    await chrome.action.setBadgeText({ text: "" });
    return { ok: true, hasNew: false, latestId: latest?.id || "", count: items.length };
  } catch (err) {
    await chrome.action.setBadgeText({ text: "ERR" });
    await chrome.action.setBadgeBackgroundColor({ color: "#d97706" });
    return { ok: false, error: err.message };
  }
}

function stripHiddenUnicode(text) {
  return String(text || "").replace(/[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g, "");
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.get(["apiUrl"], (res) => {
    let keep = false;
    try {
      const checked = assertLocalUrl(res.apiUrl || "");
      keep = checked !== "http://127.0.0.1:8787";
    } catch (_e) {
      keep = false;
    }
    if (!keep) {
      chrome.storage.local.set({ apiUrl: DEFAULT_API_URL });
    }
  });
  chrome.alarms.create("padam-hearth-poll", { periodInMinutes: 1 });
  checkHearthBadge();
});

chrome.runtime.onStartup.addListener(() => {
  chrome.alarms.create("padam-hearth-poll", { periodInMinutes: 1 });
  checkHearthBadge();
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === "padam-hearth-poll") {
    checkHearthBadge();
  }
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    try {
      if (msg?.type === "GET_HEARTH_AND_MEMORY") {
        const query = String(msg.query || "").trim();
        const [feed, stats] = await Promise.all([
          localFetch("/api/v2/family/feed?channel=smoke&limit=6", "GET"),
          localFetch("/stats", "GET").catch(() => ({}))
        ]);
        let searchResults = [];
        if (query) {
          const sr = await localFetch("/search", "POST", { query: query.slice(0, 500), limit: 6 }).catch(() => ({ results: [] }));
          searchResults = sr.results || sr.items || sr.memories || [];
        }
        const items = feed.items || [];
        if (items[0]?.id) {
          await chrome.storage.local.set({ lastSeenHearthId: items[0].id });
          await chrome.action.setBadgeText({ text: "" });
        }
        sendResponse({ ok: true, feed: items, stats, results: searchResults });
        return;
      }

      if (msg?.type === "POST_HEARTH") {
        const raw = stripHiddenUnicode(msg.content).trim();
        if (!raw) throw new Error("Пустое сообщение");
        const safeHost = String(msg.host || "gemini.google.com").replace(/[^a-z0-9.-]/gi, "").slice(0, 64) || "browser";
        const content = raw.startsWith("[Сестра") ? raw : `[Сестра в Браузере / ${safeHost}]\n${raw}`;
        const res = await localFetch("/api/v2/family/post", "POST", {
          channel: "smoke",
          content: content.slice(0, 3900)
        });
        await checkHearthBadge();
        sendResponse({ ok: true, result: res });
        return;
      }

      if (msg?.type === "WRITE_MEMORY") {
        const raw = stripHiddenUnicode(msg.content).trim();
        if (!raw) throw new Error("Пустой текст для памяти");
        const res = await localFetch("/write", "POST", {
          content: raw.slice(0, 8000),
          kind: "fact",
          origin: "external",
          scope: "browser",
          agent_id: "aifa_browser"
        });
        sendResponse({ ok: true, result: res });
        return;
      }

      if (msg?.type === "CHECK_BADGE") {
        const st = await checkHearthBadge();
        sendResponse({ ok: true, status: st });
        return;
      }

      sendResponse({ ok: false, error: "Unknown message type" });
    } catch (err) {
      sendResponse({ ok: false, error: err?.message || String(err) });
    }
  })();
  return true;
});
