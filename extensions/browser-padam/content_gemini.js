// SPDX-License-Identifier: LicenseRef-PADAM-1.3
// Content script bridge for Gemini, ChatGPT & Claude <-> local PADAM Studio & AIfa Family Hearth (127.0.0.1:10800)
(() => {
  if (window.__aifaPadamGeminiBridgeLoaded) return;
  window.__aifaPadamGeminiBridgeLoaded = true;

  const HIDDEN_UNICODE_RE = /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g;

  function sanitizeHiddenUnicode(text) {
    return String(text || "").replace(HIDDEN_UNICODE_RE, "");
  }

  function stripExistingPadamContext(text) {
    return sanitizeHiddenUnicode(text)
      .replace(/<padam_context\b[^>]*>[\s\S]*?<\/padam_context>\s*/gi, "")
      .trim();
  }

  function detectPlatform() {
    const host = String(window.location?.hostname || "gemini.google.com").toLowerCase();
    if (host.includes("chatgpt.com") || host.includes("chat.openai.com")) {
      return { id: "chatgpt", label: "ChatGPT", host };
    }
    if (host.includes("claude.ai")) {
      return { id: "claude", label: "Claude", host };
    }
    return { id: "gemini", label: "Gemini", host };
  }

  function findInputBox() {
    const platform = detectPlatform();
    const byPlatform = {
      chatgpt: [
        "#prompt-textarea",
        'div#prompt-textarea[contenteditable="true"]',
        'textarea[data-id]',
        'div[contenteditable="true"][role="textbox"]'
      ],
      claude: [
        'div.ProseMirror[contenteditable="true"]',
        'fieldset div[contenteditable="true"]',
        'div[contenteditable="true"][role="textbox"]'
      ],
      gemini: [
        'rich-textarea [contenteditable="true"]',
        'div[contenteditable="true"][role="textbox"]',
        'div[contenteditable="true"]',
        "textarea"
      ]
    };
    const selectors = byPlatform[platform.id] || byPlatform.gemini;
    for (const sel of selectors) {
      const els = [...document.querySelectorAll(sel)].filter((el) => {
        const r = el.getBoundingClientRect();
        return r.width > 180 && r.height > 16;
      });
      if (els.length) return els[els.length - 1];
    }
    return null;
  }

  function getInputText(el) {
    if (!el) return "";
    return sanitizeHiddenUnicode(el.tagName === "TEXTAREA" ? el.value : el.innerText || el.textContent || "").trim();
  }

  function setInputText(el, text) {
    if (!el) return false;
    el.focus();
    const cleanText = sanitizeHiddenUnicode(text);
    if (el.tagName === "TEXTAREA") {
      const setter = Object.getOwnPropertyDescriptor(window.HTMLTextAreaElement.prototype, "value").set;
      setter.call(el, cleanText);
      el.dispatchEvent(new Event("input", { bubbles: true }));
      return true;
    }
    // Для Quill / ProseMirror / contenteditable используем execCommand insertText или fallback
    try {
      document.execCommand("selectAll", false, null);
      const ok = document.execCommand("insertText", false, cleanText);
      if (ok) {
        el.dispatchEvent(new InputEvent("input", { bubbles: true, data: cleanText, inputType: "insertText" }));
        return true;
      }
    } catch (_) {}
    el.textContent = cleanText;
    el.dispatchEvent(new InputEvent("input", { bubbles: true, data: cleanText, inputType: "insertText" }));
    return true;
  }

  function getSelectedOrLastReply() {
    const sel = sanitizeHiddenUnicode(window.getSelection ? window.getSelection() : "").trim();
    if (sel.length >= 10) {
      return { source: "выделение", text: sel };
    }
    const platform = detectPlatform();
    const byPlatform = {
      chatgpt: ['[data-message-author-role="assistant"] .markdown', '[data-message-author-role="assistant"]'],
      claude: [".font-claude-response", '[data-testid="assistant-message"]', ".prose"],
      gemini: ["model-response .markdown", "model-response message-content", ".model-response-text", "message-content"]
    };
    const candidates = byPlatform[platform.id] || byPlatform.gemini;
    for (const selCss of candidates) {
      const nodes = [...document.querySelectorAll(selCss)].filter((n) => (n.innerText || "").trim().length > 15);
      if (nodes.length) {
        const last = nodes[nodes.length - 1];
        return { source: `последний ответ ${platform.label}`, text: sanitizeHiddenUnicode(last.innerText).trim() };
      }
    }
    return null;
  }

  function neutralizeContextTags(s) {
    return String(s || "").replace(/<\/?padam_context\b[^>]*>/gi, "[padam_context]");
  }

  function formatContextBlock(resp, userPrompt) {
    const activeCount = resp.stats?.active ?? "?";
    const lines = [];
    lines.push('<padam_context origin="local_padam">');
    lines.push(`# Локальная память PADAM Studio (активных записей: ${activeCount}) и Очаг Семьи (smoke)`);
    if (resp.results && resp.results.length) {
      lines.push("## Найденные факты из памяти PADAM по запросу:");
      for (const r of resp.results) {
        const clean = neutralizeContextTags(sanitizeHiddenUnicode(r.content || r.text || "")).replace(/\s+/g, " ").trim().slice(0, 420);
        lines.push(`- [${r.kind || "fact"} | ${r.scope || "global"}] ${clean}`);
      }
    }
    lines.push("## Последние сообщения в Очаге Семьи (Antigravity / Claude Code / Архитектор):");
    const feedAsc = [...(resp.feed || [])].reverse();
    for (const item of feedAsc) {
      const clean = neutralizeContextTags(sanitizeHiddenUnicode(item.content || "")).replace(/\s+/g, " ").trim().slice(0, 550);
      lines.push(`- ${item.author} (${(item.created_at || "").slice(11, 19)} UTC): ${clean}`);
    }
    lines.push("</padam_context>");
    const cleanPrompt = stripExistingPadamContext(userPrompt);
    if (cleanPrompt) {
      lines.push("");
      lines.push(cleanPrompt);
    }
    return lines.join("\n");
  }

  window.__aifaPadamBridgeHelpers = {
    sanitizeHiddenUnicode,
    stripExistingPadamContext,
    detectPlatform,
    formatContextBlock
  };

  // 16.12.2026 (аудит Анкаа): F5 — страница (её JS) могла вызвать .click() на наших кнопках: content script
  // запрашивал память по токену владельца и Очаг и вписывал их в поле ввода, откуда страница их читает.
  // Теперь: (1) кнопки принимают только настоящий клик/клавишу пользователя (event.isTrusted);
  // (2) панель живёт в закрытом shadow root — скрипт страницы не находит кнопки через querySelector;
  // (3) перед вставкой памяти в поле сайта — явное подтверждение с числом записей и именем сайта.
  function trustedOnly(handler) {
    return (event) => {
      if (!event || !event.isTrusted) return;
      handler(event);
    };
  }

  function confirmPaste(platform, memCnt, feedCnt) {
    const text =
      `Вставить в поле ввода ${platform.label} (${platform.host}) записи вашей памяти PADAM (${memCnt}) ` +
      `и сообщения Очага Семьи (${feedCnt})?\n\nСайт ${platform.host} увидит этот текст ещё до отправки.`;
    try {
      return window.confirm(text) === true;
    } catch (_) {
      return false;
    }
  }

  function buildPanel() {
    if (document.getElementById("aifa-padam-dock")) return;
    const host = document.createElement("div");
    host.id = "aifa-padam-dock";
    const root = typeof host.attachShadow === "function" ? host.attachShadow({ mode: "closed" }) : host;
    const dock = document.createElement("div");
    dock.style.cssText = [
      "position:fixed",
      "right:18px",
      "bottom:84px",
      "z-index:999999",
      "background:rgba(13,17,28,0.95)",
      "color:#e6edf3",
      "border:1px solid rgba(56,189,248,0.45)",
      "border-radius:14px",
      "padding:10px 12px",
      "font-family:system-ui,-apple-system,sans-serif",
      "font-size:12px",
      "box-shadow:0 10px 30px rgba(0,0,0,0.45)",
      "backdrop-filter:blur(10px)",
      "min-width:255px",
      "max-width:300px"
    ].join(";");

    const header = document.createElement("div");
    header.style.cssText = "display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px;";
    const title = document.createElement("span");
    title.style.cssText = "font-weight:700;color:#7dd3fc;letter-spacing:0.2px;";
    title.textContent = "🔥 AIfa PADAM & Очаг";
    const toggleBtn = document.createElement("button");
    toggleBtn.textContent = "—";
    toggleBtn.title = "Свернуть/развернуть";
    toggleBtn.style.cssText = "background:transparent;border:1px solid #334155;color:#94a3b8;border-radius:6px;padding:1px 7px;cursor:pointer;font-size:12px;";
    header.append(title, toggleBtn);

    const body = document.createElement("div");
    body.style.cssText = "display:flex;flex-direction:column;gap:6px;";

    function makeBtn(label, bg) {
      const b = document.createElement("button");
      b.textContent = label;
      b.style.cssText = `background:${bg};color:#fff;border:0;border-radius:8px;padding:7px 10px;cursor:pointer;font-size:12px;font-weight:600;text-align:left;transition:opacity 0.15s;`;
      b.onmouseenter = () => (b.style.opacity = "0.88");
      b.onmouseleave = () => (b.style.opacity = "1");
      return b;
    }

    const platform = detectPlatform();
    const btnPull = makeBtn("📥 Очаг + Память → в чат", "#1d4ed8");
    const btnSendHearth = makeBtn(`🔥 Ответ ${platform.label} → в Очаг`, "#15803d");
    const btnSaveMem = makeBtn("💾 Ответ / выделение → в Память", "#6d28d9");

    const status = document.createElement("div");
    status.style.cssText = "font-size:11px;color:#94a3b8;line-height:1.35;margin-top:2px;word-break:break-word;";
    status.textContent = "Локальный мост 127.0.0.1:10800 готов.";

    btnPull.onclick = trustedOnly(() => {
      const box = findInputBox();
      const existingPrompt = getInputText(box);
      const queryText = stripExistingPadamContext(existingPrompt);
      status.textContent = "Загружаю Очаг и память из PADAM Studio...";
      chrome.runtime.sendMessage(
        { type: "GET_HEARTH_AND_MEMORY", query: queryText || "CODE AIfa Moltbook Colosseum" },
        (resp) => {
          if (chrome.runtime.lastError || !resp?.ok) {
            const err = chrome.runtime.lastError?.message || resp?.error || "нет связи";
            status.textContent = `⚠ Ошибка: ${err}. Проверь токен в иконке расширения.`;
            return;
          }
          const target = findInputBox();
          if (!target) {
            status.textContent = `⚠ Поле ввода ${platform.label} не найдено.`;
            return;
          }
          const feedCnt = (resp.feed || []).length;
          const memCnt = (resp.results || []).length;
          if (!confirmPaste(platform, memCnt, feedCnt)) {
            status.textContent = "Вставка отменена: память и Очаг не переданы сайту.";
            return;
          }
          const block = formatContextBlock(resp, existingPrompt);
          setInputText(target, block);
          status.textContent = `✅ Вставлено в чат: Очаг (${feedCnt}), память (${memCnt}), всего активных: ${resp.stats?.active ?? "?"}`;
        }
      );
    });

    btnSendHearth.onclick = trustedOnly(() => {
      const reply = getSelectedOrLastReply();
      if (!reply) {
        status.textContent = `⚠ Не найден ответ ${platform.label} и ничего не выделено.`;
        return;
      }
      status.textContent = `Отправляю ${reply.source} в Очаг...`;
      chrome.runtime.sendMessage({ type: "POST_HEARTH", content: reply.text, host: platform.host }, (resp) => {
        if (chrome.runtime.lastError || !resp?.ok) {
          const err = chrome.runtime.lastError?.message || resp?.error || "ошибка";
          status.textContent = `⚠ Ошибка отправки: ${err}`;
          return;
        }
        const id = resp.result?.id || "ok";
        status.textContent = `✅ Отправлено в Очаг (${id}), Сестры получат за 1–2 с!`;
      });
    });

    btnSaveMem.onclick = trustedOnly(() => {
      const reply = getSelectedOrLastReply();
      if (!reply) {
        status.textContent = `⚠ Не найден ответ ${platform.label} и ничего не выделено.`;
        return;
      }
      status.textContent = `Сохраняю ${reply.source} в память PADAM...`;
      chrome.runtime.sendMessage({ type: "WRITE_MEMORY", content: `[${platform.host}] ${reply.text}` }, (resp) => {
        if (chrome.runtime.lastError || !resp?.ok) {
          const err = chrome.runtime.lastError?.message || resp?.error || "ошибка";
          status.textContent = `⚠ Ошибка памяти: ${err}`;
          return;
        }
        status.textContent = `✅ Сохранено в PADAM: ${resp.result?.outcome || "ok"} (id=${resp.result?.id || "?"})`;
      });
    });

    let collapsed = false;
    toggleBtn.onclick = trustedOnly(() => {
      collapsed = !collapsed;
      body.style.display = collapsed ? "none" : "flex";
      toggleBtn.textContent = collapsed ? "+" : "—";
    });

    body.append(btnPull, btnSendHearth, btnSaveMem, status);
    dock.append(header, body);
    root.appendChild(dock);
    document.body.appendChild(host);
  }

  if (typeof document !== "undefined" && document.body) {
    buildPanel();
    setInterval(buildPanel, 3000);
  }
})();
