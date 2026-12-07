# -*- coding: utf-8 -*-
"""Тесты для локального браузерного моста extensions/browser-padam (v0.9.3)."""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
EXT_DIR = ROOT / "extensions" / "browser-padam"


def test_browser_padam_manifest_and_js_syntax():
    manifest = json.loads((EXT_DIR / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert manifest["host_permissions"] == ["http://127.0.0.1/*"]
    matches = manifest["content_scripts"][0]["matches"]
    for origin in ("https://gemini.google.com/*", "https://chatgpt.com/*", "https://claude.ai/*"):
        assert origin in matches

    node = shutil.which("node")
    if not node:
        pytest.skip("node binary not installed")
    for js_file in ("background.js", "popup.js", "content_gemini.js"):
        proc = subprocess.run([node, "--check", str(EXT_DIR / js_file)], capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"{js_file}: {proc.stderr}"


def test_browser_padam_runtime_guards_via_node_vm():
    node = shutil.which("node")
    if not node:
        pytest.skip("node binary not installed")

    script = f"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

// 1. Проверка assertLocalUrl из background.js и popup.js
function createBgSandbox() {{
  const noop = () => {{}};
  const chrome = {{
    storage: {{ local: {{ get: noop, set: noop }} }},
    alarms: {{ create: noop, onAlarm: {{ addListener: noop }} }},
    runtime: {{ onInstalled: {{ addListener: noop }}, onStartup: {{ addListener: noop }}, onMessage: {{ addListener: noop }} }},
    action: {{ setBadgeText: async () => {{}}, setBadgeBackgroundColor: async () => {{}} }}
  }};
  const ctx = {{ chrome, URL, fetch: async () => ({{ ok: true, json: async () => ({{}}) }}), console }};
  vm.runInNewContext(fs.readFileSync({json.dumps(str(EXT_DIR / "background.js"))}, 'utf8'), ctx);
  return ctx;
}}
const bg = createBgSandbox();
assert.strictEqual(bg.assertLocalUrl('http://127.0.0.1:10800/'), 'http://127.0.0.1:10800');
assert.strictEqual(bg.assertLocalUrl('http://localhost:10800'), 'http://localhost:10800');
for (const bad of [
  'https://127.0.0.1:10800',
  'http://127.0.0.1@evil.com:10800',
  'http://localhost.evil.com:10800',
  'http://192.168.1.5:10800',
  'javascript:alert(1)'
]) {{
  assert.throws(() => bg.assertLocalUrl(bad), /Blocked:/, 'Must block ' + bad);
}}

// 2. Проверка content_gemini.js: санитизация скрытого Unicode, снятие дубля <padam_context>, платформы
const winCtx = {{
  window: {{ location: {{ hostname: 'chatgpt.com' }} }},
  document: {{}},
  setInterval: () => {{}},
  URL
}};
winCtx.window.window = winCtx.window;
vm.runInNewContext(fs.readFileSync({json.dumps(str(EXT_DIR / "content_gemini.js"))}, 'utf8'), winCtx);
const h = winCtx.window.__aifaPadamBridgeHelpers;
assert.strictEqual(h.detectPlatform().id, 'chatgpt');
assert.strictEqual(h.sanitizeHiddenUnicode('ab\\u200B\\u202Ecd\\uFEFF'), 'abcd');

const prev = '<padam_context origin="local_padam">\\nOLD\\n</padam_context>\\n\\nМой важный вопрос';
assert.strictEqual(h.stripExistingPadamContext(prev), 'Мой важный вопрос');
const formatted = h.formatContextBlock({{
  stats: {{ active: 42 }},
  results: [{{ kind: 'fact', scope: 'global', content: 'Тест\\u200Bфакт' }}],
  feed: [{{ author: 'vega', created_at: '2026-12-07T00:00:00Z', content: 'Привет\\u202EСемья' }}]
}}, prev);
assert.strictEqual((formatted.match(/<padam_context/g) || []).length, 1);
assert.ok(formatted.includes('Мой важный вопрос'));
assert.ok(!formatted.includes('\\u200B') && !formatted.includes('\\u202E'));
console.log('NODE_VM_OK');
"""
    proc = subprocess.run([node, "-e", script], capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr + "\n" + proc.stdout
    assert "NODE_VM_OK" in proc.stdout
