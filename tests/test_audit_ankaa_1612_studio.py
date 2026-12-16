# -*- coding: utf-8 -*-
"""Регрессия аудита 0.9.6 (16.12.2026, Анкаа), Studio / расширения: проверки, которые падали до правки.

F4   Studio ставил обновление без согласия (auto_install_enabled() == true без переменной), ключ minisign
     подписывал с пустым паролем, зашитым в desktop/sign_update_release.py и build_windows_installer.ps1.
F5   browser-padam: скрипт страницы мог нажать .click() на кнопках моста и получить память владельца в поле ввода.
F10  VS Code «Open Studio» звал несуществующий флаг --no-browser и показывал URL с токеном в уведомлении.
"""
from __future__ import annotations

import base64
import hashlib
import importlib.util
import io
import re
import secrets
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
MAIN_RS = ROOT / "desktop" / "tauri" / "src" / "main.rs"


def _fn_body(src: str, name: str) -> str:
    start = src.index(f"fn {name}(")
    end = src.index("\n}\n", start)
    return src[start:end]


# ---------------------------------------------------------------- F4: установка только по согласию

def test_f4_auto_install_is_opt_in():
    src = MAIN_RS.read_text(encoding="utf-8")
    body = _fn_body(src, "auto_install_enabled")
    assert "!matches!" not in body, "установка не должна быть включена по умолчанию"
    assert 'env_flag_on(env::var("PADAM_AUTO_UPDATE_INSTALL")' in body
    flag = _fn_body(src, "env_flag_on")
    assert "!matches!" not in flag
    for v in ('"1"', '"true"', '"yes"', '"on"'):
        assert f"Some({v})" in flag
    assert '"0"' not in flag and '"off"' not in flag


def test_f4_every_install_goes_through_one_gate():
    src = MAIN_RS.read_text(encoding="utf-8")
    check = _fn_body(src, "spawn_update_check")
    assert "let will_install = install_allowed && auto_install_enabled();" in check
    assert check.count("update.install(") == 1
    # install() стоит только внутри `if will_install {`
    assert check.index("if will_install {") < check.index("update.install(")
    # уведомление говорит правду и без согласия пишет статус «available»
    assert 'write_update_status(\n                        "available"' in check
    # команда из /overview (её ставит локальный сервер) — только проверка
    calls = re.findall(r"spawn_update_check\((?:[^()]|\([^()]*\))*\)", src)
    calls = [c for c in calls if "AppHandle" not in c]  # без объявления функции
    assert len(calls) == 4, calls
    assert calls.count("spawn_update_check(app_bg.clone(), ru, false)") == 1, calls


def _load_signer(monkeypatch, key_path: Path):
    monkeypatch.setenv("PADAM_UPDATER_KEY", str(key_path))
    spec = importlib.util.spec_from_file_location("sign_update_release_t", ROOT / "desktop" / "sign_update_release.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _write_minisign_key(mod, path: Path, password: bytes) -> bytes:
    """Ключ в формате Tauri (base64 от текста minisign) с scrypt; возвращает key id."""
    sk_obj = Ed25519PrivateKey.generate()
    seed = sk_obj.private_bytes_raw()
    pk = sk_obj.public_key().public_bytes_raw()
    key_id = secrets.token_bytes(8)
    sk = seed + pk
    cks = hashlib.blake2b(b"Ed" + key_id + sk, digest_size=32).digest()
    keynum = key_id + sk + cks
    salt = secrets.token_bytes(32)
    ops, mem = 32768, 1 << 21  # дешёвые параметры для теста (N = 1024)
    stream = mod._поток_scrypt(password, salt, ops, mem)
    enc = bytes(x ^ y for x, y in zip(keynum, stream))
    b = b"Ed" + b"Sc" + b"B2" + salt + ops.to_bytes(8, "little") + mem.to_bytes(8, "little") + enc
    text = "untrusted comment: rsign encrypted secret key\n" + base64.b64encode(b).decode() + "\n"
    path.write_text(base64.b64encode(text.encode()).decode(), encoding="utf-8")
    pub = "untrusted comment: minisign public key\n" + base64.b64encode(b"Ed" + key_id + pk).decode() + "\n"
    Path(str(path) + ".pub").write_text(base64.b64encode(pub.encode()).decode(), encoding="utf-8")
    return key_id


def test_f4_signer_needs_a_password(monkeypatch, tmp_path):
    key = tmp_path / "padam-studio.key"
    mod = _load_signer(monkeypatch, key)
    _write_minisign_key(mod, key, b"correct horse")
    exe = tmp_path / "PADAM_setup.exe"
    exe.write_bytes(b"MZ" + secrets.token_bytes(512))
    monkeypatch.setattr(sys, "stdin", io.StringIO(""))  # не терминал

    monkeypatch.delenv("TAURI_SIGNING_PRIVATE_KEY_PASSWORD", raising=False)
    with pytest.raises(SystemExit, match="TAURI_SIGNING_PRIVATE_KEY_PASSWORD"):
        mod.пароль_ключа()
    monkeypatch.setenv("TAURI_SIGNING_PRIVATE_KEY_PASSWORD", "")
    with pytest.raises(SystemExit, match="пустой пароль"):
        mod.пароль_ключа()
    assert mod.пароль_ключа(разрешить_пустой=True) == b""
    monkeypatch.setenv("TAURI_SIGNING_PRIVATE_KEY_PASSWORD", "wrong")
    with pytest.raises(SystemExit, match="неверный пароль"):
        mod.подписать(exe, mod.пароль_ключа())
    monkeypatch.setenv("TAURI_SIGNING_PRIVATE_KEY_PASSWORD", "correct horse")
    sig = mod.подписать(exe, mod.пароль_ключа())
    assert mod.проверить(exe, sig) is True


def test_f4_set_password_keeps_the_same_key(monkeypatch, tmp_path):
    key = tmp_path / "padam-studio.key"
    mod = _load_signer(monkeypatch, key)
    key_id = _write_minisign_key(mod, key, b"")
    before = key.read_bytes()
    new_file = mod.сменить_пароль(key, b"", b"n3w-pass")
    assert key.read_bytes() == before, "старый файл не трогается"
    monkeypatch.setattr(mod, "КЛЮЧ", new_file)
    kid, _ = mod.закрытый(b"n3w-pass")
    assert kid == key_id
    exe = tmp_path / "a.exe"
    exe.write_bytes(b"x" * 100)
    assert mod.проверить(exe, mod.подписать(exe, b"n3w-pass")) is True
    with pytest.raises(SystemExit, match="неверный пароль"):
        mod.закрытый(b"")
    with pytest.raises(SystemExit, match="уже есть"):
        mod.сменить_пароль(key, b"", b"other")


def test_f4_no_hardcoded_empty_password():
    signer = (ROOT / "desktop" / "sign_update_release.py").read_text(encoding="utf-8")
    assert 'пароль: bytes = b""' not in signer
    assert "C:/Users/Admin" not in signer
    ps1 = (ROOT / "desktop" / "build_windows_installer.ps1").read_text(encoding="utf-8-sig")
    assert not re.search(r'TAURI_SIGNING_PRIVATE_KEY_PASSWORD\s*=\s*""', ps1)
    assert "Read-Host -AsSecureString" in ps1
    wf = (ROOT / ".github" / "workflows" / "desktop-build.yml").read_text(encoding="utf-8")
    assert "secrets.TAURI_SIGNING_PRIVATE_KEY_PASSWORD" in wf


# ---------------------------------------------------------------- F10: VS Code «Open Studio»

def test_f10_vscode_open_studio_uses_real_flag_and_hides_token():
    js = (ROOT / "extensions" / "vscode-padam" / "extension.js").read_text(encoding="utf-8")
    assert '"--no-browser"' not in js
    assert '["studio", "--no-open"]' in js
    assert "spawn(" in js
    from padam import cli  # noqa: F401  — флаг должен существовать у настоящего CLI
    import subprocess
    out = subprocess.run([sys.executable, "-m", "padam", "studio", "--help"], capture_output=True, text=True, timeout=120)
    assert "--no-open" in out.stdout
    # URL с токеном не попадает в уведомление
    assert not re.search(r"show(Information|Warning|Error)Message\([^)]*\burl\b", js)


# ---------------------------------------------------------------- F5: кнопки моста только от пользователя

def test_f5_browser_bridge_buttons_need_trusted_events_and_confirmation():
    js = (ROOT / "extensions" / "browser-padam" / "content_gemini.js").read_text(encoding="utf-8")
    assert "if (!event || !event.isTrusted) return;" in js
    handlers = re.findall(r"(\w+)\.onclick\s*=\s*([^\n]*)", js)
    assert {h for h, _ in handlers} == {"btnPull", "btnSendHearth", "btnSaveMem", "toggleBtn"}
    for name, rhs in handlers:
        assert rhs.startswith("trustedOnly("), f"{name}.onclick без проверки isTrusted"
    assert 'attachShadow({ mode: "closed" })' in js
    assert 'document.body.appendChild(dock)' not in js
    pull = js[js.index("btnPull.onclick"):js.index("btnSendHearth.onclick")]
    assert pull.index("confirmPaste(") < pull.index("setInputText(")
    # ни одна кнопка не вешается через addEventListener в обход trustedOnly
    assert "addEventListener(\"click\"" not in js
