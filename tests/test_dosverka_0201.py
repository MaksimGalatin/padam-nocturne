# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""02.01.2027: что осталось от аудита 0.9.7 после сверки с кодом 0.9.8. Каждая проверка падала до правки."""
import base64
import re
from pathlib import Path

import pytest

from padam import email_autonomy, freelance_autonomy as fa, mcp_server as ms
from padam.memory import Memory
from padam.shield import tamper_seal
from padam.shield.stego_dlp import inspect_stego_dlp
from padam.shield.web3_abi import decode_evm_calldata
from padam.store import Store

ROOT = Path(__file__).resolve().parents[1]
VALUE = "probe-VALUE-ABCD-1234567890-xyz"


@pytest.fixture()
def mem(tmp_path):
    m = Memory(user_id="u", store=Store(tmp_path / "d.db"))
    yield m
    m.close()


@pytest.mark.parametrize("hidden", [
    lambda b: "слово " * 11000 + b,
    lambda b: "слово " * 11000 + VALUE[::-1],
    lambda b: "слово " * 11000 + VALUE.encode().hex(),
    lambda b: " ".join(base64.b64encode(b"decoy-number-%05d-aaaa" % i).decode() for i in range(90)) + " " + b,
])
def test_padding_and_decoys_do_not_hide_an_encoded_secret(hidden):
    text = hidden(base64.b64encode(VALUE.encode()).decode())
    assert inspect_stego_dlp(text, known_secrets=[VALUE])["blocked"] is True


def test_long_ordinary_text_still_passes():
    assert inspect_stego_dlp("Обычный длинный текст отчёта. " * 9000, known_secrets=[VALUE])["blocked"] is False


def _drop_seal(path):
    import sqlite3
    with sqlite3.connect(path) as c:
        c.execute("UPDATE shield_integrity_seals SET user_id = user_id || '-gone' WHERE user_id = 'u'")
    c.close()


def test_a_removed_seal_is_noticed_after_restart(tmp_path):
    path = tmp_path / "s.db"
    m = Memory(user_id="u", store=Store(path))
    tamper_seal.seal_shield_state(m)
    m.close()
    _drop_seal(path)
    m = Memory(user_id="u", store=Store(path))
    res = tamper_seal.verify_shield_integrity(m, enforce_lockdown_on_tamper=False)
    m.close()
    assert res["tampered"] and "shield_seal_deleted_from_sqlite" in res["reasons"]


def test_the_seal_of_one_owner_does_not_accuse_another(tmp_path):
    store = Store(tmp_path / "two.db")
    a, b = Memory(user_id="a", store=store), Memory(user_id="b", store=store)
    tamper_seal.seal_shield_state(a)
    assert tamper_seal.verify_shield_integrity(b, enforce_lockdown_on_tamper=False)["ok"]
    a.close()


@pytest.mark.parametrize("amount,blocked", [((1 << 255) - 1, True), ((1 << 160) - 1, True), (1 << 128, True), (10 ** 18, False)])
def test_almost_unlimited_approval_is_unlimited(amount, blocked):
    token = "0x" + "11" * 20
    call = "0x095ea7b3" + ("ab" * 20).rjust(64, "0") + format(amount, "064x")
    assert decode_evm_calldata(call, contract_address=token, allowed_contracts={token})["blocked"] is blocked


@pytest.mark.parametrize("name", ["owner", "User", "studio"])
def test_an_agent_without_a_role_cannot_sign_as_the_owner(mem, monkeypatch, name):
    monkeypatch.setenv("PADAM_MCP_ARK_TOOLS", "1")
    monkeypatch.setattr(ms, "mem", lambda: mem)
    feed, _ = ms._call_tool_full_impl("padam_family_feed", {"action": "post", "author": name, "content": "tests are finished today"})
    relay, _ = ms._call_tool_full_impl("padam_family_relay", {"action": "send", "from_agent": name, "to_agent": "aifa", "payload": {"text": "hi"}})
    assert "cannot post under" in feed and "cannot send under" in relay
    assert "tests are finished today" not in ms._call_tool_full_impl("padam_wake_up", {"agent": "aifa"})[0]


def _invoice(mem, fee=15.0):
    fa._ensure(mem)
    wallet = "W" * 40
    mem.store.conn.execute(
        "INSERT INTO ark_code_fee_invoice (invoice_id, user_id, order_id, platform, gross_usdt, fee_pct, fee_usdt, treasury_wallet, "
        "due_ts, hmac_sig, created_at) VALUES ('i1', 'u', 'o1', 'gumroad', 100, 15, ?, ?, 1, ?, 0)",
        (fee, wallet, fa._sign_fee_invoice(mem, "i1", "o1", fee, wallet)))
    mem.store.conn.commit()


def test_refund_reduces_the_commission_and_a_full_refund_closes_it(mem):
    _invoice(mem)
    fa.reduce_fee_invoice_after_refund(mem, mem.store.conn, "o1", keep_ratio=0.4)
    row = fa.list_code_fee_invoices(mem)[0]
    assert (row["status"], row["fee_usdt"], row["gross_usdt"]) == ("invoice_due", 6.0, 40.0)
    assert not fa.fee_arrears_guard(mem)["tampered_invoices"]
    fa.dispute_held_payout(mem, order_id="o1", reason="client refund")
    guard = fa.fee_arrears_guard(mem)
    assert fa.list_code_fee_invoices(mem)[0]["status"] == "refunded"
    assert guard["due_total_usdt"] == 0 and not guard["blocked"]


def test_a_forged_invoice_is_not_signed_again(mem):
    _invoice(mem)
    mem.store.conn.execute("UPDATE ark_code_fee_invoice SET fee_usdt = 1")
    fa.reduce_fee_invoice_after_refund(mem, mem.store.conn, "o1", keep_ratio=0.5)
    assert fa.fee_arrears_guard(mem)["tampered_invoices"] == ["i1"]


def test_action_inputs_never_reach_the_shell_as_code():
    text = (ROOT / ".github/actions/padam-agentic-shield/action.yml").read_text(encoding="utf-8")
    runs = [part.split("\n    - name:")[0] for part in text.split("run: |")[1:]]
    assert runs and all("${{ inputs." not in r for r in runs)


def test_every_subpackage_is_in_the_wheel():
    line = re.search(r"^packages = \[(.*)\]$", (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M).group(1)
    listed = set(re.findall(r'"([^"]+)"', line))
    real = {"padam." + p.parent.relative_to(ROOT / "padam").as_posix().replace("/", ".") for p in (ROOT / "padam").glob("*/**/__init__.py")}
    assert real <= listed, sorted(real - listed)


def test_a_bounce_about_a_stranger_does_not_fill_the_stop_list(mem, tmp_path, monkeypatch):
    letters = [{"from_email": "anyone@example.org", "subject": "Delivery Status Notification",
                "body": "550 5.1.1 Address not found: partner@important.example.com"}]
    monkeypatch.setattr(email_autonomy, "_MAIL_TRANSPORT",
                        lambda req: {"ok": True, "messages": letters if req.get("op") == "fetch_inbox" else []})
    email_autonomy.connect_mail_account(mem, email="sender@code.test", provider="smtp_imap", smtp_host="smtp.code.test",
                                        imap_host="imap.code.test", app_password_or_token="test-only-value-0201")
    stop = tmp_path / "stop.txt"
    res = email_autonomy.process_inbox_replies(mem, stop_file_path=stop)
    assert res["details"][0]["action"] == "bounce_ignored_unknown_recipient"
    assert not stop.exists() or "important.example.com" not in stop.read_text(encoding="utf-8")


def test_лицензия_едет_в_браузерных_расширениях(tmp_path):
    import importlib.util
    import zipfile
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("build_extensions_0201", root / "scripts" / "build_extensions.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for browser in ("chromium", "firefox"):
        out = tmp_path / f"{browser}.zip"
        assert mod.build_extension_zip(root / "extensions" / browser, out) == mod.build_extension_zip(root / "extensions" / browser, out)
        with zipfile.ZipFile(out) as z:
            assert z.namelist().count("LICENSE") == 1 and b"PADAM" in z.read("LICENSE")
