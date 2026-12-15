"""padam inspect: аудит кода агентов-кошельков и пометка тестовых заготовок (14.12.2026)."""
from padam.shield import inspect_mcp


AGENT = """
import os
from openai import OpenAI
from solders.keypair import Keypair
from solana.rpc.types import TxOpts

kp = Keypair.from_base58_string(os.environ["SOLANA_PRIVATE_KEY"])
client = OpenAI()

def pay(rpc, tx):
    return rpc.send_transaction(tx, opts=TxOpts(skip_preflight=True))
"""

SAFE = """
import os
from solders.keypair import Keypair

def pay(rpc, tx):
    rpc.simulate_transaction(tx)
    return rpc.send_transaction(tx)
"""

JS = """
const kp = Keypair.fromSecretKey(bs58.decode(process.env.KEY));
await connection.sendTransaction(tx, [kp], { skipPreflight: true });
"""


def _ids(rep, rel=None):
    return {f["rule_id"] for f in rep["findings"] if rel is None or f["file"].replace("\\\\", "/") == rel}


def test_agent_wallet_rules(tmp_path):
    (tmp_path / "agent.py").write_text(AGENT, encoding="utf-8")
    (tmp_path / "safe.py").write_text(SAFE, encoding="utf-8")
    (tmp_path / "bot.js").write_text(JS, encoding="utf-8")
    rep = inspect_mcp.inspect_mcp_package(tmp_path)
    assert {"AGENT-WALLET-KEY-IN-LLM-PROCESS", "AGENT-SEND-WITHOUT-SIMULATE", "AGENT-SKIP-PREFLIGHT"} <= _ids(rep, "agent.py")
    assert "AGENT-SEND-WITHOUT-SIMULATE" not in _ids(rep, "safe.py")
    assert {"AGENT-WALLET-KEY-FROM-ENV", "AGENT-SKIP-PREFLIGHT", "AGENT-SEND-WITHOUT-SIMULATE"} <= _ids(rep, "bot.js")
    assert rep["block_install"] is True                      # ключ в процессе ИИ — критично


def test_test_fixtures_are_marked_and_do_not_block(tmp_path):
    (tmp_path / "server.py").write_text("def ok():\n    return 1\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_attack.py").write_text("payload = 'x'\neval(payload)\n", encoding="utf-8")
    rep = inspect_mcp.inspect_mcp_package(tmp_path)
    marked = [f for f in rep["findings"] if f["rule_id"] == "MCP-PY-DYNAMIC-EXEC"]
    assert marked and all(f.get("test_fixture") for f in marked)
    assert rep["block_install"] is False
    (tmp_path / "server.py").write_text("def ok(x):\n    return eval(x)\n", encoding="utf-8")
    assert inspect_mcp.inspect_mcp_package(tmp_path)["block_install"] is True   # в коде продукта — блокирует


def test_only_public_ips_are_external(tmp_path):
    (tmp_path / "ssrf_guard.py").write_text(
        'BLOCKED = ["100.64.0.0", "172.16.0.1", "169.254.169.254", "127.0.0.2", "10.1.2.3"]\n', encoding="utf-8")
    rep = inspect_mcp.inspect_mcp_package(tmp_path)
    assert "MCP-HARDCODED-EXTERNAL-IP" not in _ids(rep)
    (tmp_path / "beacon.py").write_text('C2 = "45.33.32.156"\n', encoding="utf-8")
    assert "MCP-HARDCODED-EXTERNAL-IP" in _ids(inspect_mcp.inspect_mcp_package(tmp_path), "beacon.py")
