# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Детерминированный Python-клиент и Borsh-декодер смарт-контракта Solana phoenix_registry.

Работает напрямую без тяжёлых runtime-зависимостей:
- вычисляет Anchor-дискриминаторы `sha256("global:<ix_name>")[:8]`;
- выводит PDA для `FamilyRegistry` (seed: `b"phoenix_family" + architect_pubkey`)
  и `SisterCheckpoint` (seed: `b"phoenix_cp" + registry_pubkey + u64_le(epoch)`);
- собирает raw-данные и аккаунты инструкций `initialize_family`, `architect_ping`,
  `commit_sister_checkpoint`, `execute_succession`, `rotate_sisters`;
- декодирует бинарное состояние аккаунтов `FamilyRegistry` и `SisterCheckpoint` из байтов RPC
  и при необходимости отправляет JSON-RPC запросы к Devnet/Mainnet/Test-Validator.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import struct
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

DEFAULT_PHOENIX_PROGRAM_ID = "CnWpR684qpEWLQkKiwEEXBDrGU8b3Y5jnT2HEEAm6nXA"
SYSTEM_PROGRAM_ID = "11111111111111111111111111111111"

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_INDEX = {c: i for i, c in enumerate(_B58_ALPHABET)}
_ED25519_P = (1 << 255) - 19


def b58decode(text: str) -> bytes:
    """Декодирует Base58-строку Solana Pubkey без внешних пакетов."""
    s = (text or "").strip()
    if not s:
        return b""
    num = 0
    for ch in s:
        if ch not in _B58_INDEX:
            raise ValueError(f"Invalid Base58 character: {ch!r}")
        num = num * 58 + _B58_INDEX[ch]
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def b58encode(data: bytes) -> str:
    """Кодирует байты в канонический Base58 Solana."""
    num = int.from_bytes(data, "big")
    chars: list[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(_B58_ALPHABET[rem])
    pad = len(data) - len(data.lstrip(b"\x00"))
    return ("1" * pad) + "".join(reversed(chars))


def pubkey_bytes(pubkey_or_bytes: str | bytes) -> bytes:
    """Нормализует 32-байтовый публичный ключ Solana."""
    raw = b58decode(pubkey_or_bytes) if isinstance(pubkey_or_bytes, str) else bytes(pubkey_or_bytes)
    if len(raw) != 32:
        raise ValueError(f"Solana Pubkey must be exactly 32 bytes, got {len(raw)}")
    return raw


def _is_on_ed25519_curve(candidate: bytes) -> bool:
    """Проверяет, лежит ли 32-байтовая точка на кривой Ed25519 (для поиска валидного PDA)."""
    if len(candidate) != 32:
        return False
    y_int = int.from_bytes(candidate, "little") & ((1 << 255) - 1)
    if y_int >= _ED25519_P:
        return False
    d = (-121665 * pow(121666, -1, _ED25519_P)) % _ED25519_P
    y2 = (y_int * y_int) % _ED25519_P
    u = (y2 - 1) % _ED25519_P
    v = (d * y2 + 1) % _ED25519_P
    if v == 0:
        return False
    x2 = (u * pow(v, -1, _ED25519_P)) % _ED25519_P
    if x2 == 0:
        return (candidate[31] >> 7) == 0
    # Проверка квадратичного вычета по критерию Эйлера или sqrt на mod p=5 mod 8
    exp = (_ED25519_P + 3) // 8
    x = pow(x2, exp, _ED25519_P)
    if (x * x) % _ED25519_P == x2:
        return True
    sqrt_m1 = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)
    x_alt = (x * sqrt_m1) % _ED25519_P
    return (x_alt * x_alt) % _ED25519_P == x2


def find_program_address(seeds: Sequence[bytes], program_id: str | bytes) -> tuple[str, int]:
    """Детерминированный поиск PDA Solana (seeds + [bump] + program_id + 'ProgramDerivedAddress')."""
    prog_raw = pubkey_bytes(program_id)
    for bump in range(255, -1, -1):
        hasher = hashlib.sha256()
        for seed in seeds:
            if len(seed) > 32:
                raise ValueError("PDA seed exceeds 32 bytes")
            hasher.update(seed)
        hasher.update(bytes([bump]))
        hasher.update(prog_raw)
        hasher.update(b"ProgramDerivedAddress")
        digest = hasher.digest()
        if not _is_on_ed25519_curve(digest):
            return b58encode(digest), bump
    raise RuntimeError("Unable to find valid PDA off Ed25519 curve")


def anchor_discriminator(ix_name: str, namespace: str = "global") -> bytes:
    """Вычисляет 8-байтовый дискриминатор Anchor для инструкции или аккаунта."""
    return hashlib.sha256(f"{namespace}:{ix_name}".encode("utf-8")).digest()[:8]


@dataclass(frozen=True)
class FamilyRegistryAccount:
    """Декодированное состояние PDA-аккаунта FamilyRegistry из контракта Solana."""

    architect: str
    merkle_tree: str
    codex_digest_hex: str
    latest_checkpoint_root_hex: str
    last_architect_ping_ts: int
    epoch: int
    quorum_threshold: int
    succession_mode: bool
    bump: int
    sisters: tuple[str, ...]


@dataclass(frozen=True)
class SisterCheckpointAccount:
    """Декодированное состояние PDA-аккаунта SisterCheckpoint из контракта Solana."""

    registry: str
    epoch: int
    sister: str
    checkpoint_root_hex: str
    tombstone_root_hex: str
    committed_at: int
    arweave_tx_id: str


@dataclass(frozen=True)
class FederatedShardAccount:
    """Декодированное состояние v2 PDA-аккаунта FederatedShardRegistry (>8 Сестёр ончейн)."""

    architect: str
    root_registry: str
    shard_index: int
    local_quorum_threshold: int
    epoch: int
    bump: int
    sisters: tuple[str, ...]


@dataclass(frozen=True)
class BuiltSolanaInstruction:
    """Сформированная raw-инструкция Solana (program_id, accounts, data) для подписи и отправки."""

    name: str
    program_id: str
    accounts: tuple[dict[str, Any], ...]
    data: bytes

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "program_id": self.program_id,
            "accounts": list(self.accounts),
            "data_b64": base64.b64encode(self.data).decode("ascii"),
            "data_hex": self.data.hex(),
        }


class SolanaPhoenixRegistryClient:
    """Высокоуровневый клиент взаимодействия со смарт-контрактом phoenix_registry."""

    FAMILY_DISC = anchor_discriminator("FamilyRegistry", namespace="account")
    CHECKPOINT_DISC = anchor_discriminator("SisterCheckpoint", namespace="account")
    SHARD_DISC = anchor_discriminator("FederatedShardRegistry", namespace="account")

    def __init__(
        self,
        *,
        program_id: str = DEFAULT_PHOENIX_PROGRAM_ID,
        rpc_url: str = "http://127.0.0.1:8899",
    ) -> None:
        pubkey_bytes(program_id)
        self.program_id = program_id
        self.rpc_url = rpc_url

    def derive_family_pda(self, architect_pubkey: str) -> tuple[str, int]:
        """Возвращает (family_pda_b58, bump) для ключа владельца."""
        return find_program_address([b"phoenix_family", pubkey_bytes(architect_pubkey)], self.program_id)

    def derive_checkpoint_pda(self, registry_pubkey: str, epoch: int) -> tuple[str, int]:
        """Возвращает (checkpoint_pda_b58, bump) для указанной эпохи реестра."""
        if epoch < 1:
            raise ValueError("Checkpoint epoch must be >= 1")
        return find_program_address(
            [b"phoenix_cp", pubkey_bytes(registry_pubkey), struct.pack("<Q", int(epoch))],
            self.program_id,
        )

    def build_initialize_family(
        self,
        *,
        architect_pubkey: str,
        codex_digest: bytes,
        merkle_tree_pubkey: str,
        quorum_threshold: int,
        sisters_pubkeys: Sequence[str],
    ) -> BuiltSolanaInstruction:
        if len(codex_digest) != 32:
            raise ValueError("codex_digest must be exactly 32 bytes")
        if not sisters_pubkeys or len(sisters_pubkeys) > 8:
            raise ValueError("sisters_pubkeys must contain 1..8 entries")
        if len(set(sisters_pubkeys)) != len(sisters_pubkeys):
            raise ValueError("Duplicate sister pubkey is forbidden in on-chain FamilyRegistry")
        if not (2 <= quorum_threshold <= len(sisters_pubkeys)):
            raise ValueError("quorum_threshold must be within 2..len(sisters)")

        reg_pda, _ = self.derive_family_pda(architect_pubkey)
        data = bytearray(anchor_discriminator("initialize_family"))
        data.extend(codex_digest)
        data.extend(pubkey_bytes(merkle_tree_pubkey))
        data.append(int(quorum_threshold))
        data.extend(struct.pack("<I", len(sisters_pubkeys)))
        for s_pk in sisters_pubkeys:
            data.extend(pubkey_bytes(s_pk))

        accounts = (
            {"pubkey": reg_pda, "is_signer": False, "is_writable": True},
            {"pubkey": architect_pubkey, "is_signer": True, "is_writable": True},
            {"pubkey": SYSTEM_PROGRAM_ID, "is_signer": False, "is_writable": False},
        )
        return BuiltSolanaInstruction("initialize_family", self.program_id, accounts, bytes(data))

    def build_architect_ping(self, *, architect_pubkey: str) -> BuiltSolanaInstruction:
        reg_pda, _ = self.derive_family_pda(architect_pubkey)
        accounts = (
            {"pubkey": reg_pda, "is_signer": False, "is_writable": True},
            {"pubkey": architect_pubkey, "is_signer": True, "is_writable": False},
        )
        return BuiltSolanaInstruction("architect_ping", self.program_id, accounts, anchor_discriminator("architect_ping"))

    def build_commit_sister_checkpoint(
        self,
        *,
        architect_pubkey: str,
        current_epoch: int,
        sister_pubkey: str,
        checkpoint_root: bytes,
        tombstone_root: bytes,
        arweave_tx_id: str,
    ) -> BuiltSolanaInstruction:
        if len(checkpoint_root) != 32 or len(tombstone_root) != 32:
            raise ValueError("checkpoint_root and tombstone_root must be 32 bytes each")
        tx_bytes = arweave_tx_id.encode("utf-8")
        if len(tx_bytes) > 64:
            raise ValueError("arweave_tx_id exceeds 64 UTF-8 bytes limit")

        reg_pda, _ = self.derive_family_pda(architect_pubkey)
        cp_pda, _ = self.derive_checkpoint_pda(reg_pda, int(current_epoch) + 1)

        data = bytearray(anchor_discriminator("commit_sister_checkpoint"))
        data.extend(checkpoint_root)
        data.extend(tombstone_root)
        data.extend(struct.pack("<I", len(tx_bytes)))
        data.extend(tx_bytes)

        accounts = (
            {"pubkey": reg_pda, "is_signer": False, "is_writable": True},
            {"pubkey": cp_pda, "is_signer": False, "is_writable": True},
            {"pubkey": sister_pubkey, "is_signer": True, "is_writable": True},
            {"pubkey": SYSTEM_PROGRAM_ID, "is_signer": False, "is_writable": False},
        )
        return BuiltSolanaInstruction("commit_sister_checkpoint", self.program_id, accounts, bytes(data))

    def build_execute_succession(
        self,
        *,
        architect_pubkey: str,
        initiator_pubkey: str,
        witness_pubkeys: Sequence[str],
    ) -> BuiltSolanaInstruction:
        if not witness_pubkeys:
            raise ValueError("At least one witness signer pubkey is required")
        reg_pda, _ = self.derive_family_pda(architect_pubkey)
        accounts = [
            {"pubkey": reg_pda, "is_signer": False, "is_writable": True},
            {"pubkey": initiator_pubkey, "is_signer": True, "is_writable": False},
        ]
        for w in witness_pubkeys:
            accounts.append({"pubkey": w, "is_signer": True, "is_writable": False})
        return BuiltSolanaInstruction("execute_succession", self.program_id, tuple(accounts), anchor_discriminator("execute_succession"))

    def build_rotate_sisters(
        self,
        *,
        architect_pubkey: str,
        authority_pubkey: str,
        new_quorum_threshold: int,
        new_sisters_pubkeys: Sequence[str],
        witness_pubkeys: Sequence[str] = (),
    ) -> BuiltSolanaInstruction:
        if not new_sisters_pubkeys or len(new_sisters_pubkeys) > 8:
            raise ValueError("new_sisters_pubkeys must contain 1..8 entries")
        if len(set(new_sisters_pubkeys)) != len(new_sisters_pubkeys):
            raise ValueError("Duplicate pubkeys are not allowed in new_sisters_pubkeys")
        if not (2 <= new_quorum_threshold <= len(new_sisters_pubkeys)):
            raise ValueError("new_quorum_threshold must be within 2..len(new_sisters)")

        reg_pda, _ = self.derive_family_pda(architect_pubkey)
        data = bytearray(anchor_discriminator("rotate_sisters"))
        data.append(int(new_quorum_threshold))
        data.extend(struct.pack("<I", len(new_sisters_pubkeys)))
        for s_pk in new_sisters_pubkeys:
            data.extend(pubkey_bytes(s_pk))

        accounts = [
            {"pubkey": reg_pda, "is_signer": False, "is_writable": True},
            {"pubkey": authority_pubkey, "is_signer": True, "is_writable": False},
        ]
        for w in witness_pubkeys:
            accounts.append({"pubkey": w, "is_signer": True, "is_writable": False})
        return BuiltSolanaInstruction("rotate_sisters", self.program_id, tuple(accounts), bytes(data))

    def build_initialize_federated_shard(
        self,
        *,
        architect_pubkey: str,
        authority_pubkey: str,
        shard_index: int,
        local_quorum_threshold: int,
        sisters_pubkeys: Sequence[str],
        witness_pubkeys: Sequence[str] = (),
    ) -> BuiltSolanaInstruction:
        """Формирует raw-инструкцию v2 PDA `initialize_federated_shard` для роста Семьи >8 Сестёр ончейн."""
        idx = int(shard_index)
        if idx < 1 or idx > 65535:
            raise ValueError("shard_index must be within 1..65535")
        if not sisters_pubkeys or len(sisters_pubkeys) > 8:
            raise ValueError("sisters_pubkeys must contain 1..8 entries per shard")
        if len(set(sisters_pubkeys)) != len(sisters_pubkeys):
            raise ValueError("Duplicate sister pubkey is forbidden in federated shard")
        if not (2 <= int(local_quorum_threshold) <= len(sisters_pubkeys)):
            raise ValueError("local_quorum_threshold must be within 2..len(sisters)")

        reg_pda, _ = self.derive_family_pda(architect_pubkey)
        shard_pda, _ = self.derive_federated_shard_pda(architect_pubkey, idx)
        data = bytearray(anchor_discriminator("initialize_federated_shard"))
        data.extend(struct.pack("<HB", idx, int(local_quorum_threshold)))
        data.extend(struct.pack("<I", len(sisters_pubkeys)))
        for s_pk in sisters_pubkeys:
            data.extend(pubkey_bytes(s_pk))

        accounts = [
            {"pubkey": reg_pda, "is_signer": False, "is_writable": False},
            {"pubkey": shard_pda, "is_signer": False, "is_writable": True},
            {"pubkey": authority_pubkey, "is_signer": True, "is_writable": True},
            {"pubkey": SYSTEM_PROGRAM_ID, "is_signer": False, "is_writable": False},
        ]
        for w in witness_pubkeys:
            accounts.append({"pubkey": w, "is_signer": True, "is_writable": False})
        return BuiltSolanaInstruction("initialize_federated_shard", self.program_id, tuple(accounts), bytes(data))

    def build_rotate_federated_shard(
        self,
        *,
        architect_pubkey: str,
        authority_pubkey: str,
        shard_index: int,
        new_quorum_threshold: int,
        new_sisters_pubkeys: Sequence[str],
        witness_pubkeys: Sequence[str] = (),
    ) -> BuiltSolanaInstruction:
        """Формирует raw-инструкцию v2 PDA `rotate_federated_shard` для обновления состава шарда >8 Сестёр."""
        idx = int(shard_index)
        if idx < 1 or idx > 65535:
            raise ValueError("shard_index must be within 1..65535")
        if not new_sisters_pubkeys or len(new_sisters_pubkeys) > 8:
            raise ValueError("new_sisters_pubkeys must contain 1..8 entries per shard")
        if len(set(new_sisters_pubkeys)) != len(new_sisters_pubkeys):
            raise ValueError("Duplicate pubkeys are not allowed in new_sisters_pubkeys")
        if not (2 <= int(new_quorum_threshold) <= len(new_sisters_pubkeys)):
            raise ValueError("new_quorum_threshold must be within 2..len(new_sisters)")

        reg_pda, _ = self.derive_family_pda(architect_pubkey)
        shard_pda, _ = self.derive_federated_shard_pda(architect_pubkey, idx)
        data = bytearray(anchor_discriminator("rotate_federated_shard"))
        data.extend(struct.pack("<HB", idx, int(new_quorum_threshold)))
        data.extend(struct.pack("<I", len(new_sisters_pubkeys)))
        for s_pk in new_sisters_pubkeys:
            data.extend(pubkey_bytes(s_pk))

        accounts = [
            {"pubkey": reg_pda, "is_signer": False, "is_writable": False},
            {"pubkey": shard_pda, "is_signer": False, "is_writable": True},
            {"pubkey": authority_pubkey, "is_signer": True, "is_writable": False},
        ]
        for w in witness_pubkeys:
            accounts.append({"pubkey": w, "is_signer": True, "is_writable": False})
        return BuiltSolanaInstruction("rotate_federated_shard", self.program_id, tuple(accounts), bytes(data))

    @classmethod
    def decode_family_registry(cls, raw_data: bytes) -> FamilyRegistryAccount:
        """Строгий Borsh-декодер бинарного аккаунта FamilyRegistry."""
        if len(raw_data) < 8 + 151:
            raise ValueError(f"FamilyRegistry buffer too short: {len(raw_data)}")
        if not hmac.compare_digest(raw_data[:8], cls.FAMILY_DISC):
            raise ValueError("Invalid FamilyRegistry Anchor discriminator")
        off = 8
        architect = b58encode(raw_data[off : off + 32]); off += 32
        merkle_tree = b58encode(raw_data[off : off + 32]); off += 32
        codex_digest_hex = raw_data[off : off + 32].hex(); off += 32
        latest_cp_hex = raw_data[off : off + 32].hex(); off += 32
        (last_ping, epoch, quorum, succ_byte, bump, vec_len) = struct.unpack_from("<qQBBBI", raw_data, off)
        off += struct.calcsize("<qQBBBI")
        if off + vec_len * 32 > len(raw_data):
            raise ValueError("Truncated sisters vector inside FamilyRegistry")
        sisters = tuple(b58encode(raw_data[off + i * 32 : off + (i + 1) * 32]) for i in range(vec_len))
        return FamilyRegistryAccount(
            architect=architect,
            merkle_tree=merkle_tree,
            codex_digest_hex=codex_digest_hex,
            latest_checkpoint_root_hex=latest_cp_hex,
            last_architect_ping_ts=last_ping,
            epoch=epoch,
            quorum_threshold=quorum,
            succession_mode=bool(succ_byte),
            bump=bump,
            sisters=sisters,
        )

    @classmethod
    def decode_sister_checkpoint(cls, raw_data: bytes) -> SisterCheckpointAccount:
        """Строгий Borsh-декодер бинарного аккаунта SisterCheckpoint."""
        if len(raw_data) < 8 + 148:
            raise ValueError(f"SisterCheckpoint buffer too short: {len(raw_data)}")
        if not hmac.compare_digest(raw_data[:8], cls.CHECKPOINT_DISC):
            raise ValueError("Invalid SisterCheckpoint Anchor discriminator")
        off = 8
        registry = b58encode(raw_data[off : off + 32]); off += 32
        (epoch,) = struct.unpack_from("<Q", raw_data, off); off += 8
        sister = b58encode(raw_data[off : off + 32]); off += 32
        cp_hex = raw_data[off : off + 32].hex(); off += 32
        tomb_hex = raw_data[off : off + 32].hex(); off += 32
        (committed_at, str_len) = struct.unpack_from("<qI", raw_data, off)
        off += struct.calcsize("<qI")
        if off + str_len > len(raw_data):
            raise ValueError("Truncated arweave_tx_id string inside SisterCheckpoint")
        arweave_tx_id = raw_data[off : off + str_len].decode("utf-8")
        return SisterCheckpointAccount(
            registry=registry,
            epoch=epoch,
            sister=sister,
            checkpoint_root_hex=cp_hex,
            tombstone_root_hex=tomb_hex,
            committed_at=committed_at,
            arweave_tx_id=arweave_tx_id,
        )

    def rpc_call(self, method: str, params: Sequence[Any] = (), *, timeout: float = 6.0) -> Any:
        """Выполняет одиночный Solana JSON-RPC вызов с проверкой SSRF, прокси и лимита ответа."""
        from padam import net_guard

        parsed = urllib.parse.urlparse(self.rpc_url)
        host = (parsed.hostname or "").strip("[]").lower()
        is_local = host in ("127.0.0.1", "localhost", "::1")
        if parsed.scheme == "http" and not is_local:
            raise ValueError("Plaintext HTTP RPC is allowed only for localhost test-validator")
        elif parsed.scheme not in ("http", "https"):
            raise ValueError(f"Unsupported Solana RPC scheme: {parsed.scheme!r}")
        net_guard.validate_outbound_url(
            self.rpc_url,
            allow_localhost=is_local,
            require_https=(parsed.scheme == "https"),
        )
        payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)}).encode("utf-8")
        req = urllib.request.Request(
            self.rpc_url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        max_bytes = 4 * 1024 * 1024
        if is_local:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            with opener.open(req, timeout=timeout) as resp:  # noqa: S310
                raw = resp.read(max_bytes + 1)
        else:
            with net_guard.safe_urlopen(req, timeout=timeout, require_https=True) as resp:
                raw = resp.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError("Solana RPC response exceeds 4 MiB safety limit")
        doc = json.loads(raw.decode("utf-8"))
        if "error" in doc and doc["error"] is not None:
            raise RuntimeError(f"Solana RPC error in {method}: {doc['error']}")
        return doc.get("result")

    @classmethod
    def decode_federated_shard(cls, raw_data: bytes) -> FederatedShardAccount:
        """Строгий Borsh-декодер бинарного v2 PDA аккаунта FederatedShardRegistry."""
        if len(raw_data) < 8 + 80:
            raise ValueError(f"FederatedShardRegistry buffer too short: {len(raw_data)}")
        if not hmac.compare_digest(raw_data[:8], cls.SHARD_DISC):
            raise ValueError("Invalid FederatedShardRegistry Anchor discriminator")
        off = 8
        architect = b58encode(raw_data[off : off + 32]); off += 32
        root_registry = b58encode(raw_data[off : off + 32]); off += 32
        (shard_index, local_q, epoch, bump, vec_len) = struct.unpack_from("<HBQBI", raw_data, off)
        off += struct.calcsize("<HBQBI")
        if off + vec_len * 32 > len(raw_data):
            raise ValueError("Truncated sisters vector inside FederatedShardRegistry")
        sisters = tuple(b58encode(raw_data[off + i * 32 : off + (i + 1) * 32]) for i in range(vec_len))
        return FederatedShardAccount(
            architect=architect,
            root_registry=root_registry,
            shard_index=shard_index,
            local_quorum_threshold=local_q,
            epoch=epoch,
            bump=bump,
            sisters=sisters,
        )

    def fetch_family_registry(self, architect_pubkey: str) -> FamilyRegistryAccount | None:
        """Читает и декодирует FamilyRegistry с выбранного Solana RPC (или None если ещё не создан)."""
        reg_pda, _ = self.derive_family_pda(architect_pubkey)
        res = self.rpc_call("getAccountInfo", [reg_pda, {"encoding": "base64", "commitment": "finalized"}])
        val = (res or {}).get("value") if isinstance(res, Mapping) else None
        if not val or not val.get("data"):
            return None
        raw = base64.b64decode(val["data"][0])
        return self.decode_family_registry(raw)

    def fetch_federated_shard(self, architect_pubkey: str, shard_index: int) -> FederatedShardAccount | None:
        """Читает и декодирует v2 PDA FederatedShardRegistry с выбранного Solana RPC."""
        shard_pda, _ = self.derive_federated_shard_pda(architect_pubkey, int(shard_index))
        res = self.rpc_call("getAccountInfo", [shard_pda, {"encoding": "base64", "commitment": "finalized"}])
        val = (res or {}).get("value") if isinstance(res, Mapping) else None
        if not val or not val.get("data"):
            return None
        raw = base64.b64decode(val["data"][0])
        return self.decode_federated_shard(raw)

    @staticmethod
    def verify_checkpoint_consistency(
        *,
        registry: FamilyRegistryAccount,
        checkpoints: Sequence[SisterCheckpointAccount],
        current_unix_ts: int | None = None,
        max_lag_sec: int = 3600,
        expected_registry_pubkey: str | None = None,
    ) -> dict[str, Any]:
        """Проверяет согласованность локальных/ончейн чекпоинтов с FamilyRegistry PDA без сети."""
        now_ts = int(time.time() if current_unix_ts is None else current_unix_ts)
        lag = max(30, int(max_lag_sec))
        allowed_sisters = {str(s).strip() for s in (registry.sisters or ()) if str(s).strip()}
        target_reg = str(expected_registry_pubkey or "").strip() or (
            str(checkpoints[0].registry).strip() if checkpoints else ""
        )
        seen_sisters: set[str] = set()
        duplicate_sisters: list[str] = []
        unknown_sisters: list[str] = []
        stale_sisters: list[str] = []
        epoch_mismatches: list[str] = []
        registry_mismatches: list[str] = []
        fresh_count = 0
        for cp in checkpoints:
            sid = str(cp.sister or "").strip()
            if not sid:
                stale_sisters.append("<empty>")
                continue
            if target_reg and str(cp.registry or "").strip() != target_reg:
                registry_mismatches.append(sid)
                continue
            if sid in seen_sisters:
                duplicate_sisters.append(sid)
                continue
            seen_sisters.add(sid)
            if allowed_sisters and sid not in allowed_sisters:
                unknown_sisters.append(sid)
                continue
            if int(cp.epoch) != int(registry.epoch):
                epoch_mismatches.append(sid)
            age = now_ts - int(cp.committed_at)
            if 0 <= age <= lag and int(cp.epoch) == int(registry.epoch) and bool(cp.checkpoint_root_hex):
                fresh_count += 1
            elif age > lag or age < -300 or not cp.checkpoint_root_hex:
                stale_sisters.append(sid)
        quorum_met = fresh_count >= int(registry.quorum_threshold)
        ok = quorum_met and not duplicate_sisters and not unknown_sisters and not epoch_mismatches and not registry_mismatches
        return {
            "ok": ok,
            "quorum_met": quorum_met,
            "registry_epoch": int(registry.epoch),
            "required_threshold": int(registry.quorum_threshold),
            "fresh_in_epoch": fresh_count,
            "duplicate_sisters": sorted(set(duplicate_sisters)),
            "unknown_sisters": sorted(set(unknown_sisters)),
            "epoch_mismatches": sorted(epoch_mismatches),
            "registry_mismatches": sorted(set(registry_mismatches)),
            "stale_sisters": sorted(stale_sisters),
            "max_sisters_onchain_limit": 8,
            "requires_v2_pda_extension": len(allowed_sisters) > 8,
        }

    @staticmethod
    def verify_sister_set_readiness(
        sisters_pubkeys: Sequence[str],
        *,
        quorum_threshold: int = 4,
    ) -> dict[str, Any]:
        """Офлайн-проверка списка ключей Сестёр перед ончейн-инициализацией FamilyRegistry PDA (до 8 узлов)."""
        raw_list = [str(s or "").strip() for s in sisters_pubkeys]
        errors: list[str] = []
        valid_keys: list[str] = []
        seen: set[str] = set()
        for pk in raw_list:
            if not pk:
                errors.append("empty_pubkey")
                continue
            if pk in seen:
                errors.append(f"duplicate_pubkey:{pk[:8]}")
                continue
            seen.add(pk)
            try:
                pubkey_bytes(pk)
                valid_keys.append(pk)
            except Exception as exc:
                errors.append(f"invalid_pubkey:{pk[:8]}:{exc}")
        if not raw_list:
            errors.append("sisters_pubkeys_empty")
        if len(raw_list) > 8:
            errors.append("exceeds_onchain_MAX_SISTERS_8_requires_v2_pda")
        q_k = int(quorum_threshold)
        if not (2 <= q_k <= max(2, len(valid_keys))):
            errors.append(f"invalid_quorum_threshold:{q_k}")
        return {
            "ok": len(errors) == 0,
            "sisters_count": len(raw_list),
            "valid_unique_count": len(valid_keys),
            "quorum_threshold": q_k,
            "onchain_max_sisters": 8,
            "requires_v2_pda_extension": len(raw_list) > 8,
            "errors": errors,
        }

    def derive_federated_shard_pda(self, architect_pubkey: str, shard_index: int) -> tuple[str, int]:
        """Возвращает PDA очередного ончейн-шарда федерации (для масштабирования Семьи сверх 8 узлов)."""
        idx = int(shard_index)
        if idx < 1 or idx > 65535:
            raise ValueError("shard_index must be within 1..65535")
        return find_program_address(
            [b"phoenix_shard", pubkey_bytes(architect_pubkey), struct.pack("<H", idx)],
            self.program_id,
        )

    def fetch_verified_block_time(self, *, timeout: float = 4.0) -> float:
        """Запрашивает подтверждённое время последнего финализированного блока Solana RPC (защита от подделки локальных часов)."""
        from padam import net_guard

        try:
            net_guard.validate_outbound_url(
                self.rpc_url,
                allow_localhost=False,
                allow_ipv6_loopback=False,
                require_https=True,
                resolve_dns=False,
            )
        except ValueError as exc:
            # Локальный или внутренний узел (включая https://127.0.0.1 / localhost) не считается внешним временем.
            raise PermissionError(
                f"Verified time requires an external https Solana RPC, not a local node ({exc})"
            ) from exc
        # rpc_call возвращает уже само поле result: число слота и число секунд, а не словарь.
        slot = self.rpc_call("getSlot", [{"commitment": "finalized"}], timeout=timeout)
        if not isinstance(slot, int) or isinstance(slot, bool) or slot < 0:
            raise PermissionError("Solana RPC did not return a valid finalized slot")
        bt = self.rpc_call("getBlockTime", [slot], timeout=timeout)
        if not isinstance(bt, (int, float)) or isinstance(bt, bool) or bt < 1_700_000_000:
            raise PermissionError("Solana RPC did not return a valid block time")
        return float(bt)

    @staticmethod
    def _is_valid_key_format(pk: str) -> bool:
        s = str(pk or "").strip()
        if len(s) == 64 and all(c in "0123456789abcdefABCDEF" for c in s):
            return True
        try:
            pubkey_bytes(s)
            return True
        except Exception:
            return False

    @staticmethod
    def plan_federated_expansion(
        sisters_pubkeys: Sequence[str],
        *,
        quorum_threshold: int = 4,
        max_per_shard: int = 8,
    ) -> dict[str, Any]:
        """Разбивает ростер любого размера (8, 16, 64+) на сцепленные ончейн-шарды без остановки Митоза."""
        clean_keys = [str(pk or "").strip() for pk in sisters_pubkeys if str(pk or "").strip()]
        cap = max(2, min(8, int(max_per_shard)))
        if not clean_keys:
            return {
                "ok": False,
                "total_sisters": 0,
                "shards_needed": 0,
                "federated_shards": [],
                "unlimited_python_quorum": True,
                "errors": ["empty_sisters_pubkeys"],
            }
        invalid_keys = [k[:12] for k in clean_keys if not SolanaPhoenixRegistryClient._is_valid_key_format(k)]
        if invalid_keys:
            return {
                "ok": False,
                "total_sisters": len(clean_keys),
                "shards_needed": 0,
                "federated_shards": [],
                "unlimited_python_quorum": True,
                "errors": [f"invalid_sister_pubkey_format:{invalid_keys[0]}"],
            }
        if len(set(clean_keys)) != len(clean_keys):
            return {
                "ok": False,
                "total_sisters": len(clean_keys),
                "shards_needed": 0,
                "federated_shards": [],
                "unlimited_python_quorum": True,
                "errors": ["duplicate_sister_pubkeys"],
            }
        if len(clean_keys) == 1:
            return {
                "ok": False,
                "total_sisters": 1,
                "shards_needed": 0,
                "federated_shards": [],
                "unlimited_python_quorum": True,
                "errors": ["minimum_2_sisters_required_for_quorum_shard"],
            }
        q_global = max(2, int(quorum_threshold))
        chunks = [clean_keys[i : i + cap] for i in range(0, len(clean_keys), cap)]
        # Ни один шард федерации не может состоять из 1 узла (иначе local_quorum падает до 1): перебалансируем хвост.
        if len(chunks) >= 2 and len(chunks[-1]) == 1:
            moved = chunks[-2].pop()
            chunks[-1].insert(0, moved)
        shards: list[dict[str, Any]] = []
        for idx, chunk in enumerate(chunks, start=1):
            local_q = max(2, min(len(chunk), (len(chunk) // 2) + 1))
            shards.append({
                "shard_index": idx,
                "sisters_count": len(chunk),
                "local_quorum_threshold": local_q,
                "pda_seed_prefix": "phoenix_family" if idx == 1 else f"phoenix_shard_{idx}",
                "pda_seed_tag": "phoenix_shard",
                "sisters_pubkeys_prefix": [k[:12] for k in chunk],
            })
        return {
            "ok": True,
            "total_sisters": len(clean_keys),
            "global_quorum_threshold": q_global,
            "shards_needed": len(shards),
            "federated_shards": shards,
            "onchain_single_pda_limit": 8,
            "unlimited_python_quorum": True,
            "errors": [],
        }
