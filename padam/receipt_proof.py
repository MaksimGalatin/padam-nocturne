# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Квитанция забвения, которую можно проверить без PADAM: деревья Меркла до и после стирания и подпись Ed25519.

Что проверяется по одному файлу квитанции:
1. Подпись. Тело квитанции записано в каноническом виде JSON (RFC 8785) и подписано ключом владельца этой памяти.
2. Переход «до → после». Корень дерева до стирания превращается в корень после стирания, если заменить только листья
   перечисленных записей. Любая другая изменённая, добавленная или пропавшая запись дала бы другой корень.
3. Обязательство. Кому владелец покажет текст и соль, тот убедится, что стёрта именно эта запись: её лист «до»
   построен из обязательства, которое стоит в квитанции.

Чего нет: независимого свидетеля. Время и состав памяти заявляет PADAM владельца.

Листья «до» засолены одноразовым случайным ключом, который нигде не сохраняется: по квитанции нельзя подобрать ни
стёртый текст, ни тексты соседних записей. Поэтому корни двух разных квитанций между собой не сравниваются; порядок
квитанций держит поле previous_receipt_sha256.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
from typing import Any, Callable

FORMAT = "padam-forget-receipt/3"
TREE = ("leaf_before = SHA256(0x00 || SHA256(salt || text)) for the record in memory_id, SHA256(0x00 || secret one-time salt || id || "
        "fingerprint) for every other record; leaf_after = SHA256(0x02 || 'AIFA-FORGET|' id '|' forgotten_at); "
        "node = SHA256(0x01 || left || right); an odd node goes up unchanged; records ordered by id")
MAX_RECORDS = 250_000        # дерево строится под замком базы: на такой памяти это около полутора секунд
MAX_STEPS = 64               # больше — в квитанции только корни и числа, без пошагового перехода
_ПОЛЯ_ТЕЛА = ("format", "receipt_id", "memory_id", "forgotten_at", "content_commitment_sha256", "kind", "scope",
              "with_derived", "wiped_count", "wiped_ids", "key_state", "leaf_forget_hex", "erasure_proof",
              "previous_receipt_sha256", "issued_by")


def _h(*части: bytes) -> bytes:
    return hashlib.sha256(b"".join(части)).digest()


def canonical(value: Any) -> bytes:
    """Канонический JSON по RFC 8785. Дробных чисел в квитанции нет, поэтому правила чисел сводятся к целым."""
    def проверить(x: Any) -> None:
        if x is None or isinstance(x, (bool, str)):
            return
        if isinstance(x, int):
            if abs(x) > 2 ** 53 - 1:
                raise ValueError("integer is too large for canonical JSON")
        elif isinstance(x, (list, tuple)):
            for y in x:
                проверить(y)
        elif isinstance(x, dict):
            for k, y in x.items():
                if not isinstance(k, str) or not k.isascii():
                    raise ValueError("receipt keys must be ASCII strings")
                проверить(y)
        else:
            raise ValueError(f"unsupported value in a receipt: {type(x).__name__}")
    проверить(value)
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def forget_leaf(memory_id: str, when: str) -> bytes:
    return _h(b"\x02", f"AIFA-FORGET|{memory_id}|{when}".encode("utf-8"))


class Tree:
    """Дерево, в котором можно заменить лист и получить путь до корня."""

    def __init__(self, leaves: list[bytes]):
        self.levels = [list(leaves)]
        while len(self.levels[-1]) > 1:
            low = self.levels[-1]
            up = [_h(b"\x01", low[i], low[i + 1]) for i in range(0, len(low) - 1, 2)]
            if len(low) % 2:
                up.append(low[-1])
            self.levels.append(up)

    @property
    def root(self) -> bytes:
        return self.levels[-1][0] if self.levels[0] else _h(b"")

    def path(self, i: int) -> list[list[str]]:
        out = []
        for low in self.levels[:-1]:
            j = i ^ 1
            if j < len(low):
                out.append(["L" if j < i else "R", low[j].hex()])
            i //= 2
        return out

    def replace(self, i: int, leaf: bytes) -> None:
        self.levels[0][i] = leaf
        for k in range(len(self.levels) - 1):
            low, i = self.levels[k], i // 2
            self.levels[k + 1][i] = _h(b"\x01", low[2 * i], low[2 * i + 1]) if 2 * i + 1 < len(low) else low[2 * i]


def _climb(leaf: bytes, path: Any) -> bytes:
    if not isinstance(path, list) or len(path) > 64:
        raise ValueError("bad path")
    for side, sibling in path:
        s = bytes.fromhex(sibling)
        if len(s) != 32 or side not in ("L", "R"):
            raise ValueError("bad path step")
        leaf = _h(b"\x01", s, leaf) if side == "L" else _h(b"\x01", leaf, s)
    return leaf


class Erasure:
    """Снимок памяти до стирания и сверка после. Обе половины идут внутри одной транзакции со стиранием."""

    def __init__(self, run: Callable[[str, tuple], list], user_id: str, target: str, commitment: str | None):
        self.run, self.user_id = run, user_id
        n = run("SELECT COUNT(*) FROM memory WHERE user_id = ? AND content IS NOT NULL", (user_id,))[0][0]
        self.ids: list[str] = []
        self.count = int(n)
        if n > MAX_RECORDS:
            return
        salt = secrets.token_bytes(32)
        leaves = []
        for r in run("SELECT id, content_hash FROM memory WHERE user_id = ? AND content IS NOT NULL ORDER BY id", (user_id,)):
            mid = str(r[0])
            self.ids.append(mid)
            leaves.append(_h(b"\x00", bytes.fromhex(commitment)) if commitment and mid == target else
                          _h(b"\x00", salt, mid.encode("utf-8"), b"|", str(r[1] or "").encode("utf-8")))
        self.tree = Tree(leaves)

    def finish(self, when: str) -> dict:
        """Смотрит в базу после стирания: что исчезло на самом деле, то и попадает в доказательство."""
        left = {str(r[0]) for r in self.run("SELECT id FROM memory WHERE user_id = ? AND content IS NOT NULL", (self.user_id,))}
        out: dict = {"tree": TREE, "records_before": self.count, "records_after": len(left)}
        if not self.ids and self.count:
            out["note"] = f"no trees: more than {MAX_RECORDS} records"
            return out
        gone = [i for i, mid in enumerate(self.ids) if mid not in left]
        out["root_before"] = self.tree.root.hex()
        steps: list[dict] | None = [] if len(gone) <= MAX_STEPS else None
        for i in gone:
            after = forget_leaf(self.ids[i], when)
            if steps is not None:
                steps.append({"memory_id": self.ids[i], "leaf_before": self.tree.levels[0][i].hex(),
                              "leaf_after": after.hex(), "path": self.tree.path(i)})
            self.tree.replace(i, after)
        out["root_after"] = self.tree.root.hex()
        if steps is None:
            out["note"] = f"roots only: more than {MAX_STEPS} records were erased at once"
        else:
            out["steps"] = steps
        return out


def signing_key(owner_key: bytes):
    """Ключ подписи квитанций. Он выводится из ключа владельца, поэтому отдельного файла и отдельной копии не нужно."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(_h(b"padam/forget-receipt/ed25519/v1", owner_key))


def public_key(owner_key: bytes) -> str:
    return base64.b64encode(signing_key(owner_key).public_key().public_bytes_raw()).decode("ascii")


def sign(body: dict, owner_key: bytes) -> dict:
    """Тело вместе с подписью. Соль, цитаты в чатах и пояснения в подпись не входят: соль видит только владелец."""
    key = signing_key(owner_key)
    body = {k: body.get(k) for k in _ПОЛЯ_ТЕЛА}
    body["issued_by"] = base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii")
    raw = canonical(body)
    return {"signed": body, "signature": {
        "algorithm": "Ed25519", "canonicalization": "RFC 8785", "signed_fields": list(_ПОЛЯ_ТЕЛА),
        "public_key": body["issued_by"], "value": base64.b64encode(key.sign(raw)).decode("ascii")}}


def digest(signed: dict) -> str:
    return hashlib.sha256(canonical(signed)).hexdigest()


def verify(receipt: Any, *, text: str | None = None, salt_hex: str | None = None, public_key_b64: str | None = None) -> dict:
    """Проверяет квитанцию из файла. Ответ всегда словарь: ok и список проверок; чужой файл не роняет программу."""
    checks: list[dict] = []

    def add(name: str, ok: bool | None, detail: str = "") -> None:
        checks.append({"check": name, "ok": ok, "detail": detail})

    def result() -> dict:
        bad = [c for c in checks if c["ok"] is False]
        return {"ok": bool(checks) and not bad and checks[0]["ok"] is True, "checks": checks}

    if not isinstance(receipt, dict) or receipt.get("format") != FORMAT or not isinstance(receipt.get("signature"), dict):
        add("signature", False, "this file has no signature: it is not a receipt, or it was made by PADAM 0.9.6 or older")
        return result()
    try:
        body = {k: receipt.get(k) for k in _ПОЛЯ_ТЕЛА}
        raw = canonical(body)
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        pk = base64.b64decode(str(body["issued_by"]), validate=True)
        try:
            Ed25519PublicKey.from_public_bytes(pk).verify(base64.b64decode(str(receipt["signature"]["value"]), validate=True), raw)
            add("signature", True, f"signed by {body['issued_by']}")
        except InvalidSignature:
            add("signature", False, "the receipt was changed after signing")
            return result()
        if public_key_b64:
            add("issuer", str(body["issued_by"]) == public_key_b64.strip(), "compared with the key you gave")
        if body.get("leaf_forget_hex") != forget_leaf(str(body["memory_id"]), str(body["forgotten_at"])).hex():
            add("forget_leaf", False, "the L3 leaf does not match the id and the time")
        p = body.get("erasure_proof") or {}
        if "root_before" not in p:
            add("before_after", None, str(p.get("note") or "no trees in this receipt"))
        elif "steps" not in p:
            add("before_after", None, str(p.get("note") or "roots only"))
        else:
            root, wiped, ok = bytes.fromhex(p["root_before"]), {str(x) for x in body["wiped_ids"]}, True
            steps = p["steps"]
            if not isinstance(steps, list) or len(steps) > MAX_STEPS:
                raise ValueError("bad steps")
            seen: set[str] = set()
            for s in steps:
                mid, after = str(s["memory_id"]), bytes.fromhex(s["leaf_after"])
                ok = ok and mid in wiped and mid not in seen and after == forget_leaf(mid, str(body["forgotten_at"]))
                ok = ok and _climb(bytes.fromhex(s["leaf_before"]), s["path"]) == root
                seen.add(mid)
                root = _climb(after, s["path"])
            ok = ok and root.hex() == p["root_after"] and int(p["records_before"]) - len(steps) == int(p["records_after"])
            add("before_after", ok, f"{len(steps)} of {p['records_before']} records erased, the other {p['records_after']} unchanged"
                if ok else "the tree after erasure does not follow from the tree before it")
        salt = salt_hex or receipt.get("content_salt_hex")
        if text is not None:
            if not salt:
                add("content", False, "the salt is needed to compare the text")
            else:
                c = hashlib.sha256(bytes.fromhex(str(salt)) + text.encode("utf-8")).digest()
                leaf = next((s["leaf_before"] for s in (p.get("steps") or []) if s["memory_id"] == body["memory_id"]), None)
                same = c.hex() == body.get("content_commitment_sha256") and (leaf is None or leaf == _h(b"\x00", c).hex())
                add("content", same, "the erased record held exactly this text" if same else "the erased record held another text")
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError) as e:
        add("format", False, f"the file is damaged ({type(e).__name__})")
    return result()
