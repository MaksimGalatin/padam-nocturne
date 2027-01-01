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
import hmac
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
        self.before_hashes: dict[str, str] = {}
        self.count = int(n)
        if n > MAX_RECORDS:
            return
        salt = secrets.token_bytes(32)
        leaves = []
        for r in run("SELECT id, content_hash FROM memory WHERE user_id = ? AND content IS NOT NULL ORDER BY id", (user_id,)):
            mid = str(r[0])
            c_hash = str(r[1] or "")
            self.ids.append(mid)
            self.before_hashes[mid] = c_hash
            leaves.append(_h(b"\x00", bytes.fromhex(commitment)) if commitment and mid == target else
                          _h(b"\x00", salt, mid.encode("utf-8"), b"|", c_hash.encode("utf-8")))
        self.tree = Tree(leaves)

    def finish(self, when: str, *, abort_on_inconsistent: bool = False, wiped_ids: list[str] | None = None) -> dict:
        """Смотрит в базу после стирания: проверяет уцелевшие записи и строит доказательство перехода."""
        rows_after = self.run(
            "SELECT id, content_hash FROM memory WHERE user_id = ? AND content IS NOT NULL",
            (self.user_id,),
        )
        left_hashes = {str(r[0]): str(r[1] or "") for r in rows_after}
        left = set(left_hashes.keys())
        out: dict = {"tree": TREE, "records_before": self.count, "records_after": len(left)}
        # Повторное «забудь»: часть цепочки стёрли раньше, в дереве «до» её уже нет. Это честно пишется в квитанцию.
        already = sorted({str(x) for x in (wiped_ids or [])} - set(self.ids)) if self.ids or not self.count else []
        if already:
            out["already_erased_ids"] = already
        if not self.ids and self.count:
            out["consistent"] = True
            out["survivors_verified"] = False
            out["note"] = f"no trees: more than {MAX_RECORDS} records"
            return out

        added_ids = sorted(mid for mid in left_hashes if mid not in self.before_hashes)
        modified_ids = sorted(
            mid for mid, h_after in left_hashes.items()
            if mid in self.before_hashes and h_after != self.before_hashes[mid]
        )
        survivors_ok = (len(added_ids) == 0 and len(modified_ids) == 0)
        if not survivors_ok and abort_on_inconsistent:
            raise ValueError("surviving records changed or added during erasure")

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
        out["consistent"] = survivors_ok
        out["survivors_verified"] = survivors_ok
        if not survivors_ok:
            if modified_ids:
                out["modified_survivors"] = modified_ids[:20]
            if added_ids:
                out["added_records"] = added_ids[:20]
            out["note"] = "inconsistent: surviving records changed or added during erasure"
        elif steps is None:
            out["note"] = f"roots only: more than {MAX_STEPS} records were erased at once"
        if steps is not None:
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


def _claim_consistency_error(body: dict, proof: dict, *, require_before_after_diff: bool) -> str | None:
    """Проверяет согласованность memory_id, wiped_count, wiped_ids и числовых границ перехода."""
    target_id = str(body.get("memory_id") or "")
    if not target_id:
        return "missing target memory_id"
    wiped_raw = body.get("wiped_ids")
    if not isinstance(wiped_raw, list) or not wiped_raw or not all(isinstance(x, str) and bool(x) for x in wiped_raw):
        return "wiped_ids must be a non-empty list of record ids"
    wiped_set = set(wiped_raw)
    if len(wiped_set) != len(wiped_raw):
        return "wiped_ids contains duplicate ids"
    wc = body.get("wiped_count")
    if not isinstance(wc, int) or isinstance(wc, bool) or wc != len(wiped_set):
        return "wiped_count does not match wiped_ids"
    if target_id not in wiped_set:
        return "target memory_id is not included in wiped_ids"
    earlier = proof.get("already_erased_ids", [])
    if not isinstance(earlier, list) or not all(isinstance(x, str) for x in earlier) or len(set(earlier)) != len(earlier) \
            or not set(earlier) <= wiped_set:
        return "already_erased_ids must be a list of ids from wiped_ids"
    if proof.get("consistent") is False or proof.get("modified_survivors") or proof.get("added_records"):
        return "surviving records changed or added during erasure"
    if "root_before" in proof and proof.get("survivors_verified") is False:
        return "surviving records were not verified"
    if require_before_after_diff:
        rb = proof.get("records_before")
        ra = proof.get("records_after")
        if not isinstance(rb, int) or isinstance(rb, bool) or not isinstance(ra, int) or isinstance(ra, bool):
            return "records_before/records_after must be integers"
        if ra < 0 or rb < 0 or (rb - (wc - len(earlier))) != ra:
            return "records_before minus the records erased now does not equal records_after"
    return None


def verify(
    receipt: Any,
    *,
    text: str | None = None,
    salt_hex: str | None = None,
    public_key_b64: str | None = None,
    strict: bool = False,
) -> dict:
    """Проверяет квитанцию из файла. Ответ всегда словарь: ok, signature_valid, transition_verified, coverage, checks."""
    checks: list[dict] = []
    meta: dict[str, Any] = {
        "signature_valid": False,
        "issuer_verified": None,
        "transition_verified": False,
        "coverage": "none",
        "partial": False,
        "consistent": False,
        "strict": bool(strict),
    }

    def add(name: str, ok: bool | None, detail: str = "") -> None:
        checks.append({"check": name, "ok": ok, "detail": detail})

    def result() -> dict:
        bad = [c for c in checks if c["ok"] is False]
        overall = bool(checks) and not bad and checks[0]["ok"] is True
        if strict and meta["transition_verified"] is not True:
            overall = False
        return {"ok": overall, "checks": checks, **meta}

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
            meta["signature_valid"] = True
            add("signature", True, f"signed by {body['issued_by']}")
        except InvalidSignature:
            add("signature", False, "the receipt was changed after signing")
            return result()
        if public_key_b64:
            issuer_ok = hmac.compare_digest(str(body["issued_by"]), public_key_b64.strip())
            meta["issuer_verified"] = issuer_ok
            add("issuer", issuer_ok, "compared with the key you gave")
        if body.get("leaf_forget_hex") != forget_leaf(str(body["memory_id"]), str(body["forgotten_at"])).hex():
            add("forget_leaf", False, "the L3 leaf does not match the id and the time")
        p = body.get("erasure_proof") or {}
        if not isinstance(p, dict):
            raise ValueError("bad erasure_proof")
        if "root_before" not in p:
            meta["coverage"] = "no_trees"
            meta["partial"] = True
            has_counts = "records_before" in p and "records_after" in p
            claim_err = _claim_consistency_error(body, p, require_before_after_diff=has_counts)
            if claim_err:
                add("before_after", False, claim_err)
            elif strict:
                add("before_after", False, "partial proof (no trees): transition is not verified in strict mode")
            else:
                meta["consistent"] = True
                add("before_after", None, str(p.get("note") or "no trees in this receipt"))
        elif "steps" not in p:
            meta["coverage"] = "roots_only"
            meta["partial"] = True
            claim_err = _claim_consistency_error(body, p, require_before_after_diff=True)
            rb_b = bytes.fromhex(str(p["root_before"]))
            ra_b = bytes.fromhex(str(p["root_after"]))
            if len(rb_b) != 32 or len(ra_b) != 32:
                add("before_after", False, "invalid root hash length in erasure_proof")
            elif claim_err:
                add("before_after", False, claim_err)
            elif strict:
                add("before_after", False, "partial proof (roots only): transition steps are not verified in strict mode")
            else:
                meta["consistent"] = True
                add("before_after", None, str(p.get("note") or "roots only"))
        else:
            meta["coverage"] = "full"
            meta["partial"] = False
            claim_err = _claim_consistency_error(body, p, require_before_after_diff=True)
            root = bytes.fromhex(str(p["root_before"]))
            root_after_b = bytes.fromhex(str(p["root_after"]))
            if len(root) != 32 or len(root_after_b) != 32:
                raise ValueError("bad root hash length")
            earlier = {str(x) for x in (p.get("already_erased_ids") or [])}
            wiped = {str(x) for x in (body.get("wiped_ids") or [])} - earlier
            steps = p["steps"]
            if not isinstance(steps, list) or len(steps) > MAX_STEPS:
                raise ValueError("bad steps")
            ok = claim_err is None
            seen: set[str] = set()
            for s in steps:
                mid, after = str(s["memory_id"]), bytes.fromhex(s["leaf_after"])
                ok = ok and mid in wiped and mid not in seen and after == forget_leaf(mid, str(body["forgotten_at"]))
                ok = ok and _climb(bytes.fromhex(s["leaf_before"]), s["path"]) == root
                seen.add(mid)
                root = _climb(after, s["path"])
            ok = (
                ok
                and len(seen) == len(wiped)
                and int(p["records_after"]) >= 0
                and root == root_after_b
                and int(p["records_before"]) - len(steps) == int(p["records_after"])
            )
            meta["consistent"] = bool(ok)
            meta["transition_verified"] = bool(ok)
            detail = (
                f"{len(steps)} of {p['records_before']} records erased, the other {p['records_after']} unchanged"
                + (f"; {len(earlier)} had been erased before" if earlier else "")
                if ok
                else (claim_err or "the tree after erasure does not follow from the tree before it")
            )
            add("before_after", ok, detail)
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
        meta["transition_verified"] = False
        add("format", False, f"the file is damaged ({type(e).__name__})")
    return result()
