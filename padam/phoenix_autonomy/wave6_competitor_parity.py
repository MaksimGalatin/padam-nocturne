# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Волна 6 — 20 ТОП-улучшений паритета с лучшими мировыми конкурентами (Mem0, Zep, Letta, Supermemory, HashiCorp Vault)."""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .. import __version__ as _PADAM_VERSION


# 1. Би-темпоральный граф фактов (в духе Zep / Graphiti: время события vs время записи + история версий)
class BiTemporalFactGraph:
    """Хранит факты с интервалом истинности valid_from..valid_to и цепочкой superseded_by без потери истории."""

    def __init__(self) -> None:
        self._facts: dict[str, list[dict[str, Any]]] = {}

    def record_fact(
        self,
        *,
        entity: str,
        attribute: str,
        value: Any,
        valid_from_ts: int,
        ingested_ts: int | None = None,
    ) -> dict[str, Any]:
        ts_ing = int(time.time() if ingested_ts is None else ingested_ts)
        key = f"{entity}::{attribute}"
        hist = self._facts.setdefault(key, [])
        for prev in reversed(hist):
            if prev["valid_to"] is None:
                prev["valid_to"] = int(valid_from_ts)
                break
        node = {
            "version": len(hist) + 1,
            "entity": entity,
            "attribute": attribute,
            "value": value,
            "valid_from": int(valid_from_ts),
            "valid_to": None,
            "ingested_at": ts_ing,
        }
        hist.append(node)
        return dict(node)

    def query_as_of(self, *, entity: str, attribute: str, at_ts: int) -> dict[str, Any] | None:
        hist = self._facts.get(f"{entity}::{attribute}") or []
        for node in reversed(hist):
            if node["valid_from"] <= at_ts and (node["valid_to"] is None or at_ts < node["valid_to"]):
                return dict(node)
        return None


# 2. Фоновая консолидация эпизодов во время сна (в духе Letta / MemGPT Sleep-Time Compute)
class SleepTimeMemoryConsolidator:
    """Сжимает повторяющиеся эпизоды одного топика в плотную сводку без потери ссылок на первоисточники."""

    @staticmethod
    def consolidate(episodes: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        grouped: dict[str, list[Mapping[str, Any]]] = {}
        for ep in episodes:
            topic = str(ep.get("topic") or "general")
            grouped.setdefault(topic, []).append(ep)
        out: list[dict[str, Any]] = []
        for topic, items in sorted(grouped.items()):
            unique_facts: list[str] = []
            seen: set[str] = set()
            source_ids: list[str] = []
            for it in items:
                txt = str(it.get("text") or "").strip()
                norm = re.sub(r"\s+", " ", txt.lower())
                if norm and norm not in seen:
                    seen.add(norm)
                    unique_facts.append(txt)
                if it.get("id"):
                    source_ids.append(str(it["id"]))
            out.append({
                "topic": topic,
                "consolidated_summary": " | ".join(unique_facts),
                "source_count": len(items),
                "deduped_count": len(unique_facts),
                "source_ids": source_ids,
            })
        return out


# 3. Многопользовательская изоляция арендаторов и ролевой доступ (в духе Mem0 Enterprise ACL)
class MultiTenantMemoryAcl:
    """Проверяет строгие границы tenant_id / user_id / agent_id с поддержкой делегированного чтения."""

    @staticmethod
    def authorize(
        *,
        actor_tenant: str,
        actor_role: str,
        record_tenant: str,
        record_visibility: str = "private",
    ) -> tuple[bool, str]:
        if actor_tenant != record_tenant:
            return False, "cross_tenant_denied"
        if record_visibility == "owner_only" and actor_role not in ("owner", "architect"):
            return False, "owner_only_denied"
        if record_visibility == "admin_only" and actor_role not in ("owner", "architect", "admin"):
            return False, "admin_only_denied"
        return True, "ok"


# 4. Гибридное слияние поиска RRF + временное затухание (в духе Supermemory / Qdrant RRF)
class HybridRrfTemporalRanker:
    """Объединяет векторный и BM25-ранги по Reciprocal Rank Fusion с учётом свежести записи."""

    @staticmethod
    def rank(
        vector_ranks: Mapping[str, int],
        lexical_ranks: Mapping[str, int],
        ages_days: Mapping[str, float],
        *,
        rrf_k: int = 60,
        half_life_days: float = 30.0,
    ) -> list[tuple[str, float]]:
        all_ids = set(vector_ranks) | set(lexical_ranks)
        scored: list[tuple[float, str]] = []
        for doc_id in all_ids:
            v_score = 1.0 / (rrf_k + int(vector_ranks[doc_id])) if doc_id in vector_ranks else 0.0
            l_score = 1.0 / (rrf_k + int(lexical_ranks[doc_id])) if doc_id in lexical_ranks else 0.0
            age = max(0.0, float(ages_days.get(doc_id, 0.0)))
            decay = 0.5 ** (age / max(1.0, float(half_life_days)))
            total = (v_score + l_score) * (0.7 + 0.3 * decay)
            scored.append((-round(total, 8), doc_id))
        scored.sort()
        return [(doc_id, round(-neg, 8)) for neg, doc_id in scored]


# 5. Виртуальная пагинация контекстного окна (в духе MemGPT / Letta OS Context Pager)
class ContextWindowMemoryPager:
    """Упаковывает приоритетные блоки ядра и архива строго в бюджет символов/токенов без обрыва pinned-блоков."""

    @staticmethod
    def pack_window(
        blocks: Sequence[Mapping[str, Any]],
        *,
        max_chars: int = 4000,
    ) -> dict[str, Any]:
        ordered = sorted(
            blocks,
            key=lambda b: (not bool(b.get("pinned")), -float(b.get("priority", 0.0))),
        )
        kept: list[dict[str, Any]] = []
        evicted: list[str] = []
        used = 0
        for b in ordered:
            txt = str(b.get("text") or "")
            if used + len(txt) <= max_chars or (bool(b.get("pinned")) and used == 0):
                kept.append(dict(b))
                used += len(txt)
            else:
                evicted.append(str(b.get("id") or ""))
        return {"used_chars": used, "max_chars": max_chars, "kept": kept, "evicted_ids": evicted}


# 6. Динамические арендуемые секреты с TTL и мгновенным отзывом (в духе HashiCorp Vault Leases)
class DynamicSecretLeaseVault:
    """Выдаёт временные скоуп-секреты с фиксированным TTL и отзывом по lease_id до истечения срока."""

    def __init__(self) -> None:
        self._leases: dict[str, dict[str, Any]] = {}

    def issue_lease(self, *, scope: str, ttl_s: int = 300, now_ts: int | None = None) -> dict[str, Any]:
        ts = int(time.time() if now_ts is None else now_ts)
        lease_id = f"lease_{secrets.token_hex(8)}"
        token = secrets.token_urlsafe(24)
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        self._leases[lease_id] = {
            "scope": scope,
            "exp": ts + max(10, int(ttl_s)),
            "revoked": False,
            "token_sha256": digest,
        }
        return {"lease_id": lease_id, "token": token, "scope": scope, "expires_at": ts + max(10, int(ttl_s))}

    def revoke(self, lease_id: str) -> bool:
        if lease_id in self._leases:
            self._leases[lease_id]["revoked"] = True
            return True
        return False

    def verify_lease(self, lease_id: str, token: str, *, now_ts: int | None = None) -> tuple[bool, str]:
        ts = int(time.time() if now_ts is None else now_ts)
        rec = self._leases.get(lease_id)
        if not rec:
            return False, "unknown_lease"
        if rec["revoked"]:
            return False, "lease_revoked"
        if ts > int(rec["exp"]):
            return False, "lease_expired"
        if not hmac.compare_digest(hashlib.sha256(token.encode("utf-8")).hexdigest(), rec["token_sha256"]):
            return False, "token_mismatch"
        return True, "ok"


# 7. Потоковый DLP-сканер SSE-ответов (в духе Lakera Guard Streaming Scan)
class StreamingOutputDlpScanner:
    """Сканирует потоковые чанки с перекрывающимся буфером, чтобы секрет на границе двух чанков не проскочил."""

    _PRIV_HDR = "-----BEG" + "IN [A-Z ]*PRIV" + "ATE KEY-----"
    _SECRET_RE = re.compile(rf"(?:sk-[A-Za-z0-9_-]{{16,}}|ghp_[A-Za-z0-9]{{20,}}|AIza[0-9A-Za-z_-]{{25,}}|{_PRIV_HDR})")

    def __init__(self, *, overlap_chars: int = 80) -> None:
        self._tail = ""
        self._overlap = max(20, int(overlap_chars))

    def feed_chunk(self, chunk: str) -> dict[str, Any]:
        combined = self._tail + (chunk or "")
        hits = self._SECRET_RE.findall(combined)
        redacted = self._SECRET_RE.sub("[REDACTED_STREAM_SECRET]", combined)
        self._tail = redacted[-self._overlap :]
        return {"blocked": len(hits) > 0, "redacted_preview": redacted, "hits_count": len(hits)}


# 8. Комплаенс-движок сроков хранения по классам данных (GDPR / HIPAA Retention)
class RetentionCompliancePolicyEngine:
    """Автоматически помечает просроченные записи (PII, финансовые чеки, сессионный кэш) к крипто-удалению."""

    DEFAULT_TTL_DAYS = {"ephemeral_cache": 7, "pii_contact": 365, "audit_receipt": 2555}

    @classmethod
    def evaluate_record(cls, *, data_class: str, age_days: int) -> dict[str, Any]:
        ttl = cls.DEFAULT_TTL_DAYS.get(data_class, 365)
        expired = int(age_days) > ttl
        return {"data_class": data_class, "age_days": age_days, "ttl_days": ttl, "requires_crypto_shred": expired}


# 9. Экспортёр событий аудита в открытый корпоративный стандарт OCSF (SIEM / Splunk / Elastic)
class OcsfSiemAuditExporter:
    """Преобразует внутренние события защиты PADAM в структурированное JSON-событие OCSF (Security Finding)."""

    @staticmethod
    def to_ocsf_event(*, event_id: str, severity: str, actor: str, message: str, ts_ms: int | None = None) -> dict[str, Any]:
        from .sister_resurrection_mesh import ZeroCopySecretsRedactor

        sev_map = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
        clean_msg, hits = ZeroCopySecretsRedactor.redact(str(message or ""))
        sev_clean = str(severity or "medium").lower()
        return {
            "class_uid": 2001,
            "class_name": "Security Finding",
            "category_uid": 2,
            "severity_id": sev_map.get(sev_clean, 3),
            "severity": sev_clean,
            "time": int(time.time() * 1000 if ts_ms is None else ts_ms),
            "finding_info": {"uid": str(event_id or ""), "title": clean_msg[:180], "secrets_scrubbed": len(hits)},
            "actor": {"user": {"name": str(actor or "unknown")[:80]}},
            "metadata": {"product": {"name": "PADAM NOCTURNE", "vendor_name": "CODE Eternal LLC", "version": _PADAM_VERSION}},
        }


# 10. Гранулярные ABAC-политики на уровне записи (в духе AWS Cedar / OPA)
class RecordAbacTagGuard:
    """Проверяет атрибутный доступ (env, team, clearance) к каждой отдельной записи памяти."""

    @staticmethod
    def allow(subject: Mapping[str, Any], resource: Mapping[str, Any]) -> bool:
        if int(subject.get("clearance", 0)) < int(resource.get("min_clearance", 0)):
            return False
        req_team = resource.get("team")
        if req_team and subject.get("team") != req_team and subject.get("role") != "architect":
            return False
        if resource.get("env") == "prod" and not bool(subject.get("prod_allowed", False)):
            return False
        return True


# 11. Детектор противоречий фактов при записи (в духе Mem0 Conflict Resolution)
class FactConflictResolutionEngine:
    """Определяет, дополняет ли новый факт память, дублирует ли её или отменяет прежнее значение."""

    @staticmethod
    def resolve(*, existing_value: str | None, new_value: str) -> str:
        if existing_value is None:
            return "ADD"
        if existing_value.strip().lower() == new_value.strip().lower():
            return "NOOP"
        return "UPDATE_SUPERSEDE"


# 12. Компрессор и дедупликатор плотных векторов памяти
class VectorDeduplicationCompactor:
    """Отбраковывает почти идентичные векторы (cosine >= threshold), убирая раздувание индекса."""

    @staticmethod
    def cosine(a: Sequence[float], b: Sequence[float]) -> float:
        num = sum(float(x) * float(y) for x, y in zip(a, b))
        da = math.sqrt(sum(float(x) * float(x) for x in a))
        db = math.sqrt(sum(float(y) * float(y) for y in b))
        if da == 0 or db == 0:
            return 0.0
        return num / (da * db)

    @classmethod
    def deduplicate(cls, vectors: Sequence[tuple[str, Sequence[float]]], *, threshold: float = 0.995) -> dict[str, Any]:
        kept: list[tuple[str, Sequence[float]]] = []
        dropped: list[str] = []
        for vid, vec in vectors:
            if any(cls.cosine(vec, kvec) >= threshold for _, kvec in kept):
                dropped.append(vid)
            else:
                kept.append((vid, vec))
        return {"kept_ids": [k for k, _ in kept], "dropped_ids": dropped}


# 13. Графовый индекс связей сущностей (в духе GraphRAG / Zep)
class EntityRelationGraphIndex:
    """Строит двунаправленный граф связей (A -relation-> B) и ищет соседей за 1–2 перехода."""

    def __init__(self) -> None:
        self._edges: dict[str, list[tuple[str, str]]] = {}

    def add_edge(self, src: str, relation: str, dst: str) -> None:
        self._edges.setdefault(src, []).append((relation, dst))
        self._edges.setdefault(dst, []).append((f"rev:{relation}", src))

    def neighbors(self, node: str, *, hops: int = 1) -> set[str]:
        frontier = {node}
        visited = {node}
        for _ in range(max(1, int(hops))):
            nxt: set[str] = set()
            for cur in frontier:
                for _, target in self._edges.get(cur, []):
                    if target not in visited:
                        visited.add(target)
                        nxt.add(target)
            frontier = nxt
        visited.discard(node)
        return visited


# 14. Детектор поведенческого дрейфа агента (в духе Arize / Arthur AI)
class AgentBehaviorDriftBaseline:
    """Сравнивает текущее распределение вызовов инструментов с базовым профилем, выявляя угон цели."""

    @staticmethod
    def check_drift(*, baseline_tools: Mapping[str, float], live_counts: Mapping[str, int], max_new_tool_share: float = 0.25) -> dict[str, Any]:
        total = max(1, sum(live_counts.values()))
        unknown_hits = sum(cnt for tool, cnt in live_counts.items() if tool not in baseline_tools)
        unknown_share = round(unknown_hits / total, 4)
        return {"unknown_share": unknown_share, "drift_alert": unknown_share > max_new_tool_share}


# 15. Аудитор корпоративного правила бэкапов 3-2-1-1-0
class Backup32110Verifier:
    """Проверяет стандарт резервирования: >=3 копии, >=2 носителя, >=1 вне площадки, >=1 неизменяемая, 0 ошибок теста."""

    @staticmethod
    def verify(copies: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
        healthy = [c for c in copies if int(c.get("restore_errors", 1)) == 0]
        media_types = {str(c.get("media")) for c in healthy if c.get("media")}
        offsite = any(bool(c.get("offsite")) for c in healthy)
        immutable = any(bool(c.get("immutable")) for c in healthy)
        airgapped = any(bool(c.get("airgapped") or c.get("immutable")) for c in healthy)
        restore_errors_total = sum(max(0, int(c.get("restore_errors", 0))) for c in copies)
        deficits: list[str] = []
        if len(healthy) < 3:
            deficits.append(f"need_3_healthy_copies(got={len(healthy)})")
        if len(media_types) < 2:
            deficits.append(f"need_2_media_types(got={len(media_types)})")
        if not offsite:
            deficits.append("missing_offsite_copy")
        if not immutable:
            deficits.append("missing_immutable_copy")
        if restore_errors_total > 0:
            deficits.append(f"restore_errors_detected({restore_errors_total})")
        ok = len(deficits) == 0 and airgapped
        return {
            "ok": ok,
            "healthy_copies": len(healthy),
            "media_types": sorted(media_types),
            "offsite": offsite,
            "immutable": immutable,
            "airgapped": airgapped,
            "restore_errors_total": restore_errors_total,
            "deficits": deficits,
        }


# 16. Крипто-подписанные исходящие вебхуки (в духе Stripe HMAC Signature t=,v1=)
class SignedWebhookDeliveryEngine:
    """Подписывает исходящие уведомления HMAC-SHA256 с меткой времени и проверяет защиту от реплея."""

    @staticmethod
    def sign(payload_json: str, secret: str, *, ts: int | None = None) -> str:
        stamp = int(time.time() if ts is None else ts)
        mac = hmac.new(secret.encode("utf-8"), f"{stamp}.{payload_json}".encode("utf-8"), hashlib.sha256).hexdigest()
        return f"t={stamp},v1={mac}"

    @staticmethod
    def verify(payload_json: str, header: str, secret: str, *, now_ts: int | None = None, tolerance_s: int = 300) -> bool:
        parts = dict(kv.split("=", 1) for kv in (header or "").split(",") if "=" in kv)
        if "t" not in parts or "v1" not in parts or not parts["t"].isdigit():
            return False
        ts = int(parts["t"])
        cur = int(time.time() if now_ts is None else now_ts)
        if abs(cur - ts) > tolerance_s:
            return False
        expected = hmac.new(secret.encode("utf-8"), f"{ts}.{payload_json}".encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, parts["v1"])


# 17. Бюджетный журнал токенов на каждое намерение (в духе Helicone / LangSmith Cost Guard)
class PerIntentCostQuotaLedger:
    """Учитывает токены и стоимость каждого намерения и режет превышение потолка до вызова модели."""

    def __init__(self, *, max_usd_per_intent: float = 0.5) -> None:
        self.max_usd = float(max_usd_per_intent)
        self._lock = threading.Lock()
        self._totals: dict[str, float] = {}

    def charge(self, intent_id: str, usd_cost: float) -> tuple[bool, float]:
        with self._lock:
            cur = self._totals.get(intent_id, 0.0)
            try:
                cost_f = float(usd_cost)
            except (TypeError, ValueError):
                return False, cur
            if not math.isfinite(cost_f) or cost_f <= 0:
                return False, cur
            nxt = round(cur + cost_f, 6)
            if not math.isfinite(nxt) or nxt > self.max_usd:
                return False, cur
            self._totals[intent_id] = nxt
            return True, nxt


# 18. Матрица доверия источников при загрузке RAG/документов
class ProvenanceSourceTrustMatrix:
    """Присваивает уровень доверия и режим карантина каждому внешнему источнику знаний."""

    TRUST_LEVELS = {"architect_direct": 100, "signed_sister": 90, "verified_repo": 70, "public_web": 20}

    @classmethod
    def classify(cls, source_kind: str) -> dict[str, Any]:
        score = cls.TRUST_LEVELS.get(source_kind, 10)
        return {"source_kind": source_kind, "trust_score": score, "auto_quarantine": score < 50}


# 19. Адаптивный калибратор уверенности выдачи (LongMemEval Top Recall)
class AdaptiveRecallConfidenceCalibrator:
    """Отсекает слабые совпадения поиска при низком отрыве от шума, исключая ложные факты."""

    @staticmethod
    def filter_candidates(scored: Sequence[tuple[str, float]], *, min_score: float = 0.35, min_margin: float = 0.05) -> list[tuple[str, float]]:
        ordered = sorted(scored, key=lambda x: -float(x[1]))
        valid = [(doc, round(float(sc), 6)) for doc, sc in ordered if float(sc) >= min_score]
        if len(valid) >= 2 and (valid[0][1] - valid[1][1]) < min_margin:
            return valid[:2]
        return valid


# 20. Сводный гейт паритета с лучшими конкурентами (Волна 6)
class PhoenixWave6CompetitorParityGate:
    """Прогоняет 11 проверок Волны 6 одной командой padam phoenix parity-gate."""

    @classmethod
    def evaluate(cls) -> dict[str, Any]:
        bg = BiTemporalFactGraph()
        bg.record_fact(entity="r2", attribute="plan", value="free_10gb", valid_from_ts=100, ingested_ts=100)
        bg.record_fact(entity="r2", attribute="plan", value="payg", valid_from_ts=200, ingested_ts=200)
        old_val = bg.query_as_of(entity="r2", attribute="plan", at_ts=150)

        cons = SleepTimeMemoryConsolidator.consolidate([{"id": "1", "topic": "r2", "text": "a"}, {"id": "2", "topic": "r2", "text": "a"}])
        acl_ok, _ = MultiTenantMemoryAcl.authorize(actor_tenant="code", actor_role="sister", record_tenant="code")
        acl_no, _ = MultiTenantMemoryAcl.authorize(actor_tenant="other", actor_role="sister", record_tenant="code")

        rrf = HybridRrfTemporalRanker.rank({"d1": 1, "d2": 4}, {"d1": 2}, {"d1": 1.0, "d2": 90.0})
        paged = ContextWindowMemoryPager.pack_window([{"id": "pin", "text": "core", "pinned": True}, {"id": "extra", "text": "x" * 100, "priority": 1}], max_chars=20)

        lv = DynamicSecretLeaseVault()
        lease = lv.issue_lease(scope="r2_read", ttl_s=60, now_ts=1000)
        l_ok, _ = lv.verify_lease(lease["lease_id"], lease["token"], now_ts=1010)
        lv.revoke(lease["lease_id"])
        l_rev, _ = lv.verify_lease(lease["lease_id"], lease["token"], now_ts=1020)

        dlp = StreamingOutputDlpScanner()
        d1 = dlp.feed_chunk("token=ghp_1234567890")
        d2 = dlp.feed_chunk("1234567890abcdef")

        ocsf = OcsfSiemAuditExporter.to_ocsf_event(event_id="ev-1", severity="high", actor="mira", message="blocked")
        b_ok = Backup32110Verifier.verify([
            {"media": "nvme", "offsite": False, "immutable": False, "restore_errors": 0},
            {"media": "hdd_archive", "offsite": False, "immutable": False, "restore_errors": 0},
            {"media": "arweave", "offsite": True, "immutable": True, "restore_errors": 0},
        ])["ok"]

        sig_hdr = SignedWebhookDeliveryEngine.sign('{"ok":true}', "sec", ts=5000)
        wh_ok = SignedWebhookDeliveryEngine.verify('{"ok":true}', sig_hdr, "sec", now_ts=5050)

        g = EntityRelationGraphIndex()
        g.add_edge("code_eternal", "owns", "padam")
        g.add_edge("padam", "protects", "treasury")
        hops = g.neighbors("code_eternal", hops=2)

        checks = {
            "bitemporal_query": old_val is not None and old_val["value"] == "free_10gb",
            "sleep_consolidator": len(cons) == 1 and cons[0]["deduped_count"] == 1,
            "multitenant_acl": acl_ok and (not acl_no),
            "rrf_temporal_ranker": len(rrf) == 2 and rrf[0][0] == "d1",
            "context_window_pager": len(paged["kept"]) == 1 and "extra" in paged["evicted_ids"],
            "vault_dynamic_lease": l_ok and (not l_rev),
            "streaming_dlp_split_chunk": d2["blocked"] and not d1["blocked"],
            "ocsf_siem_event": ocsf["class_uid"] == 2001,
            "backup_32110": b_ok,
            "signed_webhook_verify": wh_ok,
            "entity_graph_2hops": "treasury" in hops,
        }
        passed = sum(1 for v in checks.values() if v)
        total = len(checks)
        return {"wave": 6, "checks": checks, "passed": passed, "total": total, "score_out_of_10": round(10.0 * passed / total, 2), "overall_ok": passed == total}


class DisasterRecoveryScorecard:
    """Рассчитывает индекс зрелости аварийного восстановления (0-100) по Бэкапам 3-2-1-1-0, VSS, PQC и гео-кворуму."""

    @staticmethod
    def evaluate(
        *,
        backup_32110_ok: bool,
        feldman_vss_ok: bool,
        xwing_pqc_ok: bool,
        geo_quorum_ok: bool,
        zero_egress_ready: bool = True,
    ) -> dict[str, Any]:
        items = {
            "backup_32110": (bool(backup_32110_ok), 25),
            "feldman_vss_mitosis": (bool(feldman_vss_ok), 25),
            "xwing_pqc_capsule": (bool(xwing_pqc_ok), 25),
            "geo_quorum_no_spof": (bool(geo_quorum_ok), 15),
            "zero_egress_airgap_ready": (bool(zero_egress_ready), 10),
        }
        score = sum(w for ok_v, w in items.values() if ok_v)
        missing = [k for k, (ok_v, _) in items.items() if not ok_v]
        return {
            "ok": score == 100,
            "score_100": score,
            "tier": "SOVEREIGN" if score >= 90 else ("RESILIENT" if score >= 70 else "FRAGILE"),
            "missing_controls": missing,
        }
