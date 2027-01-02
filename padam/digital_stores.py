# SPDX-License-Identifier: LicenseRef-PADAM-1.3
from __future__ import annotations
from .i18n import t as _msg

"""Адаптеры 5 магазинов цифровых товаров (ЭТАП 1) и автопилот продаж (комиссия CODE 20%).

Поддерживаемые площадки строго по официальной документации API:
- Lemon Squeezy (https://docs.lemonsqueezy.com/api): GET /v1/users/me, /v1/stores, /v1/products (read-only), /v1/orders; webhook HMAC-SHA256 (X-Signature).
- Gumroad (https://gumroad.com/api): GET /v2/user, /v2/products, POST/PUT /v2/products (только при owner_approved=True), GET /v2/sales; Gumroad Ping webhook.
- Payhip (https://help.payhip.com/article/112-api): GET /api/v2/coupons (проверка ключа; создание товаров и GET /sales отсутствуют в публичном API), webhook sha256(api_key).
- Sellfy (https://docs.sellfy.com/): GET /v1/products, POST/PATCH /v1/products (только при owner_approved=True), GET /v1/orders; webhook HMAC-SHA256.
- Whop (https://docs.whop.com/api-reference): GET /api/v1/accounts/me (Api-Version-Date: 2026-07-01), /v1/products, POST/PATCH /v1/products (только при owner_approved=True), GET /v1/payments; webhook Standard Webhooks (v1,<base64>, ключ ws_ целиком UTF-8).
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from typing import Any

from . import audit_chain, freelance_autonomy, net_guard
from .payout_reconciliation import allocate_partial_refund_minor


_SCHEMA_LOCK = threading.RLock()
# 18.11.2026: кэш живёт на самом объекте хранилища, а не в словаре по id(): Python выдаёт тот же id новому объекту
# после сборки мусора, и новая база наследовала состояние умершей (Совет видел «цепь стёрта»).

# Канонический реестр возможностей API 5 магазинов цифровых товаров.
STORE_SPECS: dict[str, dict[str, Any]] = {
    "lemonsqueezy": {
        "store_type": "lemonsqueezy",
        "title": "Lemon Squeezy",
        "default_base_url": "https://api.lemonsqueezy.com/v1",
        "docs_url": "https://docs.lemonsqueezy.com/api",
        "supports_product_read": True,
        "supports_product_write": False,
        "supports_sales_pull": True,
        "webhook_sig_scheme": "X-Signature HMAC-SHA256 (hex по raw body)",
        "default_fee_pct": 5.0,
    },
    "gumroad": {
        "store_type": "gumroad",
        "title": "Gumroad",
        "default_base_url": "https://api.gumroad.com/v2",
        "docs_url": "https://gumroad.com/api",
        "supports_product_read": True,
        "supports_product_write": True,
        "supports_sales_pull": True,
        "webhook_sig_scheme": _msg("seller_id (Gumroad Ping) + опц. X-Padam-Signature HMAC-SHA256", "seller_id (Gumroad Ping) + optional X-Padam-Signature HMAC-SHA256"),
        "default_fee_pct": 10.0,
    },
    "payhip": {
        "store_type": "payhip",
        "title": "Payhip",
        "default_base_url": "https://payhip.com/api/v2",
        "docs_url": "https://help.payhip.com/article/112-api",
        "supports_product_read": False,
        "supports_product_write": False,
        "supports_sales_pull": False,
        "webhook_sig_scheme": _msg("Поле signature в JSON = sha256(api_key)", "signature field in the JSON = sha256(api_key)"),
        "default_fee_pct": 5.0,
    },
    "sellfy": {
        "store_type": "sellfy",
        "title": "Sellfy",
        "default_base_url": "https://api.sellfy.com",
        "docs_url": "https://docs.sellfy.com/",
        "supports_product_read": True,
        "supports_product_write": True,
        "supports_sales_pull": True,
        "webhook_sig_scheme": "X-Sellfy-Signature / X-Signature HMAC-SHA256",
        "default_fee_pct": 2.0,
    },
    "whop": {
        "store_type": "whop",
        "title": "Whop",
        "default_base_url": "https://api.whop.com/api/v1",
        "docs_url": "https://docs.whop.com/api-reference",
        "supports_product_read": True,
        "supports_product_write": True,
        "supports_sales_pull": True,
        "webhook_sig_scheme": "Standard Webhooks (webhook-id.webhook-timestamp.body -> HMAC-SHA256(ws_...), v1,<b64>)",
        "default_fee_pct": 3.0,
    },
}

DIGITAL_STORES = tuple(STORE_SPECS.keys())
WHOP_API_VERSION = "2026-07-01"

# Стартовый каталог из 3 черновиков товаров (создаются только как черновики в SQLite, без автоотправки наружу).
STARTER_PRODUCT_DRAFTS: tuple[dict[str, Any], ...] = (
    {
        "draft_id": "draft-starter-30-platforms",
        "store_type": "gumroad",
        "title": _msg("Методичка по 30 площадкам заработка ИИ-агентов (CODE Edition)", "Guide to 30 earning platforms for AI agents (CODE Edition)"),
        "description": (
            _msg("Пошаговое руководство по подключению агентов к 30 цифровым и фриланс-площадкам "
            "без хранения паролей: API-ключи, вебхуки, закрепление клиента на 90 дней и контроль маржи.",
                "Step-by-step guide to connecting agents to 30 digital and freelance platforms without storing passwords: API keys, webhooks, 90-day client attribution and margin control.")
        ),
        "price_usdt": 29.0,
        "currency": "USD",
        "delivery_url": "https://codeofdigitaleternity.com/catalog/platforms-guide-v1",
        "file_ref": "starter:platforms_guide_v1",
    },
    {
        "draft_id": "draft-starter-a11y-leads",
        "store_type": "lemonsqueezy",
        "title": _msg("Базы лидов из исследования цифровой доступности", "Lead lists from the digital accessibility study"),
        "description": (
            _msg("Кураторская выборка публичных B2B-доменов и технических отчётов по доступности интерфейсов (WCAG) "
            "для подготовки коммерческих предложений по аудиту и исправлению UI.",
                "A curated selection of public B2B domains and technical reports on interface accessibility (WCAG) for preparing audit and UI remediation offers.")
        ),
        "price_usdt": 49.0,
        "currency": "USD",
        "delivery_url": "https://codeofdigitaleternity.com/catalog/a11y-leads-v1",
        "file_ref": "starter:a11y_leads_v1",
    },
    {
        "draft_id": "draft-starter-padam-templates",
        "store_type": "whop",
        "title": _msg("Готовые шаблоны и интеграции PADAM", "Ready PADAM templates and integrations"),
        "description": (
            _msg("Набор типовых конфигураций автономной памяти PADAM, MCP-схем, локальных моделей ($0) "
            "и шаблонов эскроу/агентской монетизации для быстрого старта.",
                "A set of typical configurations of autonomous PADAM memory, MCP schemas, local models ($0) and escrow/agency templates for a quick start.")
        ),
        "price_usdt": 19.0,
        "currency": "USD",
        "delivery_url": "https://codeofdigitaleternity.com/catalog/padam-templates-v1",
        "file_ref": "starter:padam_templates_v1",
    },
)


def _norm_store(store_type: str) -> str:
    st = str(store_type or "").strip().lower()
    if st not in STORE_SPECS:
        raise ValueError(_msg(f"Неизвестный цифровой магазин: {store_type!r}. Доступны: {', '.join(DIGITAL_STORES)}",
            f"Unknown digital store: {store_type!r}. Available: {', '.join(DIGITAL_STORES)}"))
    return st


_DDL_STMTS = (
    """
    CREATE TABLE IF NOT EXISTS ark_store_unmatched_refund (
        user_id TEXT NOT NULL, store_account_id TEXT NOT NULL, sale_id TEXT NOT NULL,
        PRIMARY KEY(user_id, store_account_id, sale_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ark_store_refund_allocation (
        alloc_id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        store_account_id TEXT NOT NULL,
        sale_id TEXT NOT NULL,
        refund_ref TEXT NOT NULL,
        item_id TEXT NOT NULL DEFAULT '__order__',
        amount_minor INTEGER NOT NULL,
        created_at REAL NOT NULL,
        UNIQUE(user_id, store_account_id, sale_id, refund_ref, item_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ark_store_order_items (
        user_id TEXT NOT NULL,
        store_account_id TEXT NOT NULL,
        sale_id TEXT NOT NULL,
        items_json TEXT NOT NULL,
        PRIMARY KEY(user_id, store_account_id, sale_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS ark_digital_store_account (
        store_account_id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        store_type TEXT NOT NULL,
        store_label TEXT NOT NULL DEFAULT '',
        api_base_url TEXT NOT NULL DEFAULT '',
        external_store_id TEXT NOT NULL DEFAULT '',
        owner_name TEXT NOT NULL DEFAULT '',
        owner_email TEXT NOT NULL DEFAULT '',
        currency TEXT NOT NULL DEFAULT 'USD',
        agent_id TEXT NOT NULL DEFAULT 'aifa',
        api_key_enc TEXT NOT NULL DEFAULT '',
        webhook_secret_enc TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'verified',
        capabilities_json TEXT NOT NULL DEFAULT '{}',
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_digital_store_user
        ON ark_digital_store_account(user_id, store_type, updated_at)
    """,
    """
    CREATE TABLE IF NOT EXISTS ark_digital_product_draft (
        draft_id TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        store_type TEXT NOT NULL,
        store_account_id TEXT NOT NULL DEFAULT '',
        title TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        price_usdt REAL NOT NULL DEFAULT 0.0,
        currency TEXT NOT NULL DEFAULT 'USD',
        delivery_url TEXT NOT NULL DEFAULT '',
        file_ref TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'draft',
        owner_approved INTEGER NOT NULL DEFAULT 0,
        external_product_id TEXT NOT NULL DEFAULT '',
        external_url TEXT NOT NULL DEFAULT '',
        publish_note TEXT NOT NULL DEFAULT '',
        is_starter INTEGER NOT NULL DEFAULT 0,
        created_at REAL NOT NULL,
        updated_at REAL NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_digital_draft_user
        ON ark_digital_product_draft(user_id, store_type, updated_at)
    """,
    """
    CREATE TABLE IF NOT EXISTS ark_store_webhook_event (
        event_key TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        store_type TEXT NOT NULL,
        store_account_id TEXT NOT NULL DEFAULT '',
        external_event_id TEXT NOT NULL DEFAULT '',
        event_kind TEXT NOT NULL DEFAULT '',
        order_id TEXT NOT NULL DEFAULT '',
        payload_sha256 TEXT NOT NULL DEFAULT '',
        created_at REAL NOT NULL
    )
    """,
)


def _ensure_schema(memory) -> None:
    """Создаёт таблицы учёта магазинов, черновиков товаров и обработанных вебхуков без executescript-конфликтов."""
    with freelance_autonomy._lock_of(memory):
        freelance_autonomy._ensure(memory)
        conn = memory.store.conn
        if memory.store.__dict__.get("_padam_ds_schema_ok"):
            try:
                conn.execute("SELECT 1 FROM ark_digital_store_account LIMIT 1")
                return
            except Exception:
                memory.store.__dict__.pop("_padam_ds_schema_ok", None)
        for stmt in _DDL_STMTS:
            conn.execute(stmt.strip())
        conn.commit()
        memory.store.__dict__["_padam_ds_schema_ok"] = True


class _StoreResponseError(RuntimeError):
    def __init__(self, status_code: int):
        self.status_code = status_code
        super().__init__(_msg(f"Магазин вернул HTTP {status_code}.", f"The store returned HTTP {status_code}."))


def _http_json(
    method: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    json_body: dict[str, Any] | None = None,
    form_body: dict[str, Any] | None = None,
    allow_localhost: bool = False,
    timeout_s: float = 10.0,
    memory=None,
) -> tuple[int, dict[str, Any]]:
    """Безопасный HTTP-вызов к официальному API магазина через проверку SSRF."""
    local_allowed = bool(allow_localhost or (os.environ.get("PADAM_FREELANCE_ALLOW_LOCALHOST", "").strip() == "1"))
    with freelance_autonomy._без_блокировки_базы(memory):       # проверка адреса спрашивает DNS
        clean_url = freelance_autonomy._validate_api_url(url, allow_localhost=local_allowed)
    hdrs: dict[str, str] = {"User-Agent": "PADAM-DigitalStores/1.0"}
    if headers:
        hdrs.update(headers)
    data: bytes | None = None
    if json_body is not None:
        data = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif form_body is not None:
        data = urllib.parse.urlencode(form_body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/x-www-form-urlencoded")

    req = urllib.request.Request(clean_url, data=data, headers=hdrs, method=method.upper())
    try:
        # Пока магазин отвечает, база свободна для остальных запросов Студии.
        with freelance_autonomy._без_блокировки_базы(memory), net_guard.safe_urlopen(
            req,
            timeout=timeout_s, max_redirects=0,
            allow_localhost=local_allowed,
            allow_ipv6_loopback=False,
            allow_http_localhost=True,
            require_https=True,
        ) as resp:
            cap = 8 * 1024 * 1024
            raw_bytes = resp.read(cap + 1)
            if len(raw_bytes) > cap:
                raise _StoreResponseError(502)
            raw = raw_bytes.decode("utf-8", errors="replace")
            return int(resp.status), (json.loads(raw) if raw.strip() else {})
    except urllib.error.HTTPError as e:
        raise _StoreResponseError(int(e.code)) from e


def _store_headers(store_type: str, api_key: str) -> dict[str, str]:
    """Формирует заголовки авторизации строго по официальной спецификации магазина."""
    if store_type == "lemonsqueezy":
        return {
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/vnd.api+json",
            "Content-Type": "application/vnd.api+json",
        }
    if store_type == "payhip":
        return {
            "Authorization": f"Bearer {api_key}",
            "payhip-api-key": api_key,
            "Accept": "application/json",
        }
    if store_type == "whop":
        return {
            "Authorization": f"Bearer {api_key}",
            "Api-Version-Date": WHOP_API_VERSION,
            "Accept": "application/json",
        }
    return {
        "Authorization": f"Bearer {api_key}",
        "Accept": "application/json",
    }


def _verify_store_credentials(
    store_type: str,
    base_url: str,
    api_key: str,
    *,
    seller_id: str = "",
    allow_localhost: bool = False,
    memory=None,
) -> dict[str, Any]:
    """Проверяет API-ключ в живом/тестовом контуре магазина и извлекает владельца и валюту."""
    hdrs = _store_headers(store_type, api_key)
    base = base_url.rstrip("/")

    if store_type == "lemonsqueezy":
        _, me = _http_json("GET", f"{base}/users/me", headers=hdrs, allow_localhost=allow_localhost, memory=memory)
        me_attr = ((me.get("data") or {}).get("attributes") or {}) if isinstance(me, dict) else {}
        owner_name = str(me_attr.get("name") or "")
        owner_email = str(me_attr.get("email") or "")
        ext_store_id = ""
        currency = "USD"
        try:
            _, st = _http_json("GET", f"{base}/stores", headers=hdrs, allow_localhost=allow_localhost, memory=memory)
            stores_data = st.get("data") if isinstance(st, dict) else None
            if isinstance(stores_data, list) and stores_data:
                s0 = stores_data[0]
                ext_store_id = str(s0.get("id") or "")
                s0_attr = s0.get("attributes") or {}
                currency = str(s0_attr.get("currency") or "USD").upper()
                if not owner_name:
                    owner_name = str(s0_attr.get("name") or "")
        except Exception:
            pass
        return {
            "external_store_id": ext_store_id or str((me.get("data") or {}).get("id") or ""),
            "owner_name": owner_name,
            "owner_email": owner_email,
            "currency": currency,
        }

    if store_type == "gumroad":
        _, res = _http_json("GET", f"{base}/user", headers=hdrs, allow_localhost=allow_localhost, memory=memory)
        if isinstance(res, dict) and res.get("success") is False:
            raise RuntimeError(_msg(f"Gumroad отклонил ключ: {res.get('message') or 'success=false'}", f"Gumroad refused the key: {res.get('message') or 'success=false'}"))
        user = (res.get("user") or {}) if isinstance(res, dict) else {}
        return {
            "external_store_id": str(seller_id or user.get("id") or user.get("user_id") or ""),
            "owner_name": str(user.get("name") or ""),
            "owner_email": str(user.get("email") or ""),
            "currency": str(user.get("currency_type") or "USD").upper(),
        }

    if store_type == "payhip":
        _, res = _http_json("GET", f"{base}/coupons", headers=hdrs, allow_localhost=allow_localhost, memory=memory)
        return {
            "external_store_id": str(seller_id or (res.get("store_id") if isinstance(res, dict) else "") or "payhip-account"),
            "owner_name": str((res.get("owner_name") if isinstance(res, dict) else "") or "Payhip Seller"),
            "owner_email": str((res.get("owner_email") if isinstance(res, dict) else "") or ""),
            "currency": str((res.get("currency") if isinstance(res, dict) else "") or "USD").upper(),
        }

    if store_type == "sellfy":
        _, res = _http_json("GET", f"{base}/v1/products?limit=1", headers=hdrs, allow_localhost=allow_localhost, memory=memory)
        store_meta = (res.get("store") or {}) if isinstance(res, dict) else {}
        return {
            "external_store_id": str(seller_id or store_meta.get("id") or "sellfy-store"),
            "owner_name": str(store_meta.get("name") or "Sellfy Store"),
            "owner_email": str(store_meta.get("email") or ""),
            "currency": str(store_meta.get("currency") or "USD").upper(),
        }

    # Whop (v1)
    _, res = _http_json("GET", f"{base}/accounts/me", headers=hdrs, allow_localhost=allow_localhost, memory=memory)
    data = res.get("data") if isinstance(res.get("data"), dict) else res
    return {
        "external_store_id": str(seller_id or data.get("id") or ""),
        "owner_name": str(data.get("title") or data.get("name") or ""),
        "owner_email": str(data.get("email") or ""),
        "currency": str(data.get("currency") or "USD").upper(),
    }


def _get_store_row(memory, store_account_id: str) -> dict[str, Any]:
    _ensure_schema(memory)
    conn = memory.store.conn
    with freelance_autonomy._lock_of(memory):
        row = conn.execute(
            "SELECT * FROM ark_digital_store_account WHERE user_id = ? AND store_account_id = ?",
            (memory.user_id, store_account_id),
        ).fetchone()
    if row is None:
        raise KeyError(_msg(f"Аккаунт магазина не найден: {store_account_id}", f"Store account not found: {store_account_id}"))
    return dict(row)


def _find_store_row(memory, store_type: str, store_account_id: str = "") -> dict[str, Any] | None:
    _ensure_schema(memory)
    if store_account_id:
        return _get_store_row(memory, store_account_id)
    conn = memory.store.conn
    with freelance_autonomy._lock_of(memory):
        row = conn.execute(
            "SELECT * FROM ark_digital_store_account WHERE user_id = ? AND store_type = ? "
            "ORDER BY updated_at DESC LIMIT 1",
            (memory.user_id, _norm_store(store_type)),
        ).fetchone()
    return dict(row) if row is not None else None


def _public_store_dict(row: dict[str, Any]) -> dict[str, Any]:
    """Безопасное представление магазина без расшифровки ключей."""
    spec = STORE_SPECS.get(str(row.get("store_type") or ""), {})
    caps = json.loads(row.get("capabilities_json") or "{}") if row.get("capabilities_json") else {}
    return {
        "store_account_id": row["store_account_id"],
        "store_type": row["store_type"],
        "title": spec.get("title", row["store_type"]),
        "store_label": row["store_label"],
        "api_base_url": row["api_base_url"],
        "external_store_id": row["external_store_id"],
        "owner_name": row["owner_name"],
        "owner_email": row["owner_email"],
        "currency": row["currency"],
        "agent_id": row["agent_id"],
        "status": row["status"],
        "has_api_key": bool(row.get("api_key_enc")),
        "has_webhook_secret": bool(row.get("webhook_secret_enc")),
        "docs_url": spec.get("docs_url", ""),
        "webhook_sig_scheme": spec.get("webhook_sig_scheme", ""),
        "webhook_endpoint_path": f"/api/v2/ark/stores/webhook?store_type={row['store_type']}&account_id={row['store_account_id']}",
        "capabilities": caps or {
            "supports_product_read": bool(spec.get("supports_product_read")),
            "supports_product_write": bool(spec.get("supports_product_write")),
            "supports_sales_pull": bool(spec.get("supports_sales_pull")),
        },
        "updated_at": row["updated_at"],
    }


def connect_and_verify_store(
    memory,
    *,
    store_type: str,
    api_key: str,
    api_base_url: str = "",
    store_label: str = "",
    webhook_secret: str = "",
    agent_id: str = "aifa",
    seller_id: str = "",
    allow_localhost: bool = False,
) -> dict[str, Any]:
    """Проверяет API-ключ выбранного магазина, сохраняет метаданные владельца и шифрует секреты AES-256-GCM."""
    _ensure_schema(memory)
    st = _norm_store(store_type)
    raw_key = str(api_key or "").strip()
    if not raw_key:
        raise ValueError(_msg("Необходимо указать api_key (токен API магазина; пароли запрещены).", "api_key is required (the store API token; passwords are forbidden)."))

    spec = STORE_SPECS[st]
    base_url = freelance_autonomy._validate_api_url(
        str(api_base_url or spec["default_base_url"]).strip(),
        allow_localhost=allow_localhost,
    )
    verified = _verify_store_credentials(
        st,
        base_url,
        raw_key,
        seller_id=seller_id,
        allow_localhost=allow_localhost,
        memory=memory,
    )

    now = time.time()
    acc_id = f"store-{st}-{secrets.token_hex(4)}"
    label = str(store_label or verified.get("owner_name") or spec["title"]).strip()[:120]
    aid = str(agent_id or "aifa").strip() or "aifa"
    caps = {
        "supports_product_read": bool(spec["supports_product_read"]),
        "supports_product_write": bool(spec["supports_product_write"]),
        "supports_sales_pull": bool(spec["supports_sales_pull"]),
    }

    api_key_enc = freelance_autonomy._seal_secret(memory, raw_key)
    wh_sec = str(webhook_secret or "").strip()
    webhook_secret_enc = freelance_autonomy._seal_secret(memory, wh_sec) if wh_sec else ""

    with freelance_autonomy._lock_of(memory):
        conn = memory.store.conn
        conn.execute(
            """
            INSERT INTO ark_digital_store_account (
                store_account_id, user_id, store_type, store_label, api_base_url,
                external_store_id, owner_name, owner_email, currency, agent_id,
                api_key_enc, webhook_secret_enc, status, capabilities_json, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'verified', ?, ?, ?)
            """,
            (
                acc_id,
                memory.user_id,
                st,
                label,
                base_url,
                str(verified.get("external_store_id") or "")[:128],
                str(verified.get("owner_name") or "")[:128],
                str(verified.get("owner_email") or "")[:128],
                str(verified.get("currency") or "USD")[:12],
                aid[:64],
                api_key_enc,
                webhook_secret_enc,
                json.dumps(caps, ensure_ascii=False),
                now,
                now,
            ),
        )
        conn.commit()

    audit_chain.append_audit(
        memory,
        "digital_store_connected",
        {
            "store_account_id": acc_id,
            "store_type": st,
            "currency": verified.get("currency") or "USD",
            "supports_product_write": caps["supports_product_write"],
        },
        agent_id=aid,
    )
    return {
        "ok": True,
        "verified": True,
        "store": _public_store_dict(_get_store_row(memory, acc_id)),
    }


def list_connected_stores(memory) -> list[dict[str, Any]]:
    """Возвращает список подключённых магазинов без раскрытия ключей."""
    _ensure_schema(memory)
    conn = memory.store.conn
    with freelance_autonomy._lock_of(memory):
        rows = conn.execute(
            "SELECT * FROM ark_digital_store_account WHERE user_id = ? ORDER BY updated_at DESC",
            (memory.user_id,),
        ).fetchall()
    return [_public_store_dict(dict(r)) for r in rows]


def _public_draft_dict(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "draft_id": row["draft_id"],
        "store_type": row["store_type"],
        "store_account_id": row["store_account_id"],
        "title": row["title"],
        "description": row["description"],
        "price_usdt": float(row["price_usdt"]),
        "currency": row["currency"],
        "delivery_url": row["delivery_url"],
        "file_ref": row["file_ref"],
        "status": row["status"],
        "owner_approved": bool(row["owner_approved"]),
        "external_product_id": row["external_product_id"],
        "external_url": row["external_url"],
        "publish_note": row["publish_note"],
        "is_starter": bool(row["is_starter"]),
        "proposal_disclaimer": _msg("цена и текст — предложение агента", "the price and the text are the agent's suggestion"),
        "updated_at": row["updated_at"],
    }


def upsert_product_draft(
    memory,
    *,
    draft_id: str = "",
    store_type: str = "gumroad",
    store_account_id: str = "",
    title: str,
    description: str = "",
    price_usdt: float = 19.0,
    currency: str = "USD",
    delivery_url: str = "",
    file_ref: str = "",
    is_starter: bool = False,
) -> dict[str, Any]:
    """Создаёт или обновляет карточку-черновик товара в локальном реестре (без отправки наружу)."""
    _ensure_schema(memory)
    st = _norm_store(store_type)
    clean_title, _ = freelance_autonomy.sanitize_for_delivery(str(title or "").strip())
    if not clean_title:
        raise ValueError(_msg("Необходимо указать title товара.", "A product title is required."))
    clean_desc, _ = freelance_autonomy.sanitize_for_delivery(str(description or "").strip())
    price = round(max(0.0, float(price_usdt or 0.0)), 2)
    cur = str(currency or "USD").strip().upper()[:12] or "USD"
    deliv = str(delivery_url or "").strip()[:512]
    fref = str(file_ref or "").strip()[:256]
    did = str(draft_id or "").strip() or f"draft-{secrets.token_hex(4)}"
    now = time.time()

    with freelance_autonomy._lock_of(memory):
        conn = memory.store.conn
        existing = conn.execute(
            "SELECT * FROM ark_digital_product_draft WHERE user_id = ? AND draft_id = ?",
            (memory.user_id, did),
        ).fetchone()
        if existing is not None:
            conn.execute(
                """
                UPDATE ark_digital_product_draft
                SET store_type = ?, store_account_id = ?, title = ?, description = ?,
                    price_usdt = ?, currency = ?, delivery_url = ?, file_ref = ?,
                    updated_at = ?
                WHERE user_id = ? AND draft_id = ?
                """,
                (
                    st,
                    str(store_account_id or existing["store_account_id"] or ""),
                    clean_title[:200],
                    clean_desc[:4000],
                    price,
                    cur,
                    deliv,
                    fref or existing["file_ref"],
                    now,
                    memory.user_id,
                    did,
                ),
            )
        else:
            conn.execute(
                """
                INSERT INTO ark_digital_product_draft (
                    draft_id, user_id, store_type, store_account_id, title, description,
                    price_usdt, currency, delivery_url, file_ref, status, owner_approved,
                    is_starter, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'draft', 0, ?, ?, ?)
                """,
                (
                    did,
                    memory.user_id,
                    st,
                    str(store_account_id or ""),
                    clean_title[:200],
                    clean_desc[:4000],
                    price,
                    cur,
                    deliv,
                    fref,
                    1 if is_starter else 0,
                    now,
                    now,
                ),
            )
        conn.commit()
        row = conn.execute(
            "SELECT * FROM ark_digital_product_draft WHERE user_id = ? AND draft_id = ?",
            (memory.user_id, did),
        ).fetchone()
    return {"ok": True, "draft": _public_draft_dict(dict(row))}


def seed_starter_product_drafts(memory) -> dict[str, Any]:
    """Идемпотентно создаёт 3 стартовых черновика товаров для начала продаж без чтения/правки внешних файлов."""
    _ensure_schema(memory)
    created = 0
    drafts: list[dict[str, Any]] = []
    conn = memory.store.conn
    for item in STARTER_PRODUCT_DRAFTS:
        with freelance_autonomy._lock_of(memory):
            existing = conn.execute(
                "SELECT * FROM ark_digital_product_draft WHERE user_id = ? AND draft_id = ?",
                (memory.user_id, item["draft_id"]),
            ).fetchone()
        if existing is None:
            res = upsert_product_draft(
                memory,
                draft_id=item["draft_id"],
                store_type=item["store_type"],
                title=item["title"],
                description=item["description"],
                price_usdt=item["price_usdt"],
                currency=item["currency"],
                delivery_url=item["delivery_url"],
                file_ref=item["file_ref"],
                is_starter=True,
            )
            drafts.append(res["draft"])
            created += 1
        else:
            ex_dict = dict(existing)
            if "персональных данных" in str(ex_dict.get("description") or ""):
                res = upsert_product_draft(
                    memory,
                    draft_id=item["draft_id"],
                    store_type=item["store_type"],
                    title=item["title"],
                    description=item["description"],
                    price_usdt=float(ex_dict.get("price_usdt") or item["price_usdt"]),
                    currency=str(ex_dict.get("currency") or item["currency"]),
                    delivery_url=str(ex_dict.get("delivery_url") or item["delivery_url"]),
                    file_ref=str(ex_dict.get("file_ref") or item["file_ref"]),
                    is_starter=True,
                )
                drafts.append(res["draft"])
            else:
                drafts.append(_public_draft_dict(ex_dict))
    return {"ok": True, "created_count": created, "drafts": drafts,
            # Grok-аудит 18.11, п. 10: следующий шаг владельца
            "next_step": {"ru": "Откройте «Заработок» → «Магазины», проверьте карточки и нажмите «Опубликовать».",
                          "en": "Open Earning → Stores, review the listings and press “Publish”."}}


def list_product_drafts(memory, *, store_type: str = "") -> list[dict[str, Any]]:
    """Список карточек-черновиков товаров (при необходимости с фильтром по магазину)."""
    _ensure_schema(memory)
    conn = memory.store.conn
    with freelance_autonomy._lock_of(memory):
        if store_type:
            rows = conn.execute(
                "SELECT * FROM ark_digital_product_draft WHERE user_id = ? AND store_type = ? ORDER BY is_starter DESC, updated_at DESC",
                (memory.user_id, _norm_store(store_type)),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM ark_digital_product_draft WHERE user_id = ? ORDER BY is_starter DESC, updated_at DESC",
                (memory.user_id,),
            ).fetchall()
    return [_public_draft_dict(dict(r)) for r in rows]


def publish_product_to_store(memory, draft_id: str, **kw) -> dict[str, Any]:
    """Создаёт или обновляет товар в магазине СТРОГО после явного подтверждения владельца (owner_approved=True)."""
    with freelance_autonomy._только_одно(f"publish {memory.user_id} {draft_id}", _msg(
            "Этот товар уже отправляется в магазин. Дождитесь ответа.", "This product is already being sent to the store. Wait for the answer.")):
        if not kw.get("owner_approved"):
            return _publish_product_to_store(memory, draft_id, **kw)
        # Студия и сервер MCP — разные программы: очередь внутри одной из них вторую не остановит, поэтому заявка лежит в базе.
        # Заявка старше пяти минут осталась от упавшей программы.
        _ensure_schema(memory)
        store, ключ, сейчас = memory.store, f"{memory.user_id} {draft_id}", time.time()
        store.execute("CREATE TABLE IF NOT EXISTS ark_publish_claim (claim TEXT PRIMARY KEY, at REAL NOT NULL)")
        if not store.execute("INSERT INTO ark_publish_claim (claim, at) VALUES (?, ?) ON CONFLICT(claim) DO UPDATE SET at = excluded.at "
                             "WHERE ark_publish_claim.at < ?", (ключ, сейчас, сейчас - 300)).rowcount:
            raise ValueError(_msg("Этот товар уже отправляется в магазин. Дождитесь ответа.",
                                  "This product is already being sent to the store. Wait for the answer."))
        try:
            return _publish_product_to_store(memory, draft_id, **kw)
        finally:
            store.execute("UPDATE ark_publish_claim SET at = 0 WHERE claim = ? AND at = ?", (ключ, сейчас))


def _publish_product_to_store(
    memory,
    draft_id: str,
    *,
    store_account_id: str = "",
    store_type: str = "",
    owner_approved: bool = False,
    allow_localhost: bool = False,
) -> dict[str, Any]:
    """Создаёт или обновляет товар в магазине СТРОГО после явного подтверждения владельца (owner_approved=True)."""
    _ensure_schema(memory)
    conn = memory.store.conn
    with freelance_autonomy._lock_of(memory):
        row = conn.execute(
            "SELECT * FROM ark_digital_product_draft WHERE user_id = ? AND draft_id = ?",
            (memory.user_id, str(draft_id or "").strip()),
        ).fetchone()
    if row is None:
        raise KeyError(_msg(f"Черновик товара не найден: {draft_id}", f"Product draft not found: {draft_id}"))
    draft = dict(row)

    if not owner_approved:
        return {
            "ok": True,
            "published_via_api": False,
            "status": "awaiting_owner_approval",
            "requires_owner_confirm": True,   # Grok-аудит 18.11, п. 4: безопасный путь виден, а не похож на сбой
            "ui_hint": {"ru": "Карточка готова. Проверьте её и нажмите «Опубликовать» во вкладке «Заработок» → «Магазины».",
                        "en": "The listing is ready. Review it and press “Publish” in Earning → Stores."},
            "note": _msg("Карточка сохранена как черновик. Для отправки в магазин нужно явное «да» владельца (owner_approved=True).",
                "The card is saved as a draft. Sending it to the store needs the owner's explicit yes (owner_approved=True)."),
            "draft": _public_draft_dict(draft),
        }

    target_st = _norm_store(store_type or draft["store_type"])
    acc = _find_store_row(memory, target_st, str(store_account_id or draft.get("store_account_id") or ""))
    if acc is None:
        raise KeyError(_msg(f"Нет подключённого аккаунта для магазина {target_st!r}.", f"No connected account for store {target_st!r}."))
    api_key = freelance_autonomy._unseal_secret(memory, acc["api_key_enc"])
    if not api_key:
        raise PermissionError(_msg("API-ключ магазина недоступен.", "The store API key is not available."))

    spec = STORE_SPECS[target_st]
    base = str(acc["api_base_url"]).rstrip("/")
    hdrs = _store_headers(target_st, api_key)
    price_cents = int(round(float(draft["price_usdt"]) * 100))
    now = time.time()

    # Для Lemon Squeezy и Payhip публичный API не поддерживает создание/изменение товаров — честно сообщаем.
    if not spec["supports_product_write"]:
        found_id = str(draft.get("external_product_id") or "")
        if target_st == "lemonsqueezy":
            _, prod_res = _http_json("GET", f"{base}/products", headers=hdrs, allow_localhost=allow_localhost, memory=memory)
            for item in (prod_res.get("data") or []):
                p_attr = item.get("attributes") or {}
                if str(p_attr.get("name") or "").strip().lower() == str(draft["title"]).strip().lower():
                    found_id = str(item.get("id") or "")
                    break
        note = (
            _msg(f"API {spec['title']} не поддерживает программное создание/редактирование товаров (read-only). "
            f"Создайте товар в кабинете {spec['title']} по данным этого черновика.", f"The {spec['title']} API cannot create or edit products (read-only). Create the product in your {spec['title']} account from this draft.")
        )
        with freelance_autonomy._lock_of(memory):
            conn.execute(
                """
                UPDATE ark_digital_product_draft
                SET store_type = ?, store_account_id = ?, owner_approved = 1,
                    status = 'manual_dashboard_required', external_product_id = ?, publish_note = ?, updated_at = ?
                WHERE user_id = ? AND draft_id = ?
                """,
                (target_st, acc["store_account_id"], found_id, note, now, memory.user_id, draft["draft_id"]),
            )
            conn.commit()
            updated_row = conn.execute(
                "SELECT * FROM ark_digital_product_draft WHERE user_id = ? AND draft_id = ?",
                (memory.user_id, draft["draft_id"]),
            ).fetchone()
        return {
            "ok": True,
            "published_via_api": False,
            "dashboard_manual_required": True,
            "note": note,
            "draft": _public_draft_dict(dict(updated_row)),
        }

    ext_id = str(draft.get("external_product_id") or "").strip()
    ext_url = str(draft.get("external_url") or "").strip()

    if target_st == "gumroad":
        form_payload: dict[str, Any] = {
            "name": draft["title"],
            "price": price_cents,
            "description": draft["description"],
        }
        if draft.get("delivery_url"):
            form_payload["url"] = draft["delivery_url"]
        if ext_id:
            _, resp = _http_json("PUT", f"{base}/products/{ext_id}", headers=hdrs, form_body=form_payload, allow_localhost=allow_localhost, memory=memory)
        else:
            _, resp = _http_json("POST", f"{base}/products", headers=hdrs, form_body=form_payload, allow_localhost=allow_localhost, memory=memory)
        prod = resp.get("product") if isinstance(resp, dict) and isinstance(resp.get("product"), dict) else resp
        ext_id = str(prod.get("id") or ext_id or "")
        ext_url = str(prod.get("short_url") or prod.get("url") or ext_url or "")

    elif target_st == "sellfy":
        body = {
            "title": draft["title"],
            "description": draft["description"],
            "price": price_cents,
            "currency": draft["currency"] or acc["currency"] or "USD",
            "delivery_url": draft.get("delivery_url") or "",
        }
        if ext_id:
            _, resp = _http_json("PATCH", f"{base}/v1/products/{ext_id}", headers=hdrs, json_body=body, allow_localhost=allow_localhost, memory=memory)
        else:
            _, resp = _http_json("POST", f"{base}/v1/products", headers=hdrs, json_body=body, allow_localhost=allow_localhost, memory=memory)
        prod = resp.get("product") if isinstance(resp, dict) and isinstance(resp.get("product"), dict) else resp
        ext_id = str(prod.get("id") or ext_id or "")
        ext_url = str(prod.get("url") or ext_url or "")

    elif target_st == "whop":
        body = {
            "title": draft["title"],
            "description": draft["description"],
            "company_id": acc.get("external_store_id") or "",
            "price": float(draft["price_usdt"]),
            "currency": (draft["currency"] or acc["currency"] or "usd").lower(),
            "delivery_url": draft.get("delivery_url") or "",
        }
        if ext_id:
            _, resp = _http_json("PATCH", f"{base}/products/{ext_id}", headers=hdrs, json_body=body, allow_localhost=allow_localhost, memory=memory)
        else:
            _, resp = _http_json("POST", f"{base}/products", headers=hdrs, json_body=body, allow_localhost=allow_localhost, memory=memory)
        prod = resp.get("data") if isinstance(resp, dict) and isinstance(resp.get("data"), dict) else resp
        ext_id = str(prod.get("id") or ext_id or "")
        ext_url = str(prod.get("url") or prod.get("route") or ext_url or "")

    note = _msg(f"Товар отправлен в {spec['title']} с подтверждением владельца (external_product_id={ext_id}).",
        f"The product was sent to {spec['title']} with the owner's confirmation (external_product_id={ext_id}).")
    with freelance_autonomy._lock_of(memory):
        same = conn.execute(
            """
            UPDATE ark_digital_product_draft
            SET store_type = ?, store_account_id = ?, owner_approved = 1, status = 'published',
                external_product_id = ?, external_url = ?, publish_note = ?, updated_at = ?
            WHERE user_id = ? AND draft_id = ? AND updated_at = ?
            """,
            (target_st, acc["store_account_id"], ext_id, ext_url, note, now, memory.user_id, draft["draft_id"], draft["updated_at"]),
        ).rowcount
        if not same:      # владелец поправил черновик, пока магазин отвечал: там прежний текст и цена
            conn.execute(
                "UPDATE ark_digital_product_draft SET store_type = ?, store_account_id = ?, external_product_id = ?, external_url = ?, "
                "publish_note = ? WHERE user_id = ? AND draft_id = ?",
                (target_st, acc["store_account_id"], ext_id, ext_url,
                 _msg("Вы изменили товар во время отправки. В магазине прежний вариант — отправьте ещё раз.",
                      "You changed the product while it was being sent. The store has the earlier version — send it again."),
                 memory.user_id, draft["draft_id"]),
            )
        conn.commit()
        updated_row = conn.execute(
            "SELECT * FROM ark_digital_product_draft WHERE user_id = ? AND draft_id = ?",
            (memory.user_id, draft["draft_id"]),
        ).fetchone()

    audit_chain.append_audit(
        memory,
        "digital_product_published",
        {"draft_id": draft["draft_id"], "store_type": target_st, "external_product_id": ext_id},
        agent_id=str(acc.get("agent_id") or "aifa"),
    )
    return {
        "ok": True,
        "published_via_api": True,
        "external_product_id": ext_id,
        "external_url": ext_url,
        "draft": _public_draft_dict(dict(updated_row)),
    }


def _money_from_cents_or_float(val: Any, *, always_cents: bool = True) -> float:
    if isinstance(val, bool) or val is None:
        return 0.0
    try:
        amount = float(str(val).strip().lstrip("$"))
    except (TypeError, ValueError, OverflowError):
        return 0.0
    if not 0 < amount < float("inf"):
        return 0.0
    if always_cents:
        if not amount.is_integer():
            return 0.0
        amount /= 100
    return round(amount, 2)


def _lemon_order_usd(attributes: dict) -> float:
    cents = attributes.get("total_usd")
    if cents is None and attributes.get("currency") == "USD":
        cents = attributes.get("total")
    return _money_from_cents_or_float(cents, always_cents=True)


def _find_order_by_external_sale(memory, store_type: str, external_sale_id: str) -> dict[str, Any] | None:
    if not external_sale_id:
        return None
    conn = memory.store.conn
    with freelance_autonomy._lock_of(memory):
        row = conn.execute(
            "SELECT * FROM ark_freelance_order WHERE user_id = ? AND platform = ? AND external_job_id = ? "
            "ORDER BY created_at DESC LIMIT 1",
            (memory.user_id, store_type, external_sale_id),
        ).fetchone()
    return dict(row) if row is not None else None


def _normalize_store_items(raw_items: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_items, list):
        return []
    out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for idx, it in enumerate(raw_items):
        if not isinstance(it, dict):
            continue
        iid = str(it.get("item_id") or it.get("id") or f"item-{idx + 1}").strip()
        if not iid or iid in seen_ids:
            continue
        amt_minor = it.get("amount_minor")
        if type(amt_minor) is not int:
            amt_usd = _money_from_cents_or_float(it.get("amount") if it.get("amount") is not None else it.get("price"), always_cents=False)
            amt_minor = int(round(amt_usd * 100))
        if type(amt_minor) is not int or amt_minor <= 0:
            continue
        seen_ids.add(iid)
        out.append({"item_id": iid, "amount_minor": amt_minor})
    return out


def _ingest_autopilot_sale_or_refund(
    memory,
    *,
    acc: dict[str, Any],
    external_sale_id: str,
    product_title: str,
    gross_usd: float,
    customer_email: str,
    is_refund: bool = False,
    refund_reason: str = _msg("Возврат по цифровому заказу", "Refund of a digital order"),
    refund_amount_usd: float = 0.0,
    refund_ref: str = "",
    cumulative_refund: bool = False,
    items: list[dict[str, Any]] | None = None,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Записывает продажу из магазина с work_mode='autopilot' (20% CODE), либо фиксирует полный/частичный возврат."""
    _ensure_schema(memory)
    st = str(acc["store_type"])
    aid = str(acc.get("agent_id") or "aifa")
    ext_id = str(external_sale_id or "").strip()
    existing = _find_order_by_external_sale(memory, st, ext_id)
    account_id = str(acc["store_account_id"])
    scope = (memory.user_id, account_id, ext_id)
    if existing and str(existing.get("account_id") or "") != account_id:
        return {"ok": False, "action": "requires_reconciliation", "external_sale_id": ext_id,
                "reason": "store_account_mismatch"}
    if not is_refund:
        with freelance_autonomy._lock_of(memory):
            unmatched = memory.store.conn.execute(
                "SELECT 1 FROM ark_store_unmatched_refund WHERE user_id=? AND store_account_id=? AND sale_id=?",
                scope).fetchone()
        if unmatched:
            return {"ok": False, "action": "requires_reconciliation", "external_sale_id": ext_id,
                    "reason": "refund_received_before_sale"}

    if is_refund:
        if existing is None:
            with freelance_autonomy._lock_of(memory):
                memory.store.conn.execute("INSERT OR IGNORE INTO ark_store_unmatched_refund VALUES (?,?,?)", scope)
                memory.store.conn.commit()
            return {"ok": True, "action": "refund_awaiting_sale", "external_sale_id": ext_id}
        if existing["status"] == "refunded":
            return {"ok": True, "action": "refund_already_recorded", "order_id": existing["order_id"], "external_sale_id": ext_id}

        order_gross_usd = float(existing.get("proposed_usdt") or existing.get("budget_usdt") or gross_usd or 0.0)
        order_gross_minor = max(0, int(round(order_gross_usd * 100)))
        req_refund_usd = round(float(refund_amount_usd or 0.0), 2)
        req_refund_minor = int(round(req_refund_usd * 100)) if req_refund_usd > 0 else 0
        if cumulative_refund and req_refund_minor > 0:
            with freelance_autonomy._lock_of(memory):
                prev_row = memory.store.conn.execute(
                    "SELECT COALESCE(SUM(amount_minor), 0) AS s FROM ark_store_refund_allocation "
                    "WHERE user_id=? AND store_account_id=? AND sale_id=?",
                    scope,
                ).fetchone()
            prev_minor = int(prev_row["s"] or 0) if prev_row else 0
            if req_refund_minor > order_gross_minor:
                return {
                    "ok": False,
                    "action": "requires_reconciliation",
                    "order_id": existing["order_id"],
                    "external_sale_id": ext_id,
                    "reason": "refund_exceeds_sale",
                }
            req_refund_minor = req_refund_minor - prev_minor
            if req_refund_minor <= 0:
                return {
                    "ok": True,
                    "action": "partial_refund_already_recorded",
                    "order_id": existing["order_id"],
                    "external_sale_id": ext_id,
                    "total_refunded_minor": prev_minor,
                }
        is_partial = 0 < req_refund_minor < order_gross_minor
        if not is_partial and cumulative_refund and req_refund_minor > 0:
            # Кумулятивный возврат в сумме закрыл 100% остатка (prev_minor + req_refund_minor == order_gross_minor)
            pass

        if is_partial:
            now_r = float(now_ts if now_ts is not None else time.time())
            eff_ref = str(refund_ref or f"partial:{req_refund_minor}").strip()[:128]
            with freelance_autonomy._lock_of(memory):
                conn = memory.store.conn
                dup_ref = conn.execute(
                    "SELECT 1 FROM ark_store_refund_allocation WHERE user_id=? AND store_account_id=? AND sale_id=? AND refund_ref=? LIMIT 1",
                    (memory.user_id, account_id, ext_id, eff_ref),
                ).fetchone()
                if dup_ref is not None:
                    return {
                        "ok": True,
                        "action": "partial_refund_already_recorded",
                        "order_id": existing["order_id"],
                        "external_sale_id": ext_id,
                        "refund_ref": eff_ref,
                    }
                prior_rows = conn.execute(
                    "SELECT item_id, SUM(amount_minor) AS s FROM ark_store_refund_allocation "
                    "WHERE user_id=? AND store_account_id=? AND sale_id=? GROUP BY item_id",
                    (memory.user_id, account_id, ext_id),
                ).fetchall()
                prior_by_item = {str(r["item_id"]): int(r["s"] or 0) for r in prior_rows}
                already_minor = sum(prior_by_item.values())
                if already_minor + req_refund_minor > order_gross_minor:
                    return {
                        "ok": False,
                        "action": "requires_reconciliation",
                        "order_id": existing["order_id"],
                        "external_sale_id": ext_id,
                        "reason": "refund_exceeds_sale",
                    }
                hold_row = conn.execute(
                    "SELECT * FROM ark_owner_payout_hold WHERE user_id=? AND order_id=? ORDER BY created_at DESC LIMIT 1",
                    (memory.user_id, existing["order_id"]),
                ).fetchone()
                if hold_row is not None and hold_row["status"] in ("releasable", "released"):
                    return {
                        "ok": False,
                        "action": "requires_reconciliation",
                        "order_id": existing["order_id"],
                        "external_sale_id": ext_id,
                        "reason": f"partial_refund_after_{hold_row['status']}",
                    }
                stored_items_row = conn.execute(
                    "SELECT items_json FROM ark_store_order_items WHERE user_id=? AND store_account_id=? AND sale_id=?",
                    scope,
                ).fetchone()
                eff_items = _normalize_store_items(items)
                if not eff_items and stored_items_row and stored_items_row["items_json"]:
                    try:
                        eff_items = _normalize_store_items(json.loads(stored_items_row["items_json"]))
                    except Exception:
                        eff_items = []
                if eff_items and sum(int(i["amount_minor"]) for i in eff_items) == order_gross_minor:
                    allocs = allocate_partial_refund_minor(req_refund_minor, eff_items, already_refunded_by_item=prior_by_item)
                else:
                    allocs = [{"item_id": "__order__", "allocated_minor": req_refund_minor}]
                for al in allocs:
                    if int(al["allocated_minor"]) <= 0:
                        continue
                    conn.execute(
                        "INSERT INTO ark_store_refund_allocation "
                        "(alloc_id, user_id, store_account_id, sale_id, refund_ref, item_id, amount_minor, created_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                        (f"rfa-{uuid.uuid4().hex[:10]}", memory.user_id, account_id, ext_id, eff_ref, al["item_id"], int(al["allocated_minor"]), now_r),
                    )
                new_total_refund_minor = already_minor + req_refund_minor
                if new_total_refund_minor < order_gross_minor and hold_row is not None and hold_row["status"] == "held_14d":
                    ratio = req_refund_minor / float(order_gross_minor)
                    cur_hold_gross = float(hold_row["gross_usdt"] or order_gross_usd)
                    cur_hold_net = float(hold_row["owner_net_usdt"] or 0.0)
                    red_gross = round(order_gross_usd * ratio, 4)
                    red_net = round(cur_hold_net * (red_gross / max(cur_hold_gross, 1e-6)), 4)
                    conn.execute(
                        "UPDATE ark_owner_payout_hold SET gross_usdt = MAX(0, ROUND(gross_usdt - ?, 4)), "
                        "owner_net_usdt = MAX(0, ROUND(owner_net_usdt - ?, 4)) WHERE hold_id = ? AND user_id = ?",
                        (red_gross, red_net, hold_row["hold_id"], memory.user_id),
                    )
                    remain_ratio = max(0.0, (cur_hold_gross - red_gross) / max(cur_hold_gross, 1e-6))
                    conn.execute(
                        "UPDATE ark_agent_ledger SET gross_usdt = MAX(0, ROUND(gross_usdt * ?, 4)), "
                        "agent_amount_usdt = MAX(0, ROUND(agent_amount_usdt * ?, 4)), updated_at = ? "
                        "WHERE user_id = ? AND order_id = ? AND status IN ('pending', 'credited')",
                        (remain_ratio, remain_ratio, now_r, memory.user_id, existing["order_id"]),
                    )
                    freelance_autonomy.reduce_fee_invoice_after_refund(memory, conn, str(existing["order_id"]), keep_ratio=remain_ratio)
                    try:
                        from . import token_autonomy as _ta
                        _ta._ensure(memory)
                        src_like = f"freelance:%:{existing['order_id']}"
                        pos_rows = conn.execute(
                            "SELECT agent_id, source, SUM(revenue_usdt) AS net_rev, "
                            "MAX(compute_share_pct) AS csp, SUM(allocated_compute_usdt) AS net_comp "
                            "FROM ark_earned_treasury WHERE user_id = ? AND source LIKE ? GROUP BY agent_id, source",
                            (memory.user_id, src_like),
                        ).fetchall()
                        for er in pos_rows:
                            rev_delta = round(float(er["net_rev"] or 0.0) * (red_gross / max(cur_hold_gross, 1e-6)), 6)
                            comp_delta = round(float(er["net_comp"] or 0.0) * (red_gross / max(cur_hold_gross, 1e-6)), 6)
                            if rev_delta > 0 or comp_delta > 0:
                                conn.execute(
                                    "INSERT INTO ark_earned_treasury (entry_id, user_id, agent_id, source, revenue_usdt, compute_share_pct, "
                                    "allocated_compute_usdt, note, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                    (f"ern-{uuid.uuid4().hex[:10]}", memory.user_id, er["agent_id"], er["source"],
                                     -rev_delta, float(er["csp"] or 0.0), -comp_delta,
                                     _msg(f"Частичный возврат {eff_ref}: {refund_reason}", f"Partial refund {eff_ref}: {refund_reason}")[:240], now_r),
                                )
                    except Exception:
                        pass
                conn.commit()

            if already_minor + req_refund_minor < order_gross_minor:
                return {
                    "ok": True,
                    "action": "partial_refund_processed",
                    "order_id": existing["order_id"],
                    "external_sale_id": ext_id,
                    "refund_ref": eff_ref,
                    "refund_minor": req_refund_minor,
                    "total_refunded_minor": already_minor + req_refund_minor,
                    "allocations": allocs,
                }
            # Накопленные частичные возвраты достигли полной суммы заказа — закрываем как полный возврат ниже.

        if existing["status"] == "unverified_payout":
            now_r = float(now_ts if now_ts is not None else time.time())
            with freelance_autonomy._lock_of(memory):
                memory.store.conn.execute(
                    "UPDATE ark_freelance_order SET status = 'refunded', payout_cancel_reason = ?, updated_at = ? "
                    "WHERE user_id = ? AND order_id = ?",
                    (refund_reason[:200], now_r, memory.user_id, existing["order_id"]),
                )
                memory.store.conn.commit()
            return {"ok": True, "action": "refund_processed", "order_id": existing["order_id"], "external_sale_id": ext_id}
        disputed = freelance_autonomy.dispute_held_payout(
            memory,
            order_id=existing["order_id"],
            reason=refund_reason,
            now_ts=now_ts,
        )
        return {
            "ok": True,
            "action": "refund_processed",
            "order_id": existing["order_id"],
            "external_sale_id": ext_id,
            "dispute": disputed,
        }

    if existing is not None:
        return {
            "ok": True,
            "action": "already_synced",
            "order_id": existing["order_id"],
            "external_sale_id": ext_id,
            "work_mode": ("autopilot" if float(existing.get("platform_fee_pct") or 0.0) >= freelance_autonomy.AUTOPILOT_FEE_PCT else "assisted"),
            "platform_fee_pct": existing.get("platform_fee_pct"),
        }

    spec = STORE_SPECS[st]
    price = round(float(gross_usd or 0), 2)
    if not 0 < price < float("inf"):
        return {"ok": False, "action": "requires_reconciliation", "external_sale_id": ext_id,
                "reason": "gross_amount_unconfirmed"}
    ingested = freelance_autonomy.evaluate_and_ingest_job(
        memory,
        platform=st,
        title=str(product_title or f"Digital Product ({spec['title']})"),
        brief=_msg(f"Автоматическая продажа цифрового товара в {spec['title']} (order={ext_id}).", f"Automatic sale of a digital product on {spec['title']} (order={ext_id})."),
        budget_usdt=price,
        estimated_tokens=500,
        estimated_hours=0.25,
        exchange_fee_pct=float(spec.get("default_fee_pct") or 0.0),
        account_id=str(acc["store_account_id"]),
        external_job_id=ext_id,
        assigned_agent=aid,
        client_email=str(customer_email or "").strip(),
        work_mode="autopilot",
        now_ts=now_ts,
    )
    order_id = str(ingested["order_id"])
    norm_items = _normalize_store_items(items)
    if norm_items:
        with freelance_autonomy._lock_of(memory):
            memory.store.conn.execute(
                "INSERT OR REPLACE INTO ark_store_order_items (user_id, store_account_id, sale_id, items_json) VALUES (?, ?, ?, ?)",
                (memory.user_id, account_id, ext_id, json.dumps(norm_items, ensure_ascii=False)),
            )
            memory.store.conn.commit()
    # Подбираем цифровую ссылку выдачи из черновиков/опубликованных товаров этой витрины
    matched_delivery_url = ""
    matched_file_ref = ""
    try:
        prod_low = str(product_title or "").strip().lower()
        dr_rows = memory.store.conn.execute(
            "SELECT title, delivery_url, file_ref, status FROM ark_digital_product_draft "
            "WHERE user_id = ? AND store_type = ? ORDER BY owner_approved DESC, updated_at DESC LIMIT 20",
            (memory.user_id, st),
        ).fetchall()
        for dr_r in dr_rows:
            t_low = str(dr_r["title"] or "").strip().lower()
            if prod_low and t_low and (prod_low in t_low or t_low in prod_low):
                matched_delivery_url = str(dr_r["delivery_url"] or "")
                matched_file_ref = str(dr_r["file_ref"] or "")
                break
        if not matched_delivery_url and dr_rows:
            matched_delivery_url = str(dr_rows[0]["delivery_url"] or "")
            matched_file_ref = str(dr_rows[0]["file_ref"] or "")
    except Exception:
        pass
    # Замечание 1 (Payhip): подпись sha256(api_key) постоянная и не зависит от тела, а API продаж у Payhip нет.
    # Продажи с Payhip помечаются «не подтверждена» (verified=False) и НЕ начисляются в итоговые суммы до кнопки владельца.
    if st == "payhip":
        now_s = float(now_ts if now_ts is not None else time.time())
        with freelance_autonomy._lock_of(memory):
            conn = memory.store.conn
            conn.execute(
                "UPDATE ark_freelance_order SET status = 'unverified_payout', sale_verified = 0, "
                "updated_at = ? WHERE user_id = ? AND order_id = ?",
                (now_s, memory.user_id, order_id),
            )
            conn.commit()
        return {
            "ok": True,
            "action": "sale_pending_owner_verification",
            "verified": False,
            "order_id": order_id,
            "external_sale_id": ext_id,
            "work_mode": "autopilot",
            "code_fee_pct": freelance_autonomy.AUTOPILOT_FEE_PCT,
            "gross_usdt": price,
            "delivery_url": matched_delivery_url,
            "file_ref": matched_file_ref,
            "note": _msg("Payhip: продажа не подтверждена (verified=false) — подпись sha256(api_key) статична; доли и комиссия не начислены до подтверждения владельцем.",
                "Payhip: the sale is not confirmed (verified=false) — the sha256(api_key) signature is static; shares and commission are not credited until the owner confirms."),
            "client_lock": ingested.get("client_lock"),
        }

    if matched_delivery_url or matched_file_ref:
        try:
            deliv_note, _ = freelance_autonomy.sanitize_for_delivery(
                _msg(f"Цифровая выдача {spec['title']}: ссылка={matched_delivery_url or 'на витрине'} файл={matched_file_ref or 'digital_item'}", f"Digital delivery {spec['title']}: link={matched_delivery_url or 'on the storefront'} file={matched_file_ref or 'digital_item'}")
            )
            with freelance_autonomy._lock_of(memory):
                memory.store.conn.execute(
                    "UPDATE ark_freelance_order SET delivery_preview = ? WHERE user_id = ? AND order_id = ?",
                    (deliv_note[:1000], memory.user_id, order_id),
                )
                memory.store.conn.commit()
        except Exception:
            pass

    settled = freelance_autonomy.settle_paid_order(
        memory,
        order_id,
        paid_usdt=price,
        agent_id=aid,
        now_ts=now_ts,
    )
    accepted = freelance_autonomy.accept_delivery(
        memory,
        order_id,
        accepted_by=f"{st}:instant_delivery",
        now_ts=now_ts,
    )
    return {
        "ok": True,
        "action": "sale_ingested_autopilot",
        "verified": True,
        "order_id": order_id,
        "external_sale_id": ext_id,
        "work_mode": "autopilot",
        "code_fee_pct": freelance_autonomy.AUTOPILOT_FEE_PCT,
        "gross_usdt": price,
        "delivery_url": matched_delivery_url,
        "file_ref": matched_file_ref,
        "settled": settled,
        "accepted": accepted,
        "client_lock": ingested.get("client_lock"),
    }


def confirm_unverified_store_sale(
    memory,
    order_id: str,
    *,
    owner_approved: bool = False,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Подтверждает продажу Payhip кнопкой владельца (owner_approved=True) после сверки с выплатой и начисляет доли."""
    _ensure_schema(memory)
    if not owner_approved:
        raise PermissionError(_msg("Подтверждение выплаты Payhip требует явного действия владельца (owner_approved=True).",
            "Confirming a Payhip payout needs an explicit action by the owner (owner_approved=True)."))
    oid = str(order_id or "").strip()
    with freelance_autonomy._lock_of(memory):
        row = memory.store.conn.execute(
            "SELECT * FROM ark_freelance_order WHERE user_id = ? AND order_id = ?",
            (memory.user_id, oid),
        ).fetchone()
    if row is None:
        raise KeyError(_msg(f"Заказ не найден: {oid}", f"Order not found: {oid}"))
    ord_d = dict(row)
    if ord_d.get("status") == "paid" and int(ord_d.get("sale_verified", 1)) == 1:
        return {"ok": True, "verified": True, "already_confirmed": True, "order_id": oid}

    price = float(ord_d.get("proposed_usdt") or ord_d.get("budget_usdt") or 0.0)
    with freelance_autonomy._lock_of(memory):
        ref_row = memory.store.conn.execute(
            "SELECT COALESCE(SUM(amount_minor), 0) AS s FROM ark_store_refund_allocation "
            "WHERE user_id = ? AND store_account_id = ? AND sale_id = ?",
            (memory.user_id, str(ord_d.get("account_id") or ""), str(ord_d.get("external_job_id") or "")),
        ).fetchone()
    refunded_minor = int(ref_row["s"] or 0) if ref_row else 0
    if refunded_minor > 0:
        price = round(max(0.0, price - (refunded_minor / 100.0)), 2)
    aid = str(ord_d.get("assigned_agent") or "aifa")
    now_s = float(now_ts if now_ts is not None else time.time())
    with freelance_autonomy._lock_of(memory):
        memory.store.conn.execute(
            "UPDATE ark_freelance_order SET sale_verified = 1, status = 'evaluated', updated_at = ? "
            "WHERE user_id = ? AND order_id = ?",
            (now_s, memory.user_id, oid),
        )
        memory.store.conn.commit()
    settled = freelance_autonomy.settle_paid_order(
        memory,
        oid,
        paid_usdt=price,
        agent_id=aid,
        now_ts=now_s,
    )
    accepted = freelance_autonomy.accept_delivery(
        memory,
        oid,
        accepted_by="owner_verified_payhip",
        now_ts=now_s,
    )
    return {
        "ok": True,
        "verified": True,
        "order_id": oid,
        "settled": settled,
        "accepted": accepted,
    }


def sync_store_sales(memory, store_account_id: str, *, allow_localhost: bool = False,
                     now_ts: float | None = None) -> dict[str, Any]:
    try:
        return _sync_store_sales(memory, store_account_id, allow_localhost=allow_localhost, now_ts=now_ts)
    except _StoreResponseError as exc:
        return {"ok": False, "store_account_id": store_account_id, "status_code": exc.status_code,
                "error": _msg("Не удалось прочитать продажи.", "Could not read the sales.")}


MAX_STORE_SYNC_PAGES = 50


def _same_store_origin_url(base_url: str, candidate: str) -> str:
    cand = str(candidate or "").strip()
    if not cand:
        return ""
    if cand.startswith("/"):
        return f"{base_url.rstrip('/')}{cand}"
    base_p = urllib.parse.urlsplit(base_url)
    cand_p = urllib.parse.urlsplit(cand)
    def _port(p: urllib.parse.SplitResult) -> int:
        if p.port is not None:
            return p.port
        return 443 if p.scheme == "https" else (80 if p.scheme == "http" else -1)
    if (
        cand_p.scheme.lower() != base_p.scheme.lower()
        or (cand_p.hostname or "").lower() != (base_p.hostname or "").lower()
        or _port(cand_p) != _port(base_p)
    ):
        raise _StoreResponseError(502)
    return cand


def _set_url_query_param(url: str, key: str, value: str) -> str:
    parts = urllib.parse.urlsplit(url)
    q = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
    q[key] = value
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, urllib.parse.urlencode(q), ""))


def _next_store_page_url(st: str, base: str, current_url: str, page_num: int, res: dict[str, Any]) -> str:
    links = res.get("links") if isinstance(res.get("links"), dict) else {}
    raw_next = links.get("next") or res.get("next_page_url")
    if isinstance(raw_next, str) and raw_next.strip():
        return _same_store_origin_url(base, raw_next)
    if st == "gumroad":
        npk = res.get("next_page_key")
        if isinstance(npk, str) and npk.strip():
            return _set_url_query_param(f"{base}/sales", "page_key", npk.strip())
    if st == "sellfy":
        pag = res.get("pagination") if isinstance(res.get("pagination"), dict) else {}
        meta = res.get("meta") if isinstance(res.get("meta"), dict) else {}
        nc = res.get("next_cursor") or pag.get("next_cursor")
        if isinstance(nc, str) and nc.strip():
            return _set_url_query_param(f"{base}/v1/orders", "cursor", nc.strip())
        if pag.get("has_more") is True or meta.get("has_more") is True:
            return _set_url_query_param(f"{base}/v1/orders", "page", str(page_num + 1))
    if st == "whop":
        pag = res.get("pagination") if isinstance(res.get("pagination"), dict) else {}
        pinfo = res.get("page_info") if isinstance(res.get("page_info"), dict) else {}
        np = pag.get("next_page")
        if type(np) is int and np > page_num:
            return _set_url_query_param(f"{base}/payments", "page", str(np))
        if pinfo.get("has_next_page") is True and isinstance(pinfo.get("end_cursor"), str) and pinfo["end_cursor"].strip():
            return _set_url_query_param(f"{base}/payments", "after", pinfo["end_cursor"].strip())
    return ""


def _lemon_refund_usd(attr: dict) -> float:
    cents = attr.get("refunded_amount_usd")
    if cents is None and attr.get("currency") == "USD":
        cents = attr.get("refunded_amount")
    return _money_from_cents_or_float(cents, always_cents=True)


def _sync_store_sales(
    memory,
    store_account_id: str,
    *,
    allow_localhost: bool = False,
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Читает все страницы заказов и продаж из API магазина и заводит их (плюс полные/частичные возвраты) в автономный учёт."""
    acc = _get_store_row(memory, store_account_id)
    st = str(acc["store_type"])
    spec = STORE_SPECS[st]
    if not spec["supports_sales_pull"]:
        return {
            "ok": True,
            "store_account_id": store_account_id,
            "store_type": st,
            "pull_supported": False,
            "pages_fetched": 0,
            "truncated": False,
            "imported_count": 0,
            "refunded_count": 0,
            "note": _msg(f"{spec['title']} не предоставляет endpoint чтения продаж в публичном API; используйте webhook.",
                f"{spec['title']} has no sales endpoint in its public API; use the webhook."),
        }

    api_key = freelance_autonomy._unseal_secret(memory, acc["api_key_enc"])
    if not api_key:
        raise PermissionError(_msg("API-ключ магазина недоступен.", "The store API key is not available."))
    base = str(acc["api_base_url"]).rstrip("/")
    hdrs = _store_headers(st, api_key)

    first_paths = {
        "lemonsqueezy": f"{base}/orders",
        "gumroad": f"{base}/sales",
        "sellfy": f"{base}/v1/orders",
        "whop": f"{base}/payments",
    }
    next_url: str = first_paths[st]
    seen_urls: set[str] = set()
    pages_fetched = 0
    truncated = False
    parsed_items: list[dict[str, Any]] = []

    while next_url:
        if next_url in seen_urls:
            break
        if pages_fetched >= MAX_STORE_SYNC_PAGES:
            truncated = True
            break
        seen_urls.add(next_url)
        code, res = _http_json("GET", next_url, headers=hdrs, allow_localhost=allow_localhost, memory=memory)
        if not 200 <= code < 300:
            return {"ok": False, "status_code": code, "store_type": st, "pages_fetched": pages_fetched, "error": _msg("Не удалось прочитать продажи.", "Could not read the sales.")}

        pages_fetched += 1
        if st == "lemonsqueezy":
            if not isinstance(res, dict) or not isinstance(res.get("data"), list):
                raise _StoreResponseError(502)
            for item in (res.get("data") or []):
                attr = item.get("attributes") or {}
                first_item = attr.get("first_order_item") or {}
                status_s = str(attr.get("status") or "").lower()
                if status_s not in ("paid", "refunded", "partial_refund", "partially_refunded"):
                    parsed_items.append({"sale_id": str(item.get("id") or ""), "review": status_s or "unknown_status"})
                    continue
                gross_v = _lemon_order_usd(attr)
                ref_v = _lemon_refund_usd(attr)
                full_ref = status_s == "refunded" or bool(attr.get("refunded"))
                part_ref = (not full_ref) and (status_s in ("partial_refund", "partially_refunded") or ref_v > 0)
                parsed_items.append({
                    "sale_id": str(item.get("id") or ""),
                    "title": str(first_item.get("product_name") or attr.get("product_name") or "Lemon Squeezy Order"),
                    "gross_usd": gross_v,
                    "email": str(attr.get("user_email") or ""),
                    "is_refund": full_ref,
                    "partial_refund_usd": ref_v if part_ref else 0.0,
                    "items": attr.get("order_items") or attr.get("items"),
                })
        elif st == "gumroad":
            if not isinstance(res, dict) or not isinstance(res.get("sales"), list):
                raise _StoreResponseError(502)
            for sale in (res.get("sales") or []):
                gross_v = _money_from_cents_or_float(sale.get("price"), always_cents=True)
                full_ref = bool(sale.get("refunded")) or bool(sale.get("chargebacked"))
                ref_v = _money_from_cents_or_float(sale.get("refunded_amount"), always_cents=True)
                if not ref_v and sale.get("amount_refundable") is not None and bool(sale.get("partially_refunded")):
                    rem_v = _money_from_cents_or_float(sale.get("amount_refundable"), always_cents=True)
                    ref_v = round(max(0.0, gross_v - rem_v), 2)
                part_ref = (not full_ref) and ref_v > 0
                parsed_items.append({
                    "sale_id": str(sale.get("id") or ""),
                    "title": str(sale.get("product_name") or "Gumroad Sale"),
                    "gross_usd": gross_v,
                    "email": str(sale.get("email") or ""),
                    "is_refund": full_ref,
                    "partial_refund_usd": ref_v if part_ref else 0.0,
                    "items": sale.get("items"),
                })
        elif st == "sellfy":
            if not isinstance(res, dict) or not any(isinstance(res.get(key), list) for key in ("orders", "data")):
                raise _StoreResponseError(502)
            orders_list = res.get("orders") if isinstance(res.get("orders"), list) else (res.get("data") or [])
            for ord_item in orders_list:
                cust = ord_item.get("customer") or {}
                items = ord_item.get("items") or []
                p_title = str(items[0].get("title") or items[0].get("name")) if items else "Sellfy Order"
                status_s = str(ord_item.get("status") or "").upper()
                if status_s not in ("COMPLETED", "PAID", "REFUNDED", "PARTIAL_REFUND", "PARTIALLY_REFUNDED"):
                    parsed_items.append({"sale_id": str(ord_item.get("id") or ""), "review": status_s or "unknown_status"})
                    continue
                gross_v = _money_from_cents_or_float(ord_item.get("amount"), always_cents=True)
                ref_v = _money_from_cents_or_float(ord_item.get("refunded_amount"), always_cents=True)
                full_ref = status_s in ("REFUNDED", "CANCELED", "CANCELLED")
                part_ref = (not full_ref) and (status_s in ("PARTIAL_REFUND", "PARTIALLY_REFUNDED") or ref_v > 0)
                parsed_items.append({
                    "sale_id": str(ord_item.get("id") or ""),
                    "title": p_title,
                    "gross_usd": gross_v,
                    "email": str(cust.get("email") or ord_item.get("email") or ""),
                    "is_refund": full_ref,
                    "partial_refund_usd": ref_v if part_ref else 0.0,
                    "items": items if isinstance(items, list) else None,
                })
        elif st == "whop":
            if not isinstance(res, dict) or not any(isinstance(res.get(key), list) for key in ("payments", "data")):
                raise _StoreResponseError(502)
            payments = res.get("data") if isinstance(res.get("data"), list) else (res.get("payments") or [])
            for pay in payments:
                usr = pay.get("user") or {}
                prd = pay.get("product") or {}
                status_s = str(pay.get("status") or "").lower()
                if status_s not in ("paid", "succeeded", "refunded", "partially_refunded"):
                    parsed_items.append({"sale_id": str(pay.get("id") or ""), "review": status_s or "unknown_status"})
                    continue
                amt = pay.get("final_amount") if pay.get("final_amount") is not None else pay.get("amount")
                gross_v = _money_from_cents_or_float(amt, always_cents=False)
                ref_v = _money_from_cents_or_float(pay.get("refunded_amount"), always_cents=False)
                full_ref = status_s == "refunded" or (pay.get("amount_after_refunds") == 0 and ref_v > 0)
                part_ref = (not full_ref) and ref_v > 0
                parsed_items.append({
                    "sale_id": str(pay.get("id") or ""),
                    "title": str(prd.get("title") or pay.get("product_title") or "Whop Payment"),
                    "gross_usd": gross_v,
                    "email": str(usr.get("email") or pay.get("email") or ""),
                    "is_refund": full_ref,
                    "partial_refund_usd": ref_v if part_ref else 0.0,
                    "items": pay.get("items"),
                })

        next_url = _next_store_page_url(st, base, next_url, pages_fetched, res)

    imported = 0
    refunded = 0
    skipped = 0
    results: list[dict[str, Any]] = []
    for entry in parsed_items:
        if not entry["sale_id"]:
            continue
        if entry.get("review"):
            skipped += 1
            results.append({"action": "requires_reconciliation", "reason": entry["review"], "sale_id": entry["sale_id"]})
            continue
        r = _ingest_autopilot_sale_or_refund(
            memory,
            acc=acc,
            external_sale_id=entry["sale_id"],
            product_title=entry["title"],
            gross_usd=entry["gross_usd"],
            customer_email=entry["email"],
            is_refund=entry["is_refund"],
            items=entry.get("items"),
            now_ts=now_ts,
        )
        results.append(r)
        if r["action"] == "sale_ingested_autopilot":
            imported += 1
        elif r["action"] == "refund_processed":
            refunded += 1
        else:
            skipped += 1

        part_amt = float(entry.get("partial_refund_usd") or 0.0)
        if not entry["is_refund"] and part_amt > 0:
            pr = _ingest_autopilot_sale_or_refund(
                memory,
                acc=acc,
                external_sale_id=entry["sale_id"],
                product_title=entry["title"],
                gross_usd=entry["gross_usd"],
                customer_email=entry["email"],
                is_refund=True,
                refund_reason=_msg(f"Частичный возврат {st} ({entry['sale_id']})", f"Partial refund {st} ({entry['sale_id']})"),
                refund_amount_usd=part_amt,
                refund_ref=f"sync:{entry['sale_id']}:{int(round(part_amt * 100))}",
                cumulative_refund=True,
                items=entry.get("items"),
                now_ts=now_ts,
            )
            results.append(pr)
            if pr["action"] in ("partial_refund_processed", "refund_processed"):
                refunded += 1

    return {
        "ok": True,
        "pull_supported": True,
        "store_account_id": store_account_id,
        "store_type": st,
        "pages_fetched": pages_fetched,
        "truncated": truncated,
        "imported_count": imported,
        "refunded_count": refunded,
        "skipped_count": skipped,
        "results": results,
    }


def _header_ci(headers: dict[str, str], name: str) -> str:
    low = name.lower()
    for k, v in (headers or {}).items():
        if str(k).lower() == low:
            return str(v or "")
    return ""


def _verify_hmac_hex(secret: str, raw_body: bytes, provided_sig: str) -> bool:
    if not secret or not provided_sig:
        return False
    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    clean = provided_sig.strip().lower()
    if clean.startswith("sha256="):
        clean = clean[7:]
    return hmac.compare_digest(expected.lower(), clean)


def verify_and_process_store_webhook(
    memory,
    store_type: str,
    raw_body: bytes,
    headers: dict[str, str],
    *,
    store_account_id: str = "",
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Криптографически проверяет подпись вебхука каждого магазина и заводит продажу (20% автопилот) или возврат."""
    _ensure_schema(memory)
    st = _norm_store(store_type)
    acc = _find_store_row(memory, st, store_account_id)
    if acc is None:
        raise KeyError(_msg(f"Аккаунт для вебхука {st!r} не найден.", f"No account found for webhook {st!r}."))

    api_key = freelance_autonomy._unseal_secret(memory, acc.get("api_key_enc") or "")
    wh_secret = freelance_autonomy._unseal_secret(memory, acc.get("webhook_secret_enc") or "")
    if len(raw_body) > 2_000_000:
        raise ValueError("Webhook payload is too large (>2 MB).")
    body_text = raw_body.decode("utf-8", errors="replace")
    ctype = _header_ci(headers, "Content-Type").lower()

    payload: dict[str, Any]
    if "application/x-www-form-urlencoded" in ctype or (st == "gumroad" and not body_text.lstrip().startswith("{")):
        qs = urllib.parse.parse_qs(body_text, keep_blank_values=True)
        payload = {k: (v[0] if len(v) == 1 else v) for k, v in qs.items()}
    else:
        payload = json.loads(body_text)

    # 1. Криптографическая проверка подписи по правилам конкретной площадки
    ext_event_id = ""
    refund_amt_usd = 0.0
    hook_items: list[dict[str, Any]] | None = None
    if st == "lemonsqueezy":
        sig = _header_ci(headers, "X-Signature")
        if not wh_secret or not _verify_hmac_hex(wh_secret, raw_body, sig):
            raise PermissionError(_msg("Неверная подпись X-Signature для вебхука Lemon Squeezy.", "Wrong X-Signature for the Lemon Squeezy webhook."))
        ev_name = (_header_ci(headers, "X-Event-Name") or str((payload.get("meta") or {}).get("event_name") or "")).lower()
        data_obj = payload.get("data") or {}
        attr = data_obj.get("attributes") or {}
        if ev_name not in ("order_created", "order_refunded") or attr.get("status") not in ("paid", "refunded", "partial_refund", "partially_refunded"):
            return {"ok": True, "action": "requires_reconciliation", "reason": "unsupported_order_event_or_status"}
        first_item = attr.get("first_order_item") or {}
        sale_id = str(data_obj.get("id") or "")
        ext_event_id = f"{ev_name}:{sale_id}"
        is_refund = "refund" in ev_name or str(attr.get("status") or "").lower() in ("refunded", "partial_refund", "partially_refunded")
        title = str(first_item.get("product_name") or attr.get("product_name") or "Lemon Squeezy Product")
        gross = _lemon_order_usd(attr)
        refund_amt_usd = _lemon_refund_usd(attr) if is_refund else 0.0
        hook_items = attr.get("order_items") or attr.get("items")
        email = str(attr.get("user_email") or "")

    elif st == "gumroad":
        # API-02: при проверке вебхука Gumroad обязательна криптографическая HMAC-подпись по raw_body (без фолбэка на голый seller_id)
        sig = (
            _header_ci(headers, "X-Padam-Signature")
            or _header_ci(headers, "X-Signature")
            or _header_ci(headers, "X-Gumroad-Signature")
        )
        if not wh_secret or not sig or not _verify_hmac_hex(wh_secret, raw_body, sig):
            raise PermissionError(_msg("Отсутствует или неверна HMAC-подпись raw_body для вебхука Gumroad.", "Missing or wrong HMAC signature of raw_body for the Gumroad webhook."))
        inc_seller = str(payload.get("seller_id") or "")
        expected_seller = str(acc.get("external_store_id") or "")
        if expected_seller and inc_seller and not hmac.compare_digest(expected_seller, inc_seller):
            raise PermissionError(_msg("Неверный seller_id в вебхуке Gumroad.", "Wrong seller_id in the Gumroad webhook."))

        sale_id = str(payload.get("sale_id") or payload.get("id") or "")
        is_refund = str(payload.get("refunded") or "").lower() in ("true", "1", "yes")
        ext_event_id = f"{'refund' if is_refund else 'sale'}:{sale_id}"
        title = str(payload.get("product_name") or "Gumroad Product")
        gross = _money_from_cents_or_float(payload.get("price"), always_cents=True)
        email = str(payload.get("email") or "")

    elif st == "payhip":
        # API-02: при заданном webhook_secret обязателен HMAC по raw_body; без секрета допустим нативный sha256(api_key), но заказ остаётся unverified_payout до подтверждения владельцем
        x_sig = _header_ci(headers, "X-Signature") or _header_ci(headers, "X-Payhip-Signature")
        if wh_secret:
            if not x_sig or not _verify_hmac_hex(wh_secret, raw_body, x_sig):
                raise PermissionError(_msg("Отсутствует или неверна HMAC-подпись raw_body для вебхука Payhip.", "Missing or wrong HMAC signature of raw_body for the Payhip webhook."))
        else:
            sig_field = str(payload.get("signature") or "").strip().lower()
            expected_api_sha = hashlib.sha256(api_key.encode("utf-8")).hexdigest().lower() if api_key else ""
            if not (expected_api_sha and sig_field and hmac.compare_digest(expected_api_sha, sig_field)):
                raise PermissionError(_msg("Неверная подпись sha256(api_key) в вебхуке Payhip.", "Wrong sha256(api_key) signature in the Payhip webhook."))

        ev_type = str(payload.get("type") or "paid").lower()
        sale_id = str(payload.get("id") or "")
        ext_event_id = f"{ev_type}:{sale_id}"
        if ev_type not in ("paid", "refunded") or (ev_type == "refunded" and not wh_secret):
            return {"ok": True, "action": "requires_reconciliation", "reason": "unconfirmed_payhip_event"}
        is_refund = ev_type == "refunded"
        items = payload.get("items") or []
        title = str(items[0].get("product_name")) if items else str(payload.get("product_name") or "Payhip Product")
        gross = _money_from_cents_or_float(payload.get("price"), always_cents=True)
        email = str(payload.get("email") or "")

    elif st == "sellfy":
        sig = _header_ci(headers, "X-Sellfy-Signature") or _header_ci(headers, "X-Signature")
        if not wh_secret or not _verify_hmac_hex(wh_secret, raw_body, sig):
            raise PermissionError(_msg("Неверная HMAC-подпись вебхука Sellfy.", "Wrong HMAC signature of the Sellfy webhook."))
        ev_type = str(payload.get("event") or payload.get("status") or "New order").lower()
        sale_id = str(payload.get("id") or "")
        ext_event_id = f"{ev_type}:{sale_id}"
        is_refund = "refund" in ev_type or "cancel" in ev_type or str(payload.get("status") or "").upper() == "REFUNDED"
        cust = payload.get("customer") or {}
        items = payload.get("items") or []
        title = str(items[0].get("title") or items[0].get("name")) if items else str(payload.get("product_name") or "Sellfy Product")
        gross = _money_from_cents_or_float(payload.get("amount"), always_cents=True)
        email = str(cust.get("email") or payload.get("email") or "")

    else:
        # Whop Standard Webhooks: webhook-id, webhook-timestamp, webhook-signature (v1,<base64>)
        wh_id = _header_ci(headers, "webhook-id").strip()
        wh_ts_str = _header_ci(headers, "webhook-timestamp").strip()
        wh_sig_hdr = _header_ci(headers, "webhook-signature").strip()
        if not wh_secret or not wh_id or not wh_ts_str or not wh_sig_hdr:
            raise PermissionError(_msg("Отсутствуют заголовки Standard Webhooks или секрет для Whop.", "Standard Webhooks headers or the secret for Whop are missing."))
        try:
            wh_ts = int(float(wh_ts_str))
        except ValueError as e:
            raise PermissionError(_msg("Некорректный webhook-timestamp для Whop.", "Invalid webhook-timestamp for Whop.")) from e
        ref_now = int(now_ts if now_ts is not None else time.time())
        if abs(ref_now - wh_ts) > 300:
            raise PermissionError(_msg("Устаревший webhook-timestamp Whop (> 300с).", "Stale Whop webhook-timestamp (> 300 s)."))

        # Ключ Whop (ws_...) по официальной документации используется напрямую в UTF-8 без декодирования base64.
        signed_content = f"{wh_id}.{wh_ts_str}.{body_text}".encode("utf-8")
        expected_b64 = base64.b64encode(
            hmac.new(wh_secret.encode("utf-8"), signed_content, hashlib.sha256).digest()
        ).decode("ascii")
        expected_token = f"v1,{expected_b64}"
        sig_tokens = [tok.strip() for tok in wh_sig_hdr.split() if tok.strip()]
        if not any(hmac.compare_digest(expected_token, tok) for tok in sig_tokens):
            raise PermissionError(_msg("Неверная подпись Standard Webhooks для Whop.", "Wrong Standard Webhooks signature for Whop."))

        ev_type = str(payload.get("type") or payload.get("action") or "").lower()
        if ev_type not in ("payment.succeeded", "payment_succeeded", "payment.refunded", "payment_refunded"):
            return {"ok": True, "action": "requires_reconciliation", "reason": "unsupported_whop_event"}
        data_obj = payload.get("data") if isinstance(payload.get("data"), dict) else payload
        sale_id = str(data_obj.get("id") or payload.get("id") or wh_id)
        ext_event_id = wh_id
        is_refund = "refund" in ev_type or str(data_obj.get("status") or "").lower() in ("refunded", "partially_refunded")
        usr = data_obj.get("user") or {}
        prd = data_obj.get("product") or {}
        amt = data_obj.get("final_amount") if data_obj.get("final_amount") is not None else data_obj.get("amount")
        title = str(prd.get("title") or data_obj.get("product_title") or "Whop Product")
        gross = _money_from_cents_or_float(amt, always_cents=False)
        if is_refund:
            refund_amt_usd = _money_from_cents_or_float(data_obj.get("refunded_amount"), always_cents=False)
        hook_items = data_obj.get("items")
        email = str(usr.get("email") or data_obj.get("email") or "")

    # 2. Идемпотентность вебхука
    payload_hash = hashlib.sha256(raw_body).hexdigest()
    # Аудит фазы 3, FA-08: вебхук без номера продажи давал ext_event_id вида «sale:» — все такие вебхуки сливались в один
    # ключ, и каждая следующая продажа молча считалась повтором. Пустой номер → ключ из отпечатка тела.
    if not ext_event_id or ext_event_id.endswith(":"):
        ext_event_id = f"{ext_event_id}{payload_hash[:16]}"
    event_key = f"{st}:{acc['store_account_id']}:{ext_event_id}"
    conn = memory.store.conn
    with freelance_autonomy._lock_of(memory):
        dup = conn.execute(
            "SELECT * FROM ark_store_webhook_event WHERE user_id = ? AND event_key = ?",
            (memory.user_id, event_key),
        ).fetchone()
    if dup is not None:
        return {
            "ok": True,
            "duplicate": True,
            "store_type": st,
            "event_key": event_key,
            "order_id": dup["order_id"],
        }

    res = _ingest_autopilot_sale_or_refund(
        memory,
        acc=acc,
        external_sale_id=sale_id,
        product_title=title,
        gross_usd=gross,
        customer_email=email,
        is_refund=is_refund,
        refund_reason=_msg(f"Возврат по вебхуку {st} ({ext_event_id})", f"Refund by webhook {st} ({ext_event_id})"),
        refund_amount_usd=refund_amt_usd,
        refund_ref=ext_event_id,
        cumulative_refund=(st in ("lemonsqueezy", "whop") and refund_amt_usd > 0),
        items=hook_items,
        now_ts=now_ts,
    )
    order_id = str(res.get("order_id") or "")
    now = float(now_ts if now_ts is not None else time.time())
    with freelance_autonomy._lock_of(memory):
        conn.execute(
            """
            INSERT OR IGNORE INTO ark_store_webhook_event (
                event_key, user_id, store_type, store_account_id, external_event_id,
                event_kind, order_id, payload_sha256, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_key,
                memory.user_id,
                st,
                acc["store_account_id"],
                ext_event_id,
                "refund" if is_refund else "sale",
                order_id,
                payload_hash,
                now,
            ),
        )
        conn.commit()

    return {
        "ok": True,
        "duplicate": False,
        "store_type": st,
        "event_key": event_key,
        **res,
    }


def digital_stores_snapshot(memory, *, auto_seed_starters: bool = False) -> dict[str, Any]:
    """Сводка 5 магазинов цифровых товаров, подключённых аккаунтов и черновиков для Studio/MCP."""
    _ensure_schema(memory)
    stores = list_connected_stores(memory)
    drafts = list_product_drafts(memory)
    if auto_seed_starters and not drafts:
        seed_starter_product_drafts(memory)
        drafts = list_product_drafts(memory)
    conn = memory.store.conn
    with freelance_autonomy._lock_of(memory):
        events = conn.execute(
            "SELECT event_key, store_type, store_account_id, event_kind, order_id, created_at "
            "FROM ark_store_webhook_event WHERE user_id = ? ORDER BY created_at DESC LIMIT 20",
            (memory.user_id,),
        ).fetchall()
    return {
        "supported_stores": list(STORE_SPECS.values()),
        "connected_stores": stores,
        "product_drafts": drafts,
        "recent_webhook_events": [dict(r) for r in events],
        "autopilot_code_fee_pct": freelance_autonomy.AUTOPILOT_FEE_PCT,
    }
