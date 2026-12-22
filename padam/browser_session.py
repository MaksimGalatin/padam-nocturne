# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""Настоящий транспорт входа и браузерных сессий PADAM (Playwright persistent context).

Открывает видимое окно изолированного профиля браузера PADAM (не профиль Chrome владельца),
переходит на страницу регистрации/входа площадки и ждёт, пока человек войдёт на сайте
(признак: появились куки сессии площадки или адрес ушёл со страницы входа/регистрации,
таймаут по умолчанию 10 минут = 600 секунд). После входа забирает куки и закрывает окно.

Никаких выдуманных кук или статусов:
- В тестовой среде (PYTEST_CURRENT_TEST / PADAM_DISABLE_REAL_BROWSER=1) настоящий браузер
  НИКОГДА не запускается и сеть = 0.
- Если Playwright или браузер Chromium не установлен, возвращается понятная ошибка:
  «нужен браузер PADAM: установите командой python -m playwright install chromium».
"""

from __future__ import annotations

import json
import math
import os
from pathlib import Path
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any
import uuid

from . import net_guard
from .i18n import t as _msg


INSTALL_BROWSER_HINT_RU = (
    _msg("нужен браузер PADAM: установите командой `pip install playwright && python -m playwright install chromium`", "the PADAM browser is needed: install it with `pip install playwright && python -m playwright install chromium`")
)

# Признаки имён сессионных кук на площадках
_SESSION_COOKIE_HINTS = (
    "sess",
    "token",
    "auth",
    "jwt",
    "sid",
    "uid",
    "user",
    "login",
    "oauth",
    "upwork",
    "fiverr",
    "kwork",
    "freelancer",
    "gumroad",
    "whop",
    "worqen",
    "superteam",
    "laborx",
    "ruul",
)

# Официальные API площадок (Freelancer.com и др.): «кто я», чтение заказов, отправка отклика (если разрешено API)
OFFICIAL_PLATFORM_APIS: dict[str, dict[str, Any]] = {
    "freelancer": {
        "base_url": "https://www.freelancer.com/api",
        "whoami_path": "/users/0.1/self/",
        "jobs_search_path": "/projects/0.1/projects/active/",
        "place_bid_path": "/projects/0.1/bids/",
        "auth_header": "freelancer-oauth-v1",
        "allows_api_bidding": True,
        "docs_url": "https://developers.freelancer.com/docs",
    },
    "upwork": {
        "base_url": "https://www.upwork.com/api",
        "whoami_path": "/v3/users/me",
        "jobs_search_path": "/v3/profiles/v1/search/jobs",
        "place_bid_path": "",
        "auth_header": "Bearer",
        "allows_api_bidding": False,
        "docs_url": "https://www.upwork.com/developer/documentation/graphql/api/docs/index.html",
    },
    "github_sponsors": {
        "base_url": "https://api.github.com",
        "whoami_path": "/user",
        "jobs_search_path": "/search/issues?q=label:bounty+state:open",
        "place_bid_path": "",
        "auth_header": "Bearer",
        "allows_api_bidding": False,
        "docs_url": "https://docs.github.com/en/rest",
    },
    "fetch_agentverse": {
        "base_url": "https://agentverse.ai/v1",
        "whoami_path": "/agents",
        "jobs_search_path": "/almanac/search",
        "search_method": "POST",
        "place_bid_path": "",
        "auth_header": "Bearer",
        "allows_api_bidding": False,
        "docs_url": "https://fetch.ai/docs/guides/agentverse/agentverse-mailbox/utilising-the-agentverse-hosting-service",
    },
    "worqen": {
        "base_url": "https://api.worqen.com",
        "whoami_path": "/api/v1/profile/me",
        "jobs_search_path": "/api/v1/jobs",
        "place_bid_path": "/api/v1/applications",
        "wallets_path": "/api/v1/wallets",
        "search_param": "search",
        "idempotency_required": True,
        "auth_header": "Bearer",
        "allows_api_bidding": True,
        "docs_url": "https://dev.worqen.com",
    },
    "superteam_earn": {
        "base_url": "https://earn.superteam.fun/api/agents",
        "whoami_path": "/me",
        "jobs_search_path": "/listings/live",
        "place_bid_path": "/submissions/create",
        "auth_header": "Bearer",
        "allows_api_bidding": True,
        "docs_url": "https://superteam.fun/earn",
    },
    "laborx": {
        "base_url": "https://laborx.com",
        "whoami_path": "",
        "jobs_search_path": "",
        "place_bid_path": "",
        "auth_header": "Bearer",
        "allows_api_bidding": False,
        "docs_url": "https://laborx.com",
    },
}


def resolve_profile_dir(profile_rel_dir: str) -> Path:
    """Возвращает абсолютный путь к изолированному профилю браузера PADAM."""
    base = Path(os.environ.get("PADAM_BROWSER_PROFILES_ROOT") or (Path.home() / ".padam" / "browser_profiles"))
    clean_rel = str(profile_rel_dir or "default").replace("\\", "/").strip("/")
    target = (base / clean_rel).resolve()
    target.mkdir(parents=True, exist_ok=True)
    return target


def _is_auth_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(str(url or "").lower())
    path_and_q = f"{parsed.path}?{parsed.query}"
    for marker in (
        "/login", "/signin", "/sign-in", "/signup", "/sign-up", "/register",
        "/oauth", "oauth=google", "accounts.google.com", "consent.google",
        "github.com/login", "appleid.apple.com",
    ):
        if marker in path_and_q or marker in parsed.netloc:
            return True
    return False


def _has_authenticated_cookie(cookies: list[dict[str, Any]], target_url: str) -> bool:
    for c in cookies:
        name = str(c.get("name") or "").strip().lower()
        val = str(c.get("value") or "").strip()
        if not name or not val:
            continue
        if any(h in name for h in _SESSION_COOKIE_HINTS):
            return True
    return False


def run_interactive_browser_auth(
    *,
    platform_id: str,
    action: str,
    target_url: str,
    profile_dir: str,
    timeout_s: float = 600.0,
    poll_interval_s: float = 0.5,
) -> dict[str, Any]:
    """Открывает видимое окно Playwright persistent context в профиле PADAM и ждёт входа человека."""
    if os.environ.get("PYTEST_CURRENT_TEST") or os.environ.get("PADAM_DISABLE_REAL_BROWSER") == "1":
        return {
            "ok": False,
            "status": "awaiting_login",
            "error": (
                _msg("Живой браузер отключён в тестовой среде (сеть 0): подключите подменный транспорт "
                "set_browser_session_transport(...) или запустите вход из рабочего приложения Studio.",
                    "The live browser is off in the test environment (no network): connect a substitute transport set_browser_session_transport(...) or start the sign-in from the Studio desktop app.")
            ),
        }

    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return {
            "ok": False,
            "status": "error",
            "error": INSTALL_BROWSER_HINT_RU,
        }

    abs_profile = resolve_profile_dir(profile_dir)
    deadline = time.time() + max(5.0, float(timeout_s or 600.0))

    try:
        with sync_playwright() as p:
            ctx = None
            last_launch_exc: Exception | None = None
            for channel_opt in ("chrome", "msedge", None):
                try:
                    kw: dict[str, Any] = {
                        "user_data_dir": str(abs_profile),
                        "headless": False,
                        "viewport": {"width": 1280, "height": 840},
                        "args": ["--disable-blink-features=AutomationControlled"],
                        "ignore_default_args": ["--enable-automation"],
                    }
                    if channel_opt:
                        kw["channel"] = channel_opt
                    ctx = p.chromium.launch_persistent_context(**kw)
                    break
                except Exception as launch_exc:
                    last_launch_exc = launch_exc
            if ctx is None:
                return {
                    "ok": False,
                    "status": "error",
                    "error": f"{INSTALL_BROWSER_HINT_RU} ({last_launch_exc})",
                }

            try:
                page = ctx.pages[0] if ctx.pages else ctx.new_page()
                page.goto(target_url, wait_until="domcontentloaded", timeout=30000)
                initial_cookies = {
                    (str(c.get("name") or ""), str(c.get("value") or ""))
                    for c in ctx.cookies()
                }

                while time.time() < deadline:
                    if page.is_closed():
                        break
                    cur_url = page.url or ""
                    cookies = ctx.cookies()
                    fresh_cookies = [
                        c for c in cookies
                        if (str(c.get("name") or ""), str(c.get("value") or "")) not in initial_cookies
                    ]
                    left_auth_page = bool(cur_url and not cur_url.startswith("about:") and not _is_auth_url(cur_url))
                    has_sess_cookie = _has_authenticated_cookie(fresh_cookies, target_url) or (
                        left_auth_page and _has_authenticated_cookie(cookies, target_url)
                    )
                    if left_auth_page and (has_sess_cookie or len(fresh_cookies) >= 2):
                        cookie_map = {
                            str(c.get("name")): str(c.get("value"))
                            for c in cookies
                            if c.get("name") and c.get("value")
                        }
                        return {
                            "ok": True,
                            "status": "session_active",
                            "cookies": cookie_map,
                            "final_url": cur_url,
                            "verified_at": time.time(),
                        }
                    time.sleep(max(0.1, float(poll_interval_s)))

                return {
                    "ok": False,
                    "status": "awaiting_login",
                    "error": _msg("ожидает входа: окно закрыто или истёк таймаут ожидания (10 минут), куки сессии не получены.",
                        "waiting for sign-in: the window was closed or the 10-minute wait ran out, no session cookies received."),
                }
            finally:
                try:
                    ctx.close()
                except Exception:
                    pass
    except Exception as exc:
        return {
            "ok": False,
            "status": "error",
            "error": f"{INSTALL_BROWSER_HINT_RU} ({exc})",
        }


def _validate_official_api_url(url: str, *, allow_localhost: bool = False) -> None:
    net_guard.validate_outbound_url(
        url,
        allow_localhost=allow_localhost,
        allow_ipv6_loopback=False,
        allow_http_localhost=True,
        require_https=True,
    )


def call_official_platform_api(
    *,
    platform_id: str,
    op: str,
    token: str,
    api_base_url: str = "",
    query: str = "",
    project_id: str = "",
    bid_amount_usdt: float = 0.0,
    bid_currency: str = "USDT",
    bid_amount_native: float | None = None,
    pitch_text: str = "",
    period_days: int = 7,
    payee_wallet_id: str = "",
    submission_link: str = "",
    allow_localhost: bool = False,
) -> dict[str, Any]:
    """Реальные вызовы официальных API площадок (Freelancer.com и др.): whoami, search_jobs, place_bid."""
    pid = str(platform_id or "").strip().lower()
    spec = OFFICIAL_PLATFORM_APIS.get(pid)
    if spec is None:
        return {
            "ok": False,
            "platform_id": pid,
            "error": _msg(f"У площадки {pid} нет прямого публичного REST API в списке OFFICIAL_PLATFORM_APIS — используйте браузерную сессию.",
                f"Platform {pid} has no direct public REST API in OFFICIAL_PLATFORM_APIS — use a browser session."),
        }

    clean_tok = str(token or "").strip()
    if not clean_tok:
        return {"ok": False, "platform_id": pid, "error": _msg("Не передан OAuth-токен или ключ API площадки.", "No OAuth token or platform API key was given.")}

    allow_local = bool(allow_localhost or os.environ.get("PADAM_FREELANCE_ALLOW_LOCALHOST") == "1")
    if os.environ.get("PYTEST_CURRENT_TEST") and not allow_local:
        return {
            "ok": False,
            "platform_id": pid,
            "error": _msg("Внешняя сеть в тестах отключена (сеть 0). Для локального mock-сервера включите allow_localhost=True.",
                "The outside network is off in tests. For a local mock server set allow_localhost=True."),
        }

    base = (api_base_url.strip() or spec["base_url"]).rstrip("/")
    trusted = {spec["base_url"].rstrip("/")}
    if pid == "freelancer":
        trusted.add("https://www.freelancer-sandbox.com/api")
    local_host = urllib.parse.urlsplit(base).hostname
    if base not in trusted and not (allow_local and local_host in ("127.0.0.1", "localhost")):
        return {"ok": False, "sent": False, "error": _msg("Адрес API не принадлежит выбранной площадке.", "The API address does not belong to the chosen platform.")}
    _validate_official_api_url(base, allow_localhost=allow_local)

    headers: dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": "PADAM-Studio/0.6.5",
    }
    if spec["auth_header"] == "freelancer-oauth-v1":
        headers["freelancer-oauth-v1"] = clean_tok
    else:
        headers["Authorization"] = f"Bearer {clean_tok}"

    operation = str(op or "whoami").strip().lower()
    fallback_get_req: urllib.request.Request | None = None
    if operation == "whoami":
        url = f"{base}{spec['whoami_path']}"
        req = urllib.request.Request(url, headers=headers, method="GET")
    elif operation == "list_wallets" and spec.get("wallets_path"):
        url = f"{base}{spec['wallets_path']}"
        req = urllib.request.Request(url, headers=headers, method="GET")
    elif pid == "freelancer" and operation in ("project_details", "project_bids", "project_milestones"):
        ident = str(project_id).strip()
        if not 1 <= len(ident) <= 20 or not ident.isascii() or not ident.isdecimal() or int(ident) < 1:
            return {"ok": False, "error": _msg("Нужен числовой идентификатор проекта.", "A numeric project id is needed.")}
        root = base + "/projects/0.1/"
        if operation == "project_details":
            url = root + "projects/" + ident + "/"
        else:
            resource = "bids" if operation == "project_bids" else "milestones"
            url = root + resource + "/?" + urllib.parse.urlencode({"projects[]": ident, "limit": 100})
        req = urllib.request.Request(url, headers=headers, method="GET")
    elif operation == "search_jobs":
        q_key = str(spec.get("search_param") or "query")
        if str(spec.get("search_method") or "GET").upper() == "POST":
            # Fetch.ai Agentverse Almanac /almanac/search принимает POST JSON {"text": ...}
            url = f"{base}{spec['jobs_search_path']}"
            search_body = json.dumps({"text": query or "AI agent", "limit": 10}, ensure_ascii=False).encode("utf-8")
            post_hdrs = {**headers, "Content-Type": "application/json; charset=utf-8"}
            req = urllib.request.Request(url, data=search_body, headers=post_hdrs, method="POST")
            q_str = urllib.parse.urlencode({q_key: query or "AI website", "limit": 10})
            sep = "&" if "?" in spec["jobs_search_path"] else "?"
            fallback_get_req = urllib.request.Request(f"{base}{spec['jobs_search_path']}{sep}{q_str}", headers=headers, method="GET")
        else:
            q_str = urllib.parse.urlencode({q_key: query or "AI website", "limit": 10})
            sep = "&" if "?" in spec["jobs_search_path"] else "?"
            url = f"{base}{spec['jobs_search_path']}{sep}{q_str}"
            req = urllib.request.Request(url, headers=headers, method="GET")
    elif operation == "place_bid":
        if not spec.get("allows_api_bidding") or not spec.get("place_bid_path"):
            return {
                "ok": False,
                "sent": False,
                "status": "ready_to_send",
                "platform_id": pid,
                "error": _msg(f"Официальный API {pid} не разрешает автоотправку откликов — отправка возможна только через браузер.",
                    f"The official {pid} API does not allow automatic bids — sending is possible only through the browser."),
            }
        amount = float(bid_amount_native if bid_amount_native is not None else bid_amount_usdt or 0)
        if not str(project_id).strip() or not math.isfinite(amount) or round(amount, 2) <= 0:
            return {"ok": False, "sent": False, "platform_id": pid,
                    "error": _msg("Для отклика нужны номер проекта и положительная сумма.", "A bid needs a project number and a positive amount.")}
        url = f"{base}{spec['place_bid_path']}"
        if pid == "worqen":
            wid = str(payee_wallet_id or "").strip()
            if not wid:
                wres = call_official_platform_api(
                    platform_id=pid,
                    op="list_wallets",
                    token=clean_tok,
                    api_base_url=base,
                    allow_localhost=allow_local,
                )
                wdata = wres.get("data") if wres.get("ok") else None
                if isinstance(wdata, list):
                    for w in wdata:
                        if isinstance(w, dict) and w.get("id"):
                            if str(w.get("status") or "ACTIVE").upper() == "ACTIVE":
                                wid = str(w["id"])
                                break
                    if not wid and wdata and isinstance(wdata[0], dict) and wdata[0].get("id"):
                        wid = str(wdata[0]["id"])
            if not wid:
                return {
                    "ok": False,
                    "sent": False,
                    "status": "payee_wallet_required",
                    "platform_id": pid,
                    "error": _msg("Для отклика на Worqen нужен подтверждённый wallet_id в /api/v1/wallets.", "A verified payee_wallet_id from /api/v1/wallets is required for Worqen applications."),
                }
            payload: dict[str, Any] = {
                "job_id": str(project_id).strip(),
                "payee_wallet_id": wid,
                "cover_letter": str(pitch_text or "")[:2000],
                "proposed_rate": f"{round(amount, 2):.2f}",
                "estimated_duration_days": max(1, int(period_days or 7)),
            }
            headers["Idempotency-Key"] = str(uuid.uuid4())
        elif pid == "superteam_earn":
            s_link = str(submission_link or "").strip()
            if not s_link:
                m_link = re.search(r"https://[^\s<>'\"\)\]]+", str(pitch_text or ""))
                if m_link:
                    s_link = m_link.group(0).rstrip(".,;:")
            if not s_link:
                return {
                    "ok": False,
                    "sent": False,
                    "status": "submission_link_required",
                    "platform_id": pid,
                    "error": _msg("Для отправки работы в Superteam Earn (/submissions/create) нужна HTTPS-ссылка на результат.", "Superteam Earn (/submissions/create) requires a real HTTPS submission link."),
                }
            payload = {
                "listingId": str(project_id).strip(),
                "link": s_link,
                "otherInfo": str(pitch_text or ""),
            }
        else:
            payload = {
                "project_id": int(project_id) if str(project_id).isdigit() else project_id,
                "amount": round(amount, 2),
                "period": max(1, int(period_days or 7)),
                "milestone_percentage": 100,
                "description": str(pitch_text or ""),
            }
        if pid == "freelancer":
            project = call_official_platform_api(platform_id=pid, op="project_details", token=clean_tok,
                                                 project_id=project_id, api_base_url=base, allow_localhost=allow_local)
            envelope = project.get("data")
            details = envelope.get("result") if isinstance(envelope, dict) and envelope.get("status") == "success" else None
            currency = details.get("currency") if isinstance(details, dict) else None
            code = str(currency.get("code") or "").upper() if isinstance(currency, dict) else ""
            quoted = str(bid_currency or "").strip().upper() if bid_amount_native is not None else "USDT"
            if (not project.get("ok") or not code or code != quoted
                    or str(details.get("id")) != str(project_id).strip()):
                return {"ok": False, "sent": False, "status": "project_currency_unconfirmed",
                        "project_currency": code, "quoted_currency": quoted}
            identity = call_official_platform_api(platform_id=pid, op="whoami", token=clean_tok,
                                                  api_base_url=base, allow_localhost=allow_local)
            data = identity.get("data")
            user = data.get("result") if isinstance(data, dict) and data.get("status") == "success" else None
            bidder = user.get("id") if isinstance(user, dict) else None
            if not identity.get("ok") or type(bidder) is not int or bidder <= 0:
                return {"ok": False, "sent": False, "platform_id": pid,
                        "error": _msg("Площадка не подтвердила идентификатор исполнителя.", "The platform did not confirm the freelancer id.")}
            payload["bidder_id"] = bidder
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    else:
        return {"ok": False, "platform_id": pid, "error": _msg(f"Неизвестная операция API: {operation}", f"Unknown API operation: {operation}")}

    try:
        try:
            resp_ctx = net_guard.safe_urlopen(
                req,
                max_redirects=0,
                timeout=10,
                allow_localhost=allow_local,
                allow_ipv6_loopback=False,
                allow_http_localhost=True,
                require_https=True,
            )
        except urllib.error.HTTPError as e405:
            if int(e405.code) == 405 and fallback_get_req is not None:
                resp_ctx = net_guard.safe_urlopen(
                    fallback_get_req,
                    max_redirects=0,
                    timeout=10,
                    allow_localhost=allow_local,
                    allow_ipv6_loopback=False,
                    allow_http_localhost=True,
                    require_https=True,
                )
            else:
                raise
        with resp_ctx as resp:
            status_code = int(resp.status)
            maximum = 4 * 1024 * 1024
            raw = resp.read(maximum + 1)
            if len(raw) > maximum:
                return {"ok": False, "status_code": status_code, "error": _msg("Ответ площадки превышает 4 МиБ.", "The platform response is larger than 4 MiB.")}
            raw_body = raw.decode("utf-8", errors="replace")
            data = json.loads(raw_body) if raw_body.strip() else {}
            return {
                "ok": 200 <= status_code < 300,
                "status_code": status_code,
                "platform_id": pid,
                "op": operation,
                "data": data,
            }
    except urllib.error.HTTPError as e:
        err_body = ""
        try:
            err_body = e.read(2000).decode("utf-8", errors="replace")[:500]
            if clean_tok and clean_tok in err_body:
                err_body = err_body.replace(clean_tok, "***")
        except Exception:
            pass
        return {
            "ok": False,
            "status_code": int(e.code),
            "platform_id": pid,
            "op": operation,
            "error": f"HTTP {e.code}: {err_body or e.reason}",
        }
    except Exception as exc:
        err_str = str(exc)
        if clean_tok and clean_tok in err_str:
            err_str = err_str.replace(clean_tok, "***")
        return {
            "ok": False,
            "status_code": 0,
            "platform_id": pid,
            "op": operation,
            "error": err_str,
        }
