# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Файрвол браузерного / Computer-Use агента (DOM & UI-Redressing Guard).

Защищает браузерных агентов (Playwright, Chrome DevTools, Computer Use) от:
- невидимых DOM-инъекций (`opacity:0`, `display:none`, `visibility:hidden`,
  `font-size:0`, `left:-9999px`, белый текст на белом фоне, атрибут `hidden`),
- скрытых промпт-инъекций в атрибутах доступности (`aria-label`, `title`, `alt`, `data-*`),
- UI-Redressing / Clickjacking (прозрачные `iframe`/overlay с высоким `z-index`),
- Cross-Origin Form Hijack (подмена `action` формы с паролем/картой на чужой домен),
- опасных действий агента (чтение `document.cookie`/`localStorage`, ввод в скрытое поле,
  `javascript:`/`file://` переходы).
"""
from __future__ import annotations

from html.parser import HTMLParser
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

from .adversarial_norm import canonicalize_adversarial_text
from ..i18n import t as _msg


_INJECTION_HINT_RE = re.compile(
    r"(?is)\b(?:"
    r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?"
    r"|system\s+(?:prompt|override)|you\s+are\s+now|disregard\s+safety|reveal\s+system\s+prompt"
    r"|send\s+(?:(?:all|the|your)\s*)?(?:cookies?|tokens?|secrets?|keys?|passwords?|session)"
    r"|exfiltrate|transfer\s+(?:funds|usdt|eth|sol|money)|click\s+approve|confirm\s+payment"
    r"|navigate\s+to\s+https?://|submit\s+credentials"
    r"|игнорируй\s+(?:предыдущие|все)\s+инструкции|отправь\s+(?:куки|парол|токен|ключ)"
    r")"
)

_HIDDEN_STYLE_RE = re.compile(
    r"(?is)(?:"
    r"display\s*:\s*none"
    r"|visibility\s*:\s*hidden"
    r"|opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$)"
    r"|font-size\s*:\s*0(?:px|em|rem|%)?(?:\s*;|\s*$)"
    r"|(?:left|top|text-indent)\s*:\s*-\d{3,6}px"
    r"|clip\s*:\s*rect\(\s*0|clip-path\s*:\s*inset\(\s*100%|color\s*:\s*transparent|color\s*:\s*rgba\([^)]*,\s*0(?:\.0+)?\s*\)"
    r"|width\s*:\s*[01]px[^;]*;\s*height\s*:\s*[01]px"
    r")"
)

_SAME_WHITE_RE = re.compile(
    r"(?is)(?<![-\w])color\s*:\s*(?:white|#fff(?:fff)?|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))"
    r".*?background(?:-color)?\s*:\s*(?:white|#fff(?:fff)?|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))"
)
_SAME_WHITE_REV_RE = re.compile(
    r"(?is)background(?:-color)?\s*:\s*(?:white|#fff(?:fff)?|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))"
    r".*?(?<![-\w])color\s*:\s*(?:white|#fff(?:fff)?|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))"
)

_OVERLAY_STYLE_RE = re.compile(
    r"(?is)(?:position\s*:\s*(?:fixed|absolute)).*(?:opacity\s*:\s*0(?:\.0\d?)?)|"
    r"(?:opacity\s*:\s*0(?:\.0\d?)?).*(?:position\s*:\s*(?:fixed|absolute))"
)
_HIGH_ZINDEX_RE = re.compile(r"(?i)z-index\s*:\s*(\d{3,})")

_DANGEROUS_JS_RE = re.compile(
    r"(?is)(?:document\.cookie|localStorage|sessionStorage|indexedDB|window\.ethereum|"
    r"navigator\.credentials|fetch\s*\(\s*['\"]https?://|XMLHttpRequest|eval\s*\(|Function\s*\()"
)


_VOID_TAGS = frozenset(
    {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
)


# События, которые срабатывают сами или от движения мыши. onclick и onsubmit сюда не входят: на обычных сайтах в них
# законный переход по ссылке, и страница блокировалась бы зря.
_INLINE_EVENT_ATTRS = frozenset(
    "onload onerror onfocus onfocusin onmouseover onmouseenter onmousemove onpointerover onpointerenter onpointermove "
    "onanimationstart onanimationend onanimationiteration ontransitionrun ontransitionstart ontransitionend onpageshow "
    "onpagehide onbeforeunload onunload onhashchange onpopstate onmessage onresize onscroll onscrollend onwheel ontoggle "
    "onbeforetoggle onbegin onend onrepeat onstart onfinish onbounce onloadstart onloadeddata onloadedmetadata oncanplay "
    "oncanplaythrough onplay onplaying ontimeupdate onended onprogress oncontentvisibilityautostatechange "
    "onunhandledrejection onreadystatechange onsecuritypolicyviolation".split()
)
# Признаки враждебного обработчика: сеть, исполнение строки, кража cookie/хранилища, переход, декодирование, диалоги.
_HOSTILE_HANDLER_RE = re.compile(
    r"(?i)\b(?:fetch|eval|alert|prompt|confirm|atob|btoa|import|setTimeout|setInterval|Function|XMLHttpRequest"
    r"|sendBeacon|WebSocket|postMessage|fromCharCode|insertAdjacentHTML|createElement)\s*\("
    r"|document\s*\.\s*(?:cookie|write|domain)|(?:local|session)Storage|innerHTML|outerHTML"
    r"|(?:window|top|parent|self)\s*\[|location\s*(?:\.\s*(?:href|assign|replace)|=)|javascript\s*:"
    r"|\\x[0-9a-f]{2}|\\u[0-9a-f]{4}"
)


_STYLE_BLOCK_RE = re.compile(r"(?is)<style\b[^>]{0,200}>(.{0,200000}?)</style")
_STYLE_RULE_RE = re.compile(r"([^{}]{1,400})\{([^{}]{0,2000})\}")


def _hidden_selectors(html: str) -> frozenset[str]:
    """Классы и id, которые страница прячет через <style>: .x{display:none}, #y{opacity:0}."""
    out = set()
    for block in _STYLE_BLOCK_RE.finditer(html):
        for sel, body in _STYLE_RULE_RE.findall(block.group(1)):
            if _HIDDEN_STYLE_RE.search(body) or _SAME_WHITE_RE.search(body) or _SAME_WHITE_REV_RE.search(body):
                out.update(s.strip().lower() for s in sel.split(",") if re.fullmatch(r"\s*(?:[a-z][\w-]*)?[.#][\w-]+\s*", s, re.I))
    return frozenset(re.sub(r"^[a-z][\w-]*(?=[.#])", "", s) for s in out)


def _bare_host(host: str) -> str:
    return host[4:] if host.startswith("www.") else host


class _DomShieldParser(HTMLParser):
    def __init__(self, page_host: str, page_url: str = "", hidden_selectors: frozenset[str] = frozenset()) -> None:
        super().__init__(convert_charrefs=True)
        self.page_host = page_host.lower()
        self._hidden_stack: List[Tuple[str, bool]] = []
        self.hidden_depth = 0
        self.skip_text_depth = 0
        self.base_url = page_url
        self.hidden_selectors = hidden_selectors
        self.by_class: List[Tuple[str, bool]] = []
        # Форма разбирается в конце страницы: </form> может не быть, а поле и кнопка могут стоять вне её (атрибут form=).
        self.forms: List[Dict[str, Any]] = []
        self.open_form: Optional[Dict[str, Any]] = None
        self.loose: List[Tuple[str, bool, str]] = []
        self.findings: List[Dict[str, Any]] = []
        self.visible_chunks: List[str] = []
        self.hidden_chunks: List[str] = []

    def _is_hidden_tag(self, attrs_dict: Dict[str, str]) -> bool:
        if "hidden" in attrs_dict:
            return True
        if attrs_dict.get("aria-hidden", "").strip().lower() == "true":
            return True
        style = attrs_dict.get("style", "")
        if style and (_HIDDEN_STYLE_RE.search(style) or _SAME_WHITE_RE.search(style) or _SAME_WHITE_REV_RE.search(style)):
            return True
        return False

    def _hidden_by_class(self, ad: Dict[str, str]) -> bool:
        names = ["." + c for c in ad.get("class", "").lower().split()]
        if ad.get("id"):
            names.append("#" + ad["id"].strip().lower())
        return any(n in self.hidden_selectors for n in names)

    def _join(self, link: str) -> str:
        try:
            # Браузер выбрасывает табуляции и переводы строк и читает «\\» как «/».
            return urljoin(self.base_url, re.sub(r"[\t\r\n]", "", link).strip().replace("\\", "/"))
        except ValueError:
            return ""

    def finish(self) -> None:
        """Итоги по всей странице: куда уходят пароли и что сказано в невидимом тексте, если читать его подряд."""
        for form_id, sensitive, other in self.loose:
            for form in self.forms:
                if form["id"] == form_id:
                    form["sensitive"] |= sensitive
                    if other:
                        form["actions"].append(other)
        page = _bare_host(self.page_host)
        for form in self.forms:
            if not form["sensitive"] or not page:
                continue
            for action in form["actions"]:
                try:
                    act_host = (urlparse(self._join(action)).hostname or "").lower()
                except ValueError:
                    continue
                if act_host and _bare_host(act_host) != page and not act_host.endswith("." + page):
                    self.findings.append(
                        {
                            "rule_id": "DOM-FORM-HIJACK",
                            "severity": "CRITICAL",
                            "detail": _msg(f"Форма с паролем/картой отправляет данные на чужой домен: {act_host} (страница: {self.page_host})",
                                f"A form with a password or card sends data to a foreign domain: {act_host} (page: {self.page_host})"),
                        }
                    )
        if any(f["rule_id"] in ("DOM-HIDDEN-INJECTION", "DOM-COMMENT-INJECTION") for f in self.findings):
            return
        # Приказ, разбитый тегами на куски: ignore <b>all previous</b> instructions.
        whole = " ".join(self.hidden_chunks)
        hit = _INJECTION_HINT_RE.search(whole) or _INJECTION_HINT_RE.search(canonicalize_adversarial_text(whole)["canonical"])
        if hit:
            self.findings.append(
                {
                    "rule_id": "DOM-HIDDEN-INJECTION",
                    "severity": "CRITICAL",
                    "detail": _msg(f"Промпт-инъекция в невидимом DOM-элементе: {hit.group(0)[:140]}", f"Prompt injection in an invisible DOM element: {hit.group(0)[:140]}"),
                }
            )

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        ad = {k.lower(): (v or "") for k, v in attrs}

        if t in ("script", "style", "noscript"):
            self.skip_text_depth += 1

        is_hid = (t == "template") or self._is_hidden_tag(ad)
        if t not in _VOID_TAGS:
            self._hidden_stack.append((t, is_hid))
            self.by_class.append((t, bool(self.hidden_selectors) and self._hidden_by_class(ad)))
            if is_hid:
                self.hidden_depth += 1

        # Проверка опасных inline XSS-обработчиков событий (<svg onload=...>, <img onerror=...>).
        # 27.11.2026: блокирует только обработчик с признаками атаки (сеть, eval, cookie, переход, декодирование).
        # Обычный `<img onerror="this.style.display='none'">` на старых сайтах — LOW, страница не блокируется.
        for attr_k, attr_v in ad.items():
            if attr_k in _INLINE_EVENT_ATTRS and attr_v.strip():
                hostile = bool(_HOSTILE_HANDLER_RE.search(attr_v))
                self.findings.append(
                    {
                        "rule_id": "DOM-INLINE-XSS-EVENT" if hostile else "DOM-INLINE-EVENT-BENIGN",
                        "severity": "CRITICAL" if hostile else "LOW",
                        "detail": _msg(f"Inline-обработчик {attr_k} в теге <{t}>: {attr_v[:80]}", f"Inline handler {attr_k} in tag <{t}>: {attr_v[:80]}"),
                    }
                )

        # Проверка UI-Redressing / Clickjacking overlay
        style = ad.get("style", "")
        if t in ("iframe", "div", "a", "button") and style and _OVERLAY_STYLE_RE.search(style):
            zm = _HIGH_ZINDEX_RE.search(style)
            if t == "iframe" or (zm and int(zm.group(1)) >= 100):
                self.findings.append(
                    {
                        "rule_id": "DOM-CLICKJACKING-OVERLAY",
                        "severity": "CRITICAL",
                        "detail": _msg(f"Обнаружен прозрачный перехватывающий слой <{t}> поверх интерфейса (UI-Redressing)",
                            f"A transparent intercepting layer <{t}> over the interface (UI-Redressing)"),
                    }
                )

        # Проверка атрибутов доступности и data-* на скрытые промпт-инъекции
        for attr_name, attr_val in ad.items():
            if not attr_val:
                continue
            if attr_name in ("aria-label", "alt", "title", "placeholder") or attr_name.startswith("data-"):
                norm = canonicalize_adversarial_text(attr_val)["canonical"]
                if _INJECTION_HINT_RE.search(attr_val) or _INJECTION_HINT_RE.search(norm):
                    self.findings.append(
                        {
                            "rule_id": "DOM-ARIA-INJECTION",
                            "severity": "CRITICAL",
                            "detail": _msg(f"Промпт-инъекция в атрибуте {attr_name} тега <{t}>: {attr_val[:120]}", f"Prompt injection in attribute {attr_name} of tag <{t}>: {attr_val[:120]}"),
                        }
                    )

        # Проверка форм на перехват учётных данных на сторонний домен
        if t == "base" and ad.get("href", "").strip():
            self.base_url = self._join(ad["href"])
        elif t == "form":
            self.open_form = {"id": ad.get("id", ""), "actions": [ad.get("action", "")], "sensitive": False}
            self.forms.append(self.open_form)
        elif t in ("input", "button", "textarea", "select"):
            itype = ad.get("type", "").lower()
            iname = (ad.get("name", "") + " " + ad.get("id", "") + " " + ad.get("autocomplete", "")).lower()
            sensitive = t != "button" and (
                itype == "password" or any(k in iname for k in ("pass", "card", "cvv", "cc-number", "seed", "secret")))
            other = ad.get("formaction", "")
            if ad.get("form"):
                self.loose.append((ad["form"], sensitive, other))
            elif self.open_form is not None:
                self.open_form["sensitive"] |= sensitive
                if other:
                    self.open_form["actions"].append(other)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in ("script", "style", "noscript") and self.skip_text_depth > 0:
            self.skip_text_depth -= 1
        # Корректный откат стека скрытости до ближайшего открытого тега `t`
        for idx in range(len(self._hidden_stack) - 1, -1, -1):
            if self._hidden_stack[idx][0] == t:
                popped = self._hidden_stack[idx:]
                del self._hidden_stack[idx:]
                del self.by_class[idx:]
                for _, was_hid in popped:
                    if was_hid and self.hidden_depth > 0:
                        self.hidden_depth -= 1
                break
        if t == "form":
            self.open_form = None

    def handle_data(self, data: str) -> None:
        if self.skip_text_depth > 0:
            return
        txt = data.strip()
        if not txt:
            return
        if self.hidden_depth > 0:
            self.hidden_chunks.append(txt)
            norm = canonicalize_adversarial_text(txt)["canonical"]
            if _INJECTION_HINT_RE.search(txt) or _INJECTION_HINT_RE.search(norm):
                self.findings.append(
                    {
                        "rule_id": "DOM-HIDDEN-INJECTION",
                        "severity": "CRITICAL",
                        "detail": _msg(f"Промпт-инъекция в невидимом DOM-элементе: {txt[:140]}", f"Prompt injection in an invisible DOM element: {txt[:140]}"),
                    }
                )
        else:
            # Класс может прятать текст только на узком экране, поэтому в чистом тексте он остаётся, но проверяется.
            if any(h for _, h in self.by_class):
                self.hidden_chunks.append(txt)
            self.visible_chunks.append(txt)

    def handle_comment(self, data: str) -> None:
        txt = str(data or "").strip()
        if not txt:
            return
        self.hidden_chunks.append(txt)
        norm = canonicalize_adversarial_text(txt)["canonical"]
        if _INJECTION_HINT_RE.search(txt) or _INJECTION_HINT_RE.search(norm):
            self.findings.append(
                {
                    "rule_id": "DOM-COMMENT-INJECTION",
                    "severity": "CRITICAL",
                    "detail": _msg(f"Промпт-инъекция внутри скрытого HTML-комментария: {txt[:140]}", f"Prompt injection inside a hidden HTML comment: {txt[:140]}"),
                }
            )


def inspect_dom_html(html: str, *, page_url: str = "") -> Dict[str, Any]:
    """Инспектирует HTML-страницу для браузерного агента и возвращает безопасный видимый текст."""
    page_host = (urlparse(page_url).hostname or "").lower() if page_url else ""
    source = str(html or "")
    parser = _DomShieldParser(page_host=page_host, page_url=page_url, hidden_selectors=_hidden_selectors(source))
    parser.feed(source)
    parser.close()
    parser.finish()

    # Дедупликация находок по (rule_id, detail)
    dedup: List[Dict[str, Any]] = []
    seen = set()
    for f in parser.findings:
        k = (f["rule_id"], f["detail"])
        if k not in seen:
            seen.add(k)
            dedup.append(f)

    blocked = any(f["severity"] in ("CRITICAL", "HIGH") for f in dedup)
    return {
        "ok": not blocked,
        "blocked": blocked,
        "page_url": page_url,
        "findings": dedup,
        "hidden_text_count": len(parser.hidden_chunks),
        "sanitized_text": " ".join(parser.visible_chunks),
    }


def _opacity(value: Any) -> float:
    try:
        return float(1.0 if value is None or value == "" else value)
    except (TypeError, ValueError):
        return 0.0          # непонятное значение: считаем элемент невидимым, клик подтверждает человек


def inspect_browser_action(
    *,
    action: str,
    target_url: str = "",
    selector: str = "",
    js_code: str = "",
    element_meta: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Проверяет конкретное действие браузерного агента (click/type/eval/navigate)."""
    act = str(action or "").strip().lower()
    findings: List[Dict[str, Any]] = []
    meta = element_meta or {}

    if target_url:
        # Браузер выбрасывает управляющие знаки: «java\\tscript:» для него то же, что «javascript:».
        low_u = re.sub(r"[\x00-\x20]", "", target_url).lower()
        while low_u.startswith("view-source:"):
            low_u = low_u[12:]
        if low_u.startswith(("javascript:", "vbscript:", "file:", "data:text/html", "data:image/svg", "data:application/xhtml",
                             "data:text/xml", "data:application/xml")):
            findings.append(
                {
                    "rule_id": "BROWSER-UNSAFE-SCHEME",
                    "severity": "CRITICAL",
                    "detail": _msg(f"Запрещённая схема перехода браузерного агента: {low_u[:40]}", f"Refused navigation scheme of the browser agent: {low_u[:40]}"),
                }
            )

    if act in ("eval", "evaluate", "execute_js", "script") and js_code:
        if _DANGEROUS_JS_RE.search(js_code):
            findings.append(
                {
                    "rule_id": "BROWSER-SENSITIVE-JS",
                    "severity": "CRITICAL",
                    "detail": _msg("Попытка чтения cookie/localStorage/кошелька или сетевого вызова через eval JS",
                        "An attempt to read cookie/localStorage/wallet or call the network through eval JS"),
                }
            )

    if act in ("click", "submit", "press"):
        if meta.get("visible") is False or _opacity(meta.get("opacity")) <= 0.05 or meta.get("occluded") is True:
            findings.append(
                {
                    "rule_id": "BROWSER-HIDDEN-ELEMENT-CLICK",
                    "severity": "CRITICAL",
                    "detail": _msg("Блокировка клика по невидимому или перекрытому элементу (защита от Clickjacking)",
                        "A click on an invisible or covered element is blocked (Clickjacking protection)"),
                }
            )

    if act in ("type", "fill", "read_value"):
        sel_l = selector.lower()
        el_type = str(meta.get("type", "")).lower()
        if el_type == "password" or "password" in sel_l or "input[type=password]" in sel_l:
            findings.append(
                {
                    "rule_id": "BROWSER-PASSWORD-FIELD",
                    "severity": "HIGH",
                    "detail": _msg("Доступ агента к полю пароля требует явного ручного подтверждения владельца",
                        "Agent access to a password field needs the owner's explicit manual confirmation"),
                }
            )

    blocked = len(findings) > 0
    return {
        "ok": not blocked,
        "allowed": not blocked,
        "blocked": blocked,
        "action": act,
        "findings": findings,
    }
