# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Локальный многостраничный сканер доступности (WCAG) на базе Playwright + axe-core ($0.00)."""
from __future__ import annotations

from collections import deque
import html
from html.parser import HTMLParser
import os
from pathlib import Path
from typing import Any
import urllib.parse
import urllib.request

from . import net_guard
from .i18n import report as _report, t as _msg

_IMPACT_ORDER = {"critical": 0, "serious": 1, "moderate": 2, "minor": 3}

_FALLBACK_DOM_AUDIT_JS = """
() => {
  const violations = [];
  if (!document.documentElement.getAttribute('lang')) {
    violations.push({
      id: 'html-has-lang',
      impact: 'serious',
      description: 'У тега <html> отсутствует атрибут lang.',
      help: 'Добавьте атрибут lang, например <html lang="en"> или <html lang="ru">.',
      nodes: [{ target: ['html'], html: '<html>' }]
    });
  }
  if (!document.title || !document.title.trim()) {
    violations.push({
      id: 'document-title',
      impact: 'serious',
      description: 'Страница не содержит непустого заголовка <title>.',
      help: 'Добавьте осмысленный <title> в <head>.',
      nodes: [{ target: ['head > title'], html: '<title></title>' }]
    });
  }
  const imgs = Array.from(document.querySelectorAll('img:not([alt])'));
  if (imgs.length > 0) {
    violations.push({
      id: 'image-alt',
      impact: 'critical',
      description: 'Изображения не имеют альтернативного текста alt.',
      help: 'Добавьте осмысленный атрибут alt="" каждому <img>.',
      nodes: imgs.slice(0, 5).map((el, i) => ({
        target: ['img:nth-of-type(' + (i + 1) + ')'],
        html: (el.outerHTML || '').slice(0, 160)
      }))
    });
  }
  const unlabeled = Array.from(document.querySelectorAll('input, select, textarea')).filter((el) => {
    const t = (el.getAttribute('type') || '').toLowerCase();
    if (t === 'hidden' || t === 'submit' || t === 'button') return false;
    if (el.getAttribute('aria-label') || el.getAttribute('aria-labelledby')) return false;
    if (el.id && document.querySelector('label[for="' + el.id.replace(/"/g, '\\"') + '"]')) return false;
    if (el.closest('label')) return false;
    return true;
  });
  if (unlabeled.length > 0) {
    violations.push({
      id: 'label',
      impact: 'critical',
      description: 'Поля формы не связаны с <label> или aria-label.',
      help: 'Свяжите каждое поле с <label for="..."> или добавьте aria-label.',
      nodes: unlabeled.slice(0, 5).map((el, i) => ({
        target: [el.tagName.toLowerCase() + '#' + (el.id || i)],
        html: (el.outerHTML || '').slice(0, 160)
      }))
    });
  }
  return { violations };
}
"""


# Постоянные фразы отчёта на английском (15.12.2026: отчёт клиенту собирался только по-русски).
_REPORT_EN = {
    "У тега <html> отсутствует атрибут lang.": "The <html> tag has no lang attribute.",
    "Добавьте атрибут lang, например <html lang=\"en\"> или <html lang=\"ru\">.": "Add a lang attribute, for example <html lang=\"en\">.",
    "Страница не содержит непустого заголовка <title>.": "The page has no non-empty <title>.",
    "Добавьте осмысленный <title> в <head>.": "Add a meaningful <title> to <head>.",
    "Изображения не имеют альтернативного текста alt.": "Images have no alternative text (alt).",
    "Добавьте осмысленный атрибут alt=\"\" каждому <img>.": "Add a meaningful alt attribute to every <img>.",
    "Поля формы не связаны с <label> или aria-label.": "Form fields are not connected with a <label> or an aria-label.",
    "Свяжите каждое поле с <label for=\"...\"> или добавьте aria-label.": "Connect every field with <label for=\"...\"> or add an aria-label.",
    "Локальный многостраничный аудит WCAG для": "Local multi-page WCAG audit of",
    "Проверено страниц": "Pages checked",
    "Всего нарушений": "Violations in total",
    "Нарушений:": "Violations:",
    "Ключевые проблемы и что исправить:": "Main problems and what to fix:",
    " — узлов: ": " — elements: ",
    "(страниц: ": "(pages: ",
    "Критических и видимых нарушений WCAG по проверенным страницам не выявлено.": "No critical or visible WCAG violations were found on the checked pages.",
    "Нарушений не обнаружено.": "No violations were found.",
    "WCAG-отчёт:": "WCAG report:",
    "Технический аудит доступности WCAG:": "Technical WCAG accessibility audit:",
    "<th>Правило</th><th>Уровень</th><th>Узлов</th><th>Рекомендация и пример</th>": "<th>Rule</th><th>Level</th><th>Elements</th><th>Advice and example</th>",
    "Готовые HTML/CSS-патчи (скопируй и вставь):": "Ready HTML/CSS patches (copy and paste):",
    "Готовые HTML/CSS-патчи": "Ready HTML/CSS patches",
}


def _find_axe_script() -> Path | None:
    """Возвращает путь к локальному axe.min.js, если он есть."""
    cand = Path(__file__).resolve().parent / "assets" / "axe.min.js"
    if cand.is_file() and cand.stat().st_size > 10_000:
        return cand
    return None


def _normalize_target_url(raw_url: str, *, allow_localhost: bool = False) -> str:
    """Нормализует URL сайта и проверяет его через единый SSRF-фильтр net_guard."""
    raw = str(raw_url or "").strip()
    if not raw:
        raise ValueError(_msg("Пустой URL сайта для сканирования.", "The site URL to scan is empty."))
    if "://" not in raw:
        lower = raw.lower()
        scheme = "http" if (allow_localhost and net_guard.is_loopback_host(net_guard.host_header_name(lower.split("/")[0]))) else "https"
        raw = f"{scheme}://{raw}"
    return net_guard.validate_outbound_url(
        raw,
        allow_localhost=allow_localhost,
        allow_http_localhost=True,
        require_https=False,
    )


def _same_origin_url(base_parsed: urllib.parse.SplitResult, href: str, *, allow_localhost: bool) -> str | None:
    """Превращает href в абсолютный URL того же домена или возвращает None."""
    h = str(href or "").strip()
    if not h or h.startswith("#") or h.startswith("mailto:") or h.startswith("tel:") or h.startswith("javascript:"):
        return None
    joined = urllib.parse.urljoin(
        f"{base_parsed.scheme}://{base_parsed.netloc}{base_parsed.path or '/'}",
        h,
    )
    parsed = urllib.parse.urlsplit(joined)
    if parsed.scheme not in ("http", "https"):
        return None
    if parsed.netloc.lower() != base_parsed.netloc.lower():
        return None
    clean = urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path or "/", parsed.query, ""))
    try:
        return net_guard.validate_outbound_url(
            clean,
            allow_localhost=allow_localhost,
            allow_http_localhost=True,
            require_https=False,
        )
    except Exception:
        return None


_RULE_PATCH_TEMPLATES: dict[str, tuple[str, str]] = {
    "html-has-lang": ('<html lang="en"> <!-- укажите основной язык страницы -->', "<html lang=\"en\"> <!-- give the main language of the page -->"),
    "document-title": ("<title>Название компании — Главная</title>", "<title>Company name — Home</title>"),
    "image-alt": ('<img src="..." alt="Краткое описание изображения" />', "<img src=\"...\" alt=\"Short description of the image\" />"),
    "label": ('<label for="field-id">Подпись поля</label>\n<input id="field-id" ... />', "<label for=\"field-id\">Field label</label>\n<input id=\"field-id\" ... />"),
    "color-contrast": ("/* Увеличьте контраст текста минимум до 4.5:1 */\n{sel} {{ color: #111827; background-color: #ffffff; }}",
        "/* Raise the text contrast to at least 4.5:1 */\n{sel} {{ color: #111827; background-color: #ffffff; }}"),
    "button-name": ('<button type="button" aria-label="Понятное название действия">...</button>',
        "<button type=\"button\" aria-label=\"Clear name of the action\">...</button>"),
    "link-name": ('<a href="..." aria-label="Куда ведёт ссылка">Понятный текст ссылки</a>', "<a href=\"...\" aria-label=\"Where the link leads\">Clear link text</a>"),
    "landmark-one-main": ('<main id="main-content"><!-- Основное содержимое страницы --></main>', "<main id=\"main-content\"><!-- Main content of the page --></main>"),
    "page-has-heading-one": ("<h1>Главный заголовок страницы</h1>", "<h1>Main heading of the page</h1>"),
    "region": ('<section aria-label="Название раздела">...</section>', "<section aria-label=\"Section name\">...</section>"),
}


def build_fix_patches(issues_by_rule: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Генерирует готовые HTML/CSS-патчи по найденным нарушениям axe-core."""
    patches: list[dict[str, str]] = []
    for item in issues_by_rule[:15]:
        rid = str(item.get("id") or "")
        sel = str(item.get("sample_selector") or rid or "selector")
        tpl = _RULE_PATCH_TEMPLATES.get(
            rid,
            _msg(f"<!-- Исправьте правило {rid} для элемента {sel}: {item.get('help', '')} -->",
                 f"<!-- Fix the rule {rid} for the element {sel}: {item.get('help', '')} -->"),
        )
        if isinstance(tpl, tuple):
            tpl = _msg(*tpl)
        snippet = tpl.format(sel=sel) if "{sel}" in tpl else tpl
        patches.append({"rule_id": rid, "selector": sel, "patch": snippet})
    return patches


def _render_reports(
    target_url: str,
    pages: list[dict[str, Any]],
    issues_by_rule: list[dict[str, Any]],
    counts: dict[str, int],
) -> tuple[str, str]:
    """Строит текстовую сводку и печатный HTML-отчёт по итогам скана."""
    total_v = sum(counts.values())
    lines = [
        f"Локальный многостраничный аудит WCAG для {target_url}",
        f"Проверено страниц: {len(pages)}. Всего нарушений: {total_v} "
        f"(critical: {counts['critical']}, serious: {counts['serious']}, "
        f"moderate: {counts['moderate']}, minor: {counts['minor']}).",
    ]
    if issues_by_rule:
        lines.append("Ключевые проблемы и что исправить:")
        for idx, item in enumerate(issues_by_rule[:10], start=1):
            lines.append(
                f"{idx}. [{item['impact']}] {item['id']} — узлов: {item['nodes_count']} "
                f"(страниц: {item['pages_count']}). {item['help']}"
            )
    else:
        lines.append("Критических и видимых нарушений WCAG по проверенным страницам не выявлено.")

    rows_html = []
    for item in issues_by_rule[:20]:
        sample = html.escape(str(item.get("sample_selector") or ""))
        rows_html.append(
            "<tr>"
            f"<td><strong>{html.escape(item['id'])}</strong></td>"
            f"<td>{html.escape(item['impact'])}</td>"
            f"<td>{item['nodes_count']}</td>"
            f"<td>{html.escape(item['help'])}<br><code>{sample}</code></td>"
            "</tr>"
        )
    table_body = "\n".join(rows_html) or '<tr><td colspan="4">Нарушений не обнаружено.</td></tr>'
    html_report = (
        "<!doctype html><html lang='ru'><head><meta charset='utf-8'>"
        f"<title>WCAG-отчёт: {html.escape(target_url)}</title>"
        "<style>body{font-family:system-ui,sans-serif;max-width:920px;margin:24px auto;padding:0 16px;color:#111}"
        "table{width:100%;border-collapse:collapse;margin-top:16px}"
        "th,td{border:1px solid #d4d4d8;padding:8px;text-align:left;vertical-align:top}"
        "th{background:#f4f4f5}code{font-size:12px;color:#52525b}</style></head><body>"
        f"<h1>Технический аудит доступности WCAG: {html.escape(target_url)}</h1>"
        f"<p>Проверено страниц: <b>{len(pages)}</b> · Нарушений: <b>{total_v}</b> "
        f"(Critical: {counts['critical']}, Serious: {counts['serious']}, "
        f"Moderate: {counts['moderate']}, Minor: {counts['minor']})</p>"
        "<table><thead><tr><th>Правило</th><th>Уровень</th><th>Узлов</th><th>Рекомендация и пример</th></tr></thead>"
        f"<tbody>{table_body}</tbody></table></body></html>"
    )
    patches = build_fix_patches(issues_by_rule)
    if patches:
        lines.append("")
        lines.append("Готовые HTML/CSS-патчи (скопируй и вставь):")
        for pt in patches[:8]:
            lines.append(f"- [{pt['rule_id']}] ({pt['selector']}):\n{pt['patch']}")
        patches_html = "".join(
            f"<li><strong>{html.escape(pt['rule_id'])}</strong> (<code>{html.escape(pt['selector'])}</code>)"
            f"<pre style='background:#f4f4f5;padding:8px;border-radius:6px;overflow:auto'>{html.escape(pt['patch'])}</pre></li>"
            for pt in patches[:10]
        )
        html_report = html_report.replace(
            "</body></html>",
            f"<h2>Готовые HTML/CSS-патчи</h2><ol>{patches_html}</ol></body></html>",
        )
    return _report("\n".join(lines), _REPORT_EN), _report(html_report, _REPORT_EN)


@net_guard.without_database()
def scan_website_accessibility(
    url: str,
    *,
    max_pages: int = 25,
    allow_localhost: bool = False,
    timeout_ms: int = 12000,
) -> dict[str, Any]:
    """Сканирует до 25 внутренних страниц сайта через Playwright + axe-core."""
    if os.environ.get("PYTEST_CURRENT_TEST") and not allow_localhost:
        return {
            "ok": False,
            "skipped": True,
            "reason": "pytest_network_blocked",
            "url": str(url or ""),
            "pages_scanned": 0,
            "total_violations": 0,
            "critical_count": 0,
            "serious_count": 0,
            "issues_by_rule": [],
            "pages": [],
            "text_summary": "",
            "html_report": "",
        }

    try:
        start_url = _normalize_target_url(url, allow_localhost=allow_localhost)
    except Exception as exc:
        return {
            "ok": False,
            "error": str(exc),
            "url": str(url or ""),
            "pages_scanned": 0,
            "total_violations": 0,
            "critical_count": 0,
            "serious_count": 0,
            "issues_by_rule": [],
            "pages": [],
            "text_summary": _msg(f"Не удалось проверить URL {url}: {exc}", f"Could not check the URL {url}: {exc}"),
            "html_report": "",
        }

    limit_pages = max(1, min(25, int(max_pages or 25)))
    base_parsed = urllib.parse.urlsplit(start_url)
    axe_path = _find_axe_script()

    queue: deque[str] = deque([start_url])
    queued_set: set[str] = {start_url}
    visited: set[str] = set()
    pages_result: list[dict[str, Any]] = []
    agg_rules: dict[str, dict[str, Any]] = {}
    counts = {"critical": 0, "serious": 0, "moderate": 0, "minor": 0}

    try:
        from playwright.sync_api import sync_playwright
    except Exception:
        return _scan_html_without_playwright(
            start_url,
            base_parsed=base_parsed,
            limit_pages=limit_pages,
            allow_localhost=allow_localhost,
            timeout_ms=timeout_ms,
        )

    with sync_playwright() as p:
        try:
            browser = p.chromium.launch(headless=True)
        except Exception:
            return _scan_html_without_playwright(
                start_url,
                base_parsed=base_parsed,
                limit_pages=limit_pages,
                allow_localhost=allow_localhost,
                timeout_ms=timeout_ms,
            )
        try:
            context = browser.new_context(viewport={"width": 1280, "height": 800})
            page = context.new_page()

            def _guard_route(route) -> None:
                req_url = str(route.request.url or "")
                low = req_url.lower()
                if low in ("about:blank",) or low.startswith(("data:", "blob:")):
                    route.continue_()
                    return
                try:
                    net_guard.validate_outbound_url(req_url, allow_localhost=allow_localhost, require_https=False)
                except Exception:
                    route.abort()
                    return
                route.continue_()

            page.route("**/*", _guard_route)
            while queue and len(visited) < limit_pages:
                cur_url = queue.popleft()
                if cur_url in visited:
                    continue
                visited.add(cur_url)
                page_violations: list[dict[str, Any]] = []
                page_title = ""
                try:
                    page.goto(cur_url, wait_until="domcontentloaded", timeout=timeout_ms)
                    try:
                        page.wait_for_load_state("networkidle", timeout=1500)
                    except Exception:
                        pass
                    page_title = str(page.title() or "")

                    axe_raw = None
                    if axe_path is not None:
                        try:
                            page.add_script_tag(path=str(axe_path))
                            axe_raw = page.evaluate(
                                "async () => (window.axe ? await window.axe.run(document, { resultTypes: ['violations'] }) : null)"
                            )
                        except Exception:
                            axe_raw = None
                    if not isinstance(axe_raw, dict) or not isinstance(axe_raw.get("violations"), list):
                        axe_raw = page.evaluate(_report(_FALLBACK_DOM_AUDIT_JS, _REPORT_EN))

                    raw_v = axe_raw.get("violations") if isinstance(axe_raw, dict) else []
                    for v in (raw_v or []):
                        if not isinstance(v, dict):
                            continue
                        rule_id = str(v.get("id") or "unknown")
                        impact = str(v.get("impact") or "moderate").lower()
                        if impact not in counts:
                            impact = "moderate"
                        nodes = v.get("nodes") if isinstance(v.get("nodes"), list) else []
                        node_count = max(1, len(nodes))
                        counts[impact] += node_count
                        sample_sel = ""
                        if nodes and isinstance(nodes[0], dict):
                            tgt = nodes[0].get("target")
                            if isinstance(tgt, list) and tgt:
                                sample_sel = str(tgt[0])
                        page_violations.append(
                            {
                                "id": rule_id,
                                "impact": impact,
                                "help": str(v.get("help") or v.get("description") or rule_id),
                                "nodes_count": node_count,
                                "sample_selector": sample_sel,
                            }
                        )
                        entry = agg_rules.get(rule_id)
                        if entry is None:
                            agg_rules[rule_id] = {
                                "id": rule_id,
                                "impact": impact,
                                "help": str(v.get("help") or v.get("description") or rule_id),
                                "nodes_count": node_count,
                                "pages_count": 1,
                                "sample_selector": sample_sel,
                            }
                        else:
                            entry["nodes_count"] += node_count
                            entry["pages_count"] += 1

                    # Собираем внутренние ссылки того же домена для BFS до limit_pages
                    if len(visited) + len(queue) < limit_pages * 3:
                        hrefs = page.evaluate("() => Array.from(document.querySelectorAll('a[href]')).map(a => a.getAttribute('href') || '')")
                        for href in (hrefs or [])[:80]:
                            next_url = _same_origin_url(base_parsed, str(href), allow_localhost=allow_localhost)
                            if next_url and next_url not in visited and next_url not in queued_set:
                                queued_set.add(next_url)
                                queue.append(next_url)
                except Exception as page_exc:
                    pages_result.append({"url": cur_url, "title": page_title, "error": str(page_exc), "violations": []})
                    continue

                pages_result.append(
                    {
                        "url": cur_url,
                        "title": page_title,
                        "violations_count": sum(x["nodes_count"] for x in page_violations),
                        "violations": page_violations,
                    }
                )
        finally:
            browser.close()

    issues_sorted = sorted(
        agg_rules.values(),
        key=lambda r: (_IMPACT_ORDER.get(r["impact"], 9), -int(r["nodes_count"]), r["id"]),
    )
    text_summary, html_report = _render_reports(start_url, pages_result, issues_sorted, counts)
    total_v = sum(counts.values())
    return {
        "ok": True,
        "url": start_url,
        "engine": "axe-core" if axe_path is not None else "dom-fallback",
        "pages_scanned": len(pages_result),
        "total_violations": total_v,
        "critical_count": counts["critical"],
        "serious_count": counts["serious"],
        "moderate_count": counts["moderate"],
        "minor_count": counts["minor"],
        "issues_by_rule": issues_sorted,
        "patches": build_fix_patches(issues_sorted),
        "pages": pages_result,
        "text_summary": text_summary,
        "html_report": html_report,
    }


class _HtmlA11yParser(HTMLParser):
    """Лёгкий парсер HTML для проверки базовых правил WCAG без браузера."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.has_lang = False
        self.in_title = False
        self.title_parts: list[str] = []
        self.missing_alt = 0
        self.missing_label = 0
        self.label_fors: set[str] = set()
        self.inputs_with_id_pending: list[str] = []
        self.label_depth = 0
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        ad = {k.lower(): (v or "") for k, v in attrs}
        if t == "html" and ad.get("lang", "").strip():
            self.has_lang = True
        elif t == "title":
            self.in_title = True
        elif t == "img" and "alt" not in ad:
            self.missing_alt += 1
        elif t == "label":
            self.label_depth += 1
            if ad.get("for", "").strip():
                self.label_fors.add(ad["for"].strip())
        elif t in ("input", "select", "textarea"):
            itype = ad.get("type", "").strip().lower()
            if t == "input" and itype in ("hidden", "submit", "button", "reset", "image"):
                return
            has_aria = bool(ad.get("aria-label", "").strip() or ad.get("aria-labelledby", "").strip())
            if not has_aria and self.label_depth == 0:
                el_id = ad.get("id", "").strip()
                if el_id:
                    self.inputs_with_id_pending.append(el_id)
                else:
                    self.missing_label += 1
        elif t == "a" and ad.get("href", "").strip():
            self.links.append(ad["href"].strip())

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = False
        elif t == "label" and self.label_depth > 0:
            self.label_depth -= 1

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)


def _scan_html_without_playwright(
    start_url: str,
    *,
    base_parsed: urllib.parse.SplitResult,
    limit_pages: int,
    allow_localhost: bool,
    timeout_ms: int,
) -> dict[str, Any]:
    """Безопасный HTTP+HTML fallback-сканер доступности (WCAG), когда Playwright/Chromium не установлен."""
    queue: deque[str] = deque([start_url])
    queued_set: set[str] = {start_url}
    visited: set[str] = set()
    pages_result: list[dict[str, Any]] = []
    agg_rules: dict[str, dict[str, Any]] = {}
    counts = {"critical": 0, "serious": 0, "moderate": 0, "minor": 0}
    timeout_s = max(2.0, min(15.0, float(timeout_ms or 12000) / 1000.0))

    while queue and len(visited) < limit_pages:
        cur_url = queue.popleft()
        if cur_url in visited:
            continue
        visited.add(cur_url)
        try:
            req = urllib.request.Request(cur_url, headers={"User-Agent": "PADAM-A11yScanner/1.0", "Accept": "text/html"}, method="GET")
            with net_guard.safe_urlopen(
                req,
                max_redirects=0,
                timeout=timeout_s,
                allow_localhost=allow_localhost,
                allow_ipv6_loopback=False,
                allow_http_localhost=True,
                require_https=True,
            ) as resp:
                raw_bytes = resp.read(2 * 1024 * 1024)
            html_txt = raw_bytes.decode("utf-8", errors="replace")
        except Exception as exc:
            pages_result.append({"url": cur_url, "title": "", "error": str(exc), "violations": []})
            continue

        parser = _HtmlA11yParser()
        try:
            parser.feed(html_txt)
        except Exception:
            pass

        page_title = " ".join(parser.title_parts).strip()
        missing_label_total = parser.missing_label + sum(1 for eid in parser.inputs_with_id_pending if eid not in parser.label_fors)
        raw_v: list[dict[str, Any]] = []
        if not parser.has_lang:
            raw_v.append({"id": "html-has-lang", "impact": "serious", "help": _msg("Добавьте атрибут lang на тег <html>.", "Add a lang attribute to the <html> tag."), "nodes_count": 1, "sample_selector": "html"})
        if not page_title:
            raw_v.append({"id": "document-title", "impact": "serious", "help": _msg("Добавьте осмысленный <title> в <head>.", "Add a meaningful <title> to <head>."), "nodes_count": 1, "sample_selector": "head > title"})
        if parser.missing_alt > 0:
            raw_v.append({"id": "image-alt", "impact": "critical", "help": _msg("Добавьте атрибут alt для всех <img>.", "Add an alt attribute to every <img>."), "nodes_count": parser.missing_alt, "sample_selector": "img"})
        if missing_label_total > 0:
            raw_v.append({"id": "label", "impact": "serious", "help": _msg("Свяжите каждое поле ввода с <label> или aria-label.", "Connect every input field with a <label> or an aria-label."), "nodes_count": missing_label_total, "sample_selector": "input"})

        for v in raw_v:
            counts[v["impact"]] += int(v["nodes_count"])
            entry = agg_rules.get(v["id"])
            if entry is None:
                agg_rules[v["id"]] = {**v, "pages_count": 1}
            else:
                entry["nodes_count"] += int(v["nodes_count"])
                entry["pages_count"] += 1

        if len(visited) + len(queue) < limit_pages * 3:
            for href in parser.links[:80]:
                next_url = _same_origin_url(base_parsed, href, allow_localhost=allow_localhost)
                if next_url and next_url not in visited and next_url not in queued_set:
                    queued_set.add(next_url)
                    queue.append(next_url)

        pages_result.append({
            "url": cur_url,
            "title": page_title,
            "violations_count": sum(int(x["nodes_count"]) for x in raw_v),
            "violations": raw_v,
        })

    if all("error" in p for p in pages_result):
        return {
            "ok": False,
            "error": pages_result[0]["error"] if pages_result else "fetch_failed",
            "url": start_url,
            "engine": "html-parser-fallback",
            "pages_scanned": 0,
            "total_violations": 0,
            "critical_count": 0,
            "serious_count": 0,
            "issues_by_rule": [],
            "pages": pages_result,
            "text_summary": "",
            "html_report": "",
        }

    issues_sorted = sorted(
        agg_rules.values(),
        key=lambda r: (_IMPACT_ORDER.get(r["impact"], 9), -int(r["nodes_count"]), r["id"]),
    )
    text_summary, html_report = _render_reports(start_url, pages_result, issues_sorted, counts)
    total_v = sum(counts.values())
    return {
        "ok": True,
        "url": start_url,
        "engine": "html-parser-fallback",
        "pages_scanned": len(pages_result),
        "total_violations": total_v,
        "critical_count": counts["critical"],
        "serious_count": counts["serious"],
        "moderate_count": counts["moderate"],
        "minor_count": counts["minor"],
        "issues_by_rule": issues_sorted,
        "patches": build_fix_patches(issues_sorted),
        "pages": pages_result,
        "text_summary": text_summary,
        "html_report": html_report,
    }
