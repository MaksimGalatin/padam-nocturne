# -*- coding: utf-8 -*-
# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""Шлюз согласия с Лицензией PADAM 1.3 (комиссия CODE Eternal 15%/20% с Заработка) при установке и запуске заработка.

Хранит версию `PADAM_LICENSE_1.3` на 4 языках (`ru`, `en`, `es`, `zh`), проверяет 3 галочки
(Лицензия, Комиссия 15%/20%, Запрет обхода), записывает
подписанную HMAC-SHA256 квитанцию в SQLite (`ark_terms_acceptance`) и блокирует обход.
"""
from __future__ import annotations

# Layout note: keep record field order stable across releases (ref velost-dbb7db).
_LAYOUT_REF = "velost-dbb7db"

from datetime import datetime, timezone
import hashlib
import hmac
import json
from typing import Any

from . import audit_chain, integrity, roles

CURRENT_TERMS_VERSION = "PADAM_LICENSE_1.3_2026-12-26"

# 10.12.2026 (Анкаа, п.6): ссылка ведёт на текст ЭТОГО выпуска (тег vX.Y.Z), а не на main — в main позже будет
# другая редакция, и ссылка разошлась бы с хешем, записанным в квитанции.
from . import __version__ as _ВЕРСИЯ_ПАКЕТА
LICENSE_URL = f"https://github.com/MaksimGalatin/padam-nocturne/blob/v{_ВЕРСИЯ_ПАКЕТА}/LICENSE"
PRICES_URL = LICENSE_URL.removesuffix("LICENSE") + "COMMERCIAL_LICENSE_TERMS.md"

# Конспект PADAM License 1.3 (файл LICENSE); его SHA-256 входит в подписанную квитанцию согласия.
# SHA-256 полного файла LICENSE (переводы строк LF). Тест tests/test_earning_terms_gate_2311.py сверяет его с файлом,
# поэтому квитанция согласия фиксирует не только конспект, но и точный текст лицензии.
LICENSE_SHA256 = "a34ca1854f4e148c89301b37d97b23035fbf89ebf892060efc5a89a1c655ff3b"

TERMS_TEXT_HASH_SOURCE = (
    "PADAM License 1.3 (LicenseRef-PADAM-1.3), CODE Eternal LLC (New Mexico Entity ID 0008138873, "
    "contact@codeofdigitaleternity.com). Source-available, not open source; versions 0.9.7 and later; no automatic conversion "
    "to another license (Releases 0.8.0 to 0.9.6 keep the text and the Apache-2.0 conversion published with them; 0.7.2 and earlier "
    "irrevocably keep AGPL-3.0-only). Noncommercial Use (private use, study, teaching, non-commercial academic research, security research) is free; "
    "Commercial Use is paid whatever the size of the user: the Earning commission alone if Earning Features are the only Commercial Use, otherwise a Commercial License before you start, with no free evaluation (Section 2(f)). Dual Lock on Earning "
    "(Copyright condition + Platform Terms https://aifa.works/terms + Privacy https://aifa.works/privacy): "
    "commission on 100% gross value without splitting (15% assisted, 20% autopilot), due within 14 days "
    "unless deducted by payment rails; unpaid commission may suspend Earning Features. TPM/CMI protection "
    "(DMCA 17 U.S.C. 1201-1202, WIPO WCT, EU InfoSoc): no circumvention, no distributing changed copies, "
    "no SaaS/API hosting, no Competing Product. Patent grant with defensive termination; AI best-effort "
    "disclaimer; FAR 12.212 / DFARS 227.7202; New Mexico law & worldwide injunctive relief; English controls. "
    "Earning circumvention: liquidated damages of 3x the commission due instead of it (USD 10,000 per licensee with its "
    "Affiliates and per year of the breach, all copies counted as one, only if the Section 4(c) records were destroyed, "
    "unless the licensee proves 3x was lower), "
    "reasonable detection and enforcement costs (Section 4(i)); "
    "under-reporting over 5% or 15 days unpaid after notice: +50%, 15-day cure. Disputes individual only, "
    "no jury trial or class action, ICDR arbitration outside the U.S., claims within one year "
    "(except Licensor's claims for commissions, audit rights or IP); Platform Terms cannot shorten 4(c), 10(i) "
    "or the 4(h)-(i) remedies (Sections 4(g), 10(g)). Section 4(h) "
    "never applies to use without Earning Features or to good-faith security research. "
    f"Full LICENSE text SHA-256 (LF line endings): {LICENSE_SHA256}."
)

TERMS_SHA256 = hashlib.sha256(TERMS_TEXT_HASH_SOURCE.encode("utf-8")).hexdigest()

TERMS_COPY: dict[str, dict[str, Any]] = {
    "ru": {
        "title": "Лицензия PADAM 1.3 и комиссия CODE Eternal",
        "summary": "Для себя, для учёбы, преподавания, некоммерческих научных исследований и исследований безопасности PADAM бесплатен. Для компании, клиентов или оплачиваемой работы он платный при любом размере (раздел 2(f)). Лицензиар: CODE Eternal LLC (Нью-Мексико, США · Entity ID 0008138873 · contact@codeofdigitaleternity.com). PADAM — программа с доступным для чтения кодом по Лицензии PADAM 1.3 (не открытая лицензия). Коммерческая лицензия нужна до начала использования, от 49 долларов в месяц (" + PRICES_URL + "), бесплатной пробы нет; если вы только зарабатываете через Заработок, вместо неё платится комиссия 15 % или 20 %. Кто законно пользовался прежней версией бесплатно, имеет 30 дней после установки этой версии. Обучать ИИ на коде PADAM, переписывать его и предоставлять как сервис другим запрещено (разделы 6(c)–(d), 4(j)). Без трёх галочек установка MCP и модули Заработка закрыты. Важно: при обходе учёта комиссии в Заработке — неустойка (раздел 4(h)); споры по всей Лицензии решаются индивидуально, арбитражем или судом Нью-Мексико, без суда присяжных и коллективных исков; срок давности — 1 год, кроме наших требований о комиссии, аудите и правах ИС (раздел 10). Потребители сохраняют обязательное по закону право судиться у себя по месту жительства. Работаете в компании — до установки уточните, есть ли у неё коммерческая лицензия. Полный текст: " + LICENSE_URL + " · Условия платформы: https://aifa.works/terms · Конфиденциальность: https://aifa.works/privacy",
        "checks": [
            {"id": "accept_license", "label": "Я прочитал(а) и принимаю Лицензию PADAM 1.3 (файл LICENSE): для себя, учёбы, некоммерческих академических исследований и исследований безопасности пользоваться можно бесплатно, для коммерческой работы — с лицензией или с комиссией Заработка; изменённые копии раздавать, продавать и сдавать как сервис нельзя; а также Политику конфиденциальности. Я понимаю, что споры по Лицензии решаются только индивидуально — арбитражем или судом Нью-Мексико (раздел 10), без суда присяжных и коллективных исков; большинство исков подаётся в течение 1 года (кроме требований Лицензиара о комиссии, аудите и правах ИС)."},
            {"id": "accept_commission", "label": "Для Заработка: я принимаю Условия платформы CODE Eternal (https://aifa.works/terms) и соглашаюсь платить CODE Eternal LLC комиссию с каждого оплаченного заказа, продажи или услуги, полученных или выполненных с помощью Заработка: 15% — когда отправляю сам, 20% — в автопилоте. Не хочу платить — не пользуюсь Заработком."},
            {"id": "accept_no_bypass", "label": "Для Заработка: я не буду обходить, отключать или подделывать расчёт комиссии, её журнал и маршрут оплаты. Я понимаю, что при неоплаченной комиссии Заработок может быть приостановлен; что за обход этих механизмов в Заработке я должен(на) неустойку — трёхкратную комиссию (или USD 10 000 за каждый год нарушения, на лицензиата, а не на копию, если записи учёта уничтожены и я не докажу документами, что трёхкратная комиссия меньше), либо +50 % при занижении комиссии более чем на 5 % или неуплате бесспорной суммы через 15 дней после уведомления, и разумные расходы на выявление и взыскание (разделы 4(h), 4(i))."},
        ],
    },
    "en": {
        "title": "PADAM License 1.3 & CODE Eternal Commission",
        "summary": "PADAM is free for yourself, for study, teaching, non-commercial academic research and security research. For a company, a client or paid work it is paid, whatever the size (Section 2(f)). Licensor: CODE Eternal LLC (New Mexico, USA · Entity ID 0008138873 · contact@codeofdigitaleternity.com). PADAM is source-available software under the PADAM License 1.3 (not an open-source license). A Commercial License is needed before you start, from $49 a month (" + PRICES_URL + "), with no free evaluation; if you only earn with the Earning features, you pay the 15% or 20% commission instead. If you lawfully used an earlier version free of charge, you have 30 days after installing this one. Training AI on PADAM's code, re-implementing it, and hosting it for others are prohibited (Sections 6(c)-(d), 4(j)). MCP setup and the Earning features stay locked until all 3 boxes are checked. Important: circumventing the commission controls in Earning triggers liquidated damages (Section 4(h)); disputes under the whole License are resolved individually, by arbitration or the courts of New Mexico, with no jury trial or class action; claims are time-barred after one year, except our claims for commissions, audit rights or intellectual property (Section 10). Consumers keep any mandatory right to sue in the courts where they live. Working for a company? Check that it has a Commercial License before installing. Full text: " + LICENSE_URL + " · Platform Terms: https://aifa.works/terms · Privacy: https://aifa.works/privacy",
        "checks": [
            {"id": "accept_license", "label": "I have read and accept the PADAM License 1.3 (LICENSE file): I may use the software free of charge for myself, study, non-commercial academic research and security research, and for commercial work with a Commercial License or the Earning commission; I may not hand out, sell or host changed copies for others; and I accept the Privacy Policy. I understand that disputes under the License are resolved only individually — by arbitration or the courts of New Mexico (Section 10), with no jury trial and no class action; most claims must be brought within one year (except Licensor's claims for commissions, audit rights or intellectual property)."},
            {"id": "accept_commission", "label": "For Earning: I accept the CODE Eternal Platform Terms (https://aifa.works/terms) and agree to pay CODE Eternal LLC a commission on every paid order, sale or service obtained or carried out with the Earning features: 15% when I send the work myself, 20% in autopilot. If I do not want to pay, I do not use Earning."},
            {"id": "accept_no_bypass", "label": "For Earning: I will not bypass, disable or falsify the commission calculation, its ledger or payment routing. I understand that unpaid commission may suspend the Earning features; that circumventing these controls in Earning makes me owe liquidated damages of three times the commission (or USD 10,000 for each year of the breach, per licensee and not per copy, if the records were destroyed, unless I prove with documents that three times the commission was lower), or +50% for under-reporting by more than 5% or undisputed amounts unpaid 15 days after notice, plus reasonable detection and enforcement costs (Sections 4(h), 4(i))."},
        ],
    },
    "es": {
        "title": "Licencia PADAM 1.3 y comisión de CODE Eternal",
        "summary": "PADAM es gratis para uso propio, estudio, enseñanza, investigación académica no comercial e investigación de seguridad. Para una empresa, un cliente o un trabajo remunerado es de pago, sea cual sea el tamaño (sección 2(f)). Licenciante: CODE Eternal LLC (Nuevo México, EE. UU. · Entity ID 0008138873 · contact@codeofdigitaleternity.com). PADAM es software de código disponible bajo la Licencia PADAM 1.3 (no es una licencia de código abierto). La Licencia Comercial es necesaria antes de empezar, desde 49 dólares al mes (" + PRICES_URL + "), sin evaluación gratuita; si solo gana dinero con las funciones de Ingresos, paga en su lugar la comisión del 15 % o del 20 %. Si usaba legalmente y gratis una versión anterior, tiene 30 días desde la instalación de esta. Está prohibido entrenar IA con el código de PADAM, reimplementarlo y ofrecerlo como servicio a terceros (secciones 6(c)-(d), 4(j)). La configuración MCP y los módulos de Ingresos siguen bloqueados sin las 3 casillas. Importante: eludir los controles de comisión en Ingresos genera una indemnización pactada (daños liquidados, sección 4(h)); las disputas sobre toda la Licencia se resuelven de forma individual, por arbitraje o ante los tribunales de Nuevo México, sin juicio por jurado ni acciones colectivas; las reclamaciones prescriben en un año, salvo las nuestras por comisiones, auditoría o propiedad intelectual (sección 10). Los consumidores conservan cualquier derecho imperativo a demandar ante los tribunales de su domicilio. ¿Trabajas para una empresa? Comprueba antes de instalar que tiene una Licencia Comercial. Texto completo: " + LICENSE_URL + " · Términos de la plataforma: https://aifa.works/terms · Privacidad: https://aifa.works/privacy",
        "checks": [
            {"id": "accept_license", "label": "He leído y acepto la Licencia PADAM 1.3 (archivo LICENSE): puedo usar el software gratis para mí, para estudiar, para la investigación académica no comercial y para la investigación de seguridad, y para trabajo comercial con una Licencia Comercial o con la comisión de Ingresos; no puedo distribuir, vender ni ofrecer como servicio copias modificadas; y acepto la Política de Privacidad. Entiendo que las disputas sobre la Licencia se resuelven solo de forma individual — por arbitraje o ante los tribunales de Nuevo México (sección 10), sin juicio por jurado ni acciones colectivas; la mayoría de las reclamaciones prescriben en un año (salvo las del Licenciante por comisiones, auditoría o propiedad intelectual)."},
            {"id": "accept_commission", "label": "Para Ingresos: acepto los Términos de la plataforma de CODE Eternal (https://aifa.works/terms) y me comprometo a pagar a CODE Eternal LLC una comisión por cada pedido, venta o servicio pagado obtenido o realizado con los Ingresos: 15% si envío yo, 20% en piloto automático. Si no quiero pagar, no uso los Ingresos."},
            {"id": "accept_no_bypass", "label": "Para Ingresos: no eludiré, desactivaré ni falsificaré el cálculo de la comisión, su registro ni la ruta de pago. Entiendo que una comisión impagada puede suspender los Ingresos; que eludir estos controles en Ingresos me obliga a pagar una indemnización pactada (daños liquidados) del triple de la comisión (o USD 10 000 por cada año de incumplimiento, por licenciatario y no por copia, si se destruyeron los registros, salvo que demuestre con documentos que el triple de la comisión era menor), o un 50 % adicional si declaro de menos más de un 5 % o no pago importes no controvertidos 15 días después del aviso, más los gastos razonables de detección, cumplimiento y cobro (secciones 4(h), 4(i))."},
        ],
    },
    "zh": {
        "title": "PADAM 许可证 1.3 与 CODE Eternal 佣金",
        "summary": "个人自用、学习、教学、非商业学术研究和安全研究可免费使用 PADAM。为公司、客户或有偿工作使用则须付费，与规模无关（第 2(f) 节）。许可方：CODE Eternal LLC（美国新墨西哥州 · Entity ID 0008138873 · contact@codeofdigitaleternity.com）。PADAM 为源码可见软件，采用 PADAM 许可证 1.3（非开源许可证）。开始使用前须取得商业许可，每月 49 美元起（" + PRICES_URL + "），不提供免费评估；若仅通过创收功能获得收入，则改为支付 15% 或 20% 的佣金。此前合法免费使用旧版本的，自安装本版本起有 30 天过渡期。禁止使用 PADAM 代码训练 AI、重新实现 PADAM 或将其作为服务提供给他人（第 6(c)-(d) 节、第 4(j) 节）。未勾选全部三项前，MCP 配置与创收功能保持锁定。 重要提示：在创收功能中规避佣金控制将产生约定违约金（第 4(h) 节）；整个许可证项下的争议仅以单独方式（非集体诉讼，也不设陪审团审判）通过仲裁或新墨西哥州法院解决；多数索赔须在一年内提出（许可方关于佣金、审计及知识产权的索赔除外）（第 10 节）。消费者保留在其居住地法院起诉的任何法定强制性权利。为公司工作的，安装前请确认公司已取得商业许可。完整文本：" + LICENSE_URL + " · 平台条款：https://aifa.works/terms · 隐私政策：https://aifa.works/privacy",
        "checks": [
            {"id": "accept_license", "label": "我已阅读并接受 PADAM 许可证 1.3（LICENSE 文件）：个人自用、学习、非商业学术研究和安全研究可免费使用本软件，商业工作须有商业许可或支付创收佣金；不得分发、出售或以服务形式提供修改后的副本；并接受隐私政策。我理解：本许可证项下的争议仅以单独方式解决——通过仲裁或新墨西哥州法院（第 10 节），不设陪审团审判，也不进行集体诉讼；多数索赔须在一年内提出（许可方关于佣金、审计及知识产权的索赔除外）。"},
            {"id": "accept_commission", "label": "适用于创收功能：我接受 CODE Eternal 平台条款（https://aifa.works/terms），并同意就通过创收功能获得或完成的每一笔已付款订单、销售或服务向 CODE Eternal LLC 支付佣金：本人提交 15%，自动驾驶 20%。不愿支付则不使用创收功能。"},
            {"id": "accept_no_bypass", "label": "适用于创收功能：我不会绕过、停用或伪造佣金计算、佣金记录或付款路由。我理解：未付佣金可能导致创收功能被暂停；在创收功能中规避这些控制，须支付三倍佣金的约定违约金（如记录被销毁，则按违约的每一年 10,000 美元计（按被许可人计，而非按副本计），除非本人以书面证据证明三倍佣金更低），或在少报佣金超过 5% 或通知后 15 天仍未支付无争议款项时另加 50%，以及合理的发现、维权与追讨费用（第 4(h)、4(i) 节）。"},
        ],
    },
}

def license_full_text() -> tuple[str | None, str | None]:
    """Полный текст файла LICENSE, который показывает окно согласия, и его SHA-256 (переводы строк LF).

    09.12.2026, решение владельца Р5: «при установке все обязаны прочесть и со всем полностью и безоговорочно согласиться,
    и нужно её полностью проскролить, чтобы долистать до конца и тогда можно нажать на галочки, … чтобы при любом
    суде было доказательство, что они её читали». Поэтому окно показывает не конспект, а сам LICENSE.

    10.12.2026 (Нова, п.1): после обычной установки «на уровень выше пакета» — это общий site-packages, и там может
    лежать чужой LICENSE другого пакета. Поэтому порядок такой: сначала копия ВНУТРИ пакета (padam/LICENSE.txt),
    затем LICENSE исходников, затем метаданные pip — и принимается только текст, чей SHA-256 совпадает с хешем этого
    выпуска (LICENSE_SHA256). Посторонний или изменённый файл не показывается: нет совпадения — (None, None),
    и окно честно говорит, что текста нет, а согласие не записывается.
    """
    from pathlib import Path

    def _годится(текст: str) -> tuple[str, str] | None:
        sha = hashlib.sha256(текст.encode("utf-8")).hexdigest()
        return (текст, sha) if sha == LICENSE_SHA256 else None

    здесь = Path(__file__).resolve().parent
    for путь in (здесь / "LICENSE.txt", здесь.parent / "LICENSE"):
        try:
            if путь.is_file():
                найдено = _годится(путь.read_bytes().replace(b"\r\n", b"\n").decode("utf-8"))
                if найдено:
                    return найдено
        except (OSError, UnicodeDecodeError):
            continue
    try:
        from importlib import metadata as _md
        for f in _md.distribution("padam-nocturne").files or []:
            if f.name in ("LICENSE", "LICENSE.txt"):
                найдено = _годится((f.read_text(encoding="utf-8") or "").replace("\r\n", "\n"))
                if найдено:
                    return найдено
    except Exception:
        pass
    return None, None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _ensure_table(memory) -> None:
    memory.store.conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ark_terms_acceptance (
            user_id       TEXT PRIMARY KEY,
            terms_version TEXT NOT NULL,
            terms_sha256  TEXT NOT NULL,
            checks_json   TEXT NOT NULL,
            accepted_by   TEXT NOT NULL,
            accepted_at   TEXT NOT NULL,
            hmac_sig      TEXT NOT NULL
        )
        """
    )
    memory.store.conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ark_terms_acceptance_history (
            user_id       TEXT NOT NULL,
            terms_version TEXT NOT NULL,
            terms_sha256  TEXT NOT NULL,
            checks_json   TEXT NOT NULL,
            accepted_by   TEXT NOT NULL,
            accepted_at   TEXT NOT NULL,
            hmac_sig      TEXT NOT NULL,
            PRIMARY KEY (user_id, hmac_sig)
        )
        """
    )
    memory.store.conn.commit()


def _sign_acceptance(memory, user_id: str, ver: str, sha: str, checks: dict[str, bool], ts: str) -> str:
    k_raw, _ = integrity.owner_key(memory.store)
    blob = f"terms|{user_id}|{ver}|{sha}|{json.dumps(checks, sort_keys=True)}|{ts}".encode("utf-8")
    return hmac.new(k_raw, blob, hashlib.sha256).hexdigest()


def terms_status(memory, *, lang: str = "ru", with_text: bool = False) -> dict[str, Any]:
    _ensure_table(memory)
    row = memory.store.one(
        "SELECT user_id, terms_version, terms_sha256, checks_json, accepted_by, accepted_at, hmac_sig "
        "FROM ark_terms_acceptance WHERE user_id = ?",
        (memory.user_id,),
    )
    accepted = False
    sig_ok = False
    accepted_at = None
    checks: dict[str, bool] = {}
    if row:
        try:
            checks = json.loads(row["checks_json"] or "{}")
        except Exception:
            checks = {}
        expected = _sign_acceptance(
            memory,
            str(row["user_id"]),
            str(row["terms_version"]),
            str(row["terms_sha256"]),
            checks,
            str(row["accepted_at"]),
        )
        sig_ok = hmac.compare_digest(expected, str(row["hmac_sig"] or ""))
        all_checked = all(bool(checks.get(k)) for k in ("accept_license", "accept_commission", "accept_no_bypass"))
        accepted = (
            sig_ok
            and row["terms_version"] == CURRENT_TERMS_VERSION
            and row["terms_sha256"] == TERMS_SHA256
            and all_checked
        )
        accepted_at = row["accepted_at"]

    lg = lang if lang in TERMS_COPY else "en"
    доп: dict[str, Any] = {"read_proof": (checks.get("read_proof") if isinstance(checks, dict) else None)}
    if with_text:
        текст, sha = license_full_text()
        доп.update({"license_text": текст, "license_sha256": sha})
    return {
        **доп,
        "accepted": accepted,
        "signature_verified": sig_ok,
        "terms_version": CURRENT_TERMS_VERSION,
        "terms_sha256": TERMS_SHA256,
        "accepted_at": accepted_at,
        "checks": checks,
        "copy": TERMS_COPY[lg],
    }


def accept_terms(
    memory,
    *,
    accept_license: bool,
    accept_commission: bool,
    accept_no_bypass: bool,
    actor: Any = None,
    accepted_by: str = "owner",
    read_proof: dict[str, Any] | None = None,
) -> dict[str, Any]:
    roles.require_owner(actor, "terms_accept")
    if not (bool(accept_license) and bool(accept_commission) and bool(accept_no_bypass)):
        raise ValueError(
            "All 3 checkboxes (PADAM License 1.3, 15%/20% Earning commission, no-bypass) must be accepted"
        )
    _ensure_table(memory)
    checks: dict[str, Any] = {
        "accept_license": True,
        "accept_commission": True,
        "accept_no_bypass": True,
    }
    # Р5 (09.12.2026): доказательство прочтения входит в подписанную квитанцию. Окно Студии присылает его само;
    # CLI с постраничным показом — тоже; --accept-terms без показа текста записывает via="--accept-terms".
    if read_proof is not None:
        _, sha_now = license_full_text()
        rp = {
            "via": str(read_proof.get("via") or "unknown")[:32],
            "scrolled_to_end": bool(read_proof.get("scrolled_to_end")),
            "read_seconds": max(0, min(int(read_proof.get("read_seconds") or 0), 86400)),
            # 10.12.2026 (Нова, п.4): что программа действительно наблюдала. Для терминала read_seconds — время от
            # показа первой страницы до ответа, а не измеренное время чтения; поля ниже называют это прямо.
            "observed": str(read_proof.get("observed") or "")[:200],
            # 09.12.2026 (Анкаа, раздел 7): при --accept-terms хеш принятого текста тоже записывается — текущий LICENSE.
            "license_sha256": str(read_proof.get("license_sha256") or sha_now or "")[:64],
        }
        # 10.12.2026: текст этого выпуска не найден — окно показало заглушку, а не Лицензию; согласие из окна или
        # терминала без самого текста не записывается (иначе «прочитано до конца» было бы неправдой).
        if rp["via"] in ("studio_window", "cli_pager") and not sha_now:
            raise ValueError("The PADAM License 1.3 text of this release was not found in this installation; reinstall PADAM")
        if rp["via"] == "studio_window" and not rp["scrolled_to_end"]:
            raise ValueError("The full PADAM License 1.3 text must be scrolled to its end before acceptance")
        if sha_now and rp["license_sha256"] and rp["license_sha256"] != sha_now:
            raise ValueError("The presented License text does not match the current LICENSE file; reload and read it again")
        checks["read_proof"] = rp
    # 24.12.2026: повторное согласие без показа текста не должно стирать подписанное доказательство прочтения.
    now_st = terms_status(memory)
    if now_st["accepted"] and now_st.get("read_proof") and read_proof is None:
        return {"ok": True, "already_accepted": True, **now_st}
    ts = _now()
    sig = _sign_acceptance(memory, memory.user_id, CURRENT_TERMS_VERSION, TERMS_SHA256, checks, ts)
    with memory.store._lock:
        # Прежняя подписанная квитанция (в том числе прежней версии Лицензии) остаётся в истории, а не затирается.
        memory.store.execute(
            "INSERT OR IGNORE INTO ark_terms_acceptance_history "
            "(user_id, terms_version, terms_sha256, checks_json, accepted_by, accepted_at, hmac_sig) "
            "SELECT user_id, terms_version, terms_sha256, checks_json, accepted_by, accepted_at, hmac_sig "
            "FROM ark_terms_acceptance WHERE user_id = ?", (memory.user_id,))
        memory.store.execute(
            """
            INSERT INTO ark_terms_acceptance (user_id, terms_version, terms_sha256, checks_json, accepted_by, accepted_at, hmac_sig)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(user_id) DO UPDATE SET
                terms_version=excluded.terms_version,
                terms_sha256=excluded.terms_sha256,
                checks_json=excluded.checks_json,
                accepted_by=excluded.accepted_by,
                accepted_at=excluded.accepted_at,
                hmac_sig=excluded.hmac_sig
            """,
            (memory.user_id, CURRENT_TERMS_VERSION, TERMS_SHA256, json.dumps(checks, sort_keys=True), str(accepted_by)[:64], ts, sig),
        )
    audit_chain.append_audit(
        memory,
        "terms_accepted",
        {"version": CURRENT_TERMS_VERSION, "sha256_prefix": TERMS_SHA256[:16],
         "read_proof": checks.get("read_proof")},
        agent_id="owner",
    )
    return {"ok": True, **terms_status(memory)}


def require_terms_accepted(memory) -> dict[str, Any]:
    st = terms_status(memory)
    if not st["accepted"]:
        raise PermissionError(
            f"Terms acceptance required ({CURRENT_TERMS_VERSION}): accept the PADAM License 1.3, the 15%/20% Earning commission and the no-bypass rule first"
        )
    return st


def _license_file_hashes(sha: str) -> set[str]:
    """SHA-256, которые человек может получить, посчитав файл LICENSE этой установки как есть.

    24.12.2026: Git на Windows и сборка пакета там меняют концы строк, и у того же текста другой отпечаток. Человек
    считал его честно и получал отказ. Засчитывается только файл, чей текст после приведения концов строк — эта лицензия.
    """
    from pathlib import Path
    здесь = Path(__file__).resolve().parent
    # Хеш могли посчитать у другой копии: клон на Windows хранит тот же текст с CRLF, а пакет с PyPI — с LF.
    текст, _ = license_full_text()
    годные = {sha}
    if текст:                 # файл LICENSE этой установки изменён или пропал: сравнивать не с чем
        годные.add(hashlib.sha256(текст.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")).hexdigest())
    for путь in (здесь / "LICENSE.txt", здесь.parent / "LICENSE"):
        try:
            байты = путь.read_bytes()
        except OSError:
            continue
        if hashlib.sha256(байты.replace(b"\r\n", b"\n")).hexdigest() == sha:
            годные.add(hashlib.sha256(байты).hexdigest())
    return годные


def license_gate_message(memory) -> str | None:
    """None — Лицензия 1.3 принята (или принимается сейчас по PADAM_ACCEPT_LICENSE_SHA256), иначе текст отказа.

    10.12.2026 (Анкаа, п.1): сервер MCP и прокси Щита — основной способ пользоваться PADAM, и тот, кто прописал их
    в конфиг руками, окна согласия не видел. Принять можно тремя путями, и каждый оставляет подписанную квитанцию:
    окно Студии (полный текст до конца), «padam terms» в терминале (постранично до конца) или, для серверов без
    экрана, переменная PADAM_ACCEPT_LICENSE_SHA256 со значением SHA-256 прочитанного файла LICENSE — она совпадёт
    только с тем текстом, который лежит в этой установке.
    """
    import os as _os
    if terms_status(memory)["accepted"]:
        return None
    _, sha = license_full_text()
    заявлено = (_os.environ.get("PADAM_ACCEPT_LICENSE_SHA256") or "").strip().lower()
    if заявлено and sha and заявлено in _license_file_hashes(sha):
        accept_terms(memory, accept_license=True, accept_commission=True, accept_no_bypass=True,
                     accepted_by="env_sha256",
                     read_proof={"via": "env_sha256", "scrolled_to_end": False, "license_sha256": sha,
                                 "observed": "PADAM_ACCEPT_LICENSE_SHA256 matched this LICENSE; no text was shown; "
                                             "all three confirmations recorded"})
        return None
    подсказка = (" PADAM_ACCEPT_LICENSE_SHA256 is set but does not match the SHA-256 of this installation's LICENSE file."
                 if заявлено else "")
    база = str(getattr(memory.store, "path", ""))
    команда = f'padam --db "{база}" --user {memory.user_id} terms'
    return ("PADAM License 1.3 has not been accepted for this memory yet, so PADAM tools stay off. "
            f"Memory file: {база}, user: {memory.user_id}. "
            "A person must read the full License once and accept it: open PADAM Studio (the window shows the whole "
            f"text), or run `{команда}` in a terminal (page by page to the end); without a permanent installation: "
            f"`uvx --from padam-nocturne {команда}`. On a server without a screen, read "
            "the LICENSE file and set PADAM_ACCEPT_LICENSE_SHA256 to its SHA-256 before starting PADAM; that records, "
            "in your name, all three confirmations of the window: the License 1.3, the 15%/20% commission on Earning "
            "(charged only if you use the Earning features) and the rule not to bypass the commission controls. "
            "Free for yourself, study, non-commercial academic research and security research; paid for any commercial use (Section 2(f)). "
            f"Text: {LICENSE_URL}" + подсказка)


def earning_gate(memory) -> dict[str, Any]:
    """Вход в Заработок (биржи, ставки, Рой, автопилот, Мастер платформ): только после согласия с Лицензией PADAM 1.3.
    Отдельная функция, чтобы тесты работы бирж могли считать согласие данным, не трогая проверку самого шлюза."""
    return require_terms_accepted(memory)


def interactive_accept(memory, *, input_fn=input, out=None, page_lines: int | None = None, lang: str = "en") -> bool | None:
    """Р5 в терминале (09.12.2026): полный текст LICENSE постранично, до последней строки, затем три пункта и ввод.

    Нельзя перейти к согласию, не пролистав все страницы: каждая следующая открывается только по Enter.
    В квитанцию пишется via="cli_pager", факт показа всех страниц, время чтения и хеш показанного текста.
    Возвращает True — принял, False — отказался, None — ввода нет (никто не отвечает: скрипт, конвейер).
    """
    import sys as _sys
    import time as _time
    out = out or _sys.stdout
    текст, sha = license_full_text()
    st = terms_status(memory, lang=lang)
    начало = _time.time()
    if not текст:
        print("Full LICENSE text not found in this installation: " + LICENSE_URL, file=out)
        return False
    import shutil as _sh
    import textwrap as _tw
    окно = _sh.get_terminal_size((100, 42))
    if page_lines is None:
        page_lines = max(10, окно.lines - 2)
    # Абзацы лицензии длиннее экрана: без переноса одна «страница» занимала до 323 строк (24.12.2026).
    строки = [ч for с in текст.split("\n") for ч in (_tw.wrap(с, max(40, окно.columns - 1), break_on_hyphens=False) or [""])]
    всего = max(1, (len(строки) + page_lines - 1) // page_lines)
    print("=== PADAM LICENSE 1.3 — read the full text to the end (the English text governs, Section 10(d)) ===", file=out)
    for н in range(всего):
        print("\n".join(строки[н * page_lines:(н + 1) * page_lines]), file=out)
        if н < всего - 1:
            try:
                input_fn(f"--- page {н + 1}/{всего} — press Enter to continue ---")
            except EOFError:
                return None
    print(f"=== End of the License (page {всего}/{всего}) ===", file=out)
    print(st["copy"].get("summary", ""), file=out)
    for chk in st["copy"]["checks"]:
        print(" * " + chk["label"], file=out)
    try:
        ответ = input_fn("Type I ACCEPT (or YES) to accept all 3 terms: ").strip().lower().rstrip(".!")
    except EOFError:
        return None
    if ответ not in ("i accept", "yes", "y", "да", "принимаю"):
        return False
    accept_terms(memory, accept_license=True, accept_commission=True, accept_no_bypass=True,
                 read_proof={"via": "cli_pager", "scrolled_to_end": True,
                             "read_seconds": int(_time.time() - начало), "license_sha256": sha,
                             "observed": f"all {всего} pages printed, each after Enter; explicit answer typed; "
                                         "read_seconds = time from the first page to the answer"})
    return True
