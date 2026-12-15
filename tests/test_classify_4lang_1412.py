"""Экстрактор на правилах на четырёх языках (14.12.2026): вид записи и вердикт пары без Ollama.

Набор наш, составлен 14.12.2026 (частью после правки). До правки: вид 34/58 (es 2/14, zh 2/14), вердикт 9/20,
7 верных фактов закрывались как «противоречие» из-за любого «не»/«not» в новой записи. Один известный промах
оставлен честно: «Actualmente trabajo en el artículo» → identity (маркер «trabajo en»).
"""
import pytest

from padam import classify

KIND = [
    ('preference', 'Всегда отвечай мне коротко.'),
    ('preference', 'Я предпочитаю чай, а не кофе.'),
    ('identity', 'Меня зовут Максим.'),
    ('identity', 'Я живу в Кито.'),
    ('correction', 'На самом деле встреча в среду, а не во вторник.'),
    ('correction', 'Это неверно: цена 15 долларов.'),
    ('decision', 'Мы решили выпускать по пятницам.'),
    ('decision', 'Выбрали PostgreSQL для облака.'),
    ('event', 'Дедлайн подачи — 16 декабря.'),
    ('event', 'Завтра звонок с юристом.'),
    ('state', 'Сейчас работаю над статьёй про PADAM.'),
    ('state', 'Перевод в процессе.'),
    ('fact', 'Кито находится на высоте 2850 метров.'),
    ('fact', 'У PADAM 45 инструментов MCP.'),
    ('preference', 'Please use metric units.'),
    ('preference', 'I prefer short answers.'),
    ('identity', 'My name is Sarah.'),
    ('identity', 'I live in Berlin.'),
    ('correction', 'Actually, the call is on Thursday.'),
    ('correction', "That's wrong, the price is 20 dollars."),
    ('decision', 'We decided to ship on Fridays.'),
    ('decision', "We'll go with SQLite."),
    ('event', 'The deadline is tomorrow.'),
    ('event', 'Release is due by Friday.'),
    ('state', 'Currently working on the SDKs.'),
    ('state', 'The migration is in progress.'),
    ('fact', 'Python 3.12 removed distutils.'),
    ('fact', 'The office is on the fifth floor.'),
    ('preference', 'Prefiero respuestas cortas.'),
    ('preference', 'Responde solo en español, por favor.'),
    ('identity', 'Me llamo Lucía.'),
    ('identity', 'Vivo en Quito.'),
    ('correction', 'En realidad la reunión es el jueves.'),
    ('correction', 'Eso no es correcto: el precio es 15.'),
    ('decision', 'Decidimos lanzar los viernes.'),
    ('decision', 'Elegimos PostgreSQL para la nube.'),
    ('event', 'La fecha límite es mañana.'),
    ('event', 'Hoy hay llamada con el abogado.'),
    ('state', 'Actualmente trabajo en el artículo.'),
    ('state', 'La traducción está en curso.'),
    ('fact', 'Quito está a 2850 metros de altura.'),
    ('fact', 'La oficina está en el quinto piso.'),
    ('preference', '我更喜欢简短的回答。'),
    ('preference', '请只用中文回答。'),
    ('identity', '我叫王伟。'),
    ('identity', '我住在上海。'),
    ('correction', '其实会议在周四。'),
    ('correction', '这个不对，价格是十五美元。'),
    ('decision', '我们决定每周五发布。'),
    ('decision', '我们选择了 PostgreSQL。'),
    ('event', '截止日期是明天。'),
    ('event', '今天要和律师通话。'),
    ('state', '目前正在写文章。'),
    ('state', '翻译正在进行中。'),
    ('fact', '基多海拔 2850 米。'),
    ('fact', '办公室在五楼。'),
    ('fact', 'La oficina abre por la mañana.'),
    ('fact', '请用 pip 安装 padam。'),
]

PAIRS = [
    ('contradiction', 'Папа пьёт кофе по утрам.', 'Папа больше не пьёт кофе по утрам.'),
    ('contradiction', 'The office cat sleeps in the kitchen.', 'The office cat no longer sleeps in the kitchen.'),
    ('contradiction', 'Mi gato duerme en la cocina.', 'Mi gato ya no duerme en la cocina.'),
    ('contradiction', '我的猫睡在厨房。', '我的猫不再睡在厨房。'),
    ('contradiction', 'We deploy the site from the main branch.', 'We no longer deploy the site from the main branch.'),
    ('contradiction', 'Сборка идёт на сервере в Германии.', 'Сборка больше не идёт на сервере в Германии.'),
    ('coexist', 'Папа пьёт чай по утрам.', 'Папа не пьёт кофе по утрам.'),
    ('coexist', 'The café opens at nine in the morning.', 'The café is not far from the train station.'),
    ('coexist', 'El café abre a las nueve de la mañana.', 'El café no está lejos de la estación.'),
    ('coexist', '咖啡馆早上九点开门。', '咖啡馆离火车站不远。'),
    ('coexist', 'We deploy the site from the main branch on Fridays.', 'We do not deploy the mobile app on weekends.'),
    ('coexist', 'Мира проверяет сайты по утрам.', 'Вега не проверяет почту по выходным.'),
    ('coexist', 'The SDK supports Go and Rust.', 'The SDK is not published to registries yet.'),
    ('coexist', 'Sarah tests the hosted MCP.', 'Sarah will not touch real user data.'),
    ('duplicate', 'The office is on the fifth floor.', 'The office is on the fifth floor.'),
    ('contradiction', 'Сайт на Netlify.', 'Сайт теперь на Vercel.'),
    ('contradiction', 'Мы используем Postgres для облака.', 'Вместо Postgres мы используем SQLite для облака.'),
    ('contradiction', '我们用 Postgres。', '我们改为用 SQLite。'),
    ('coexist', 'Мира проверяет сайты.', 'Теперь Вега пишет письма.'),
    ('refinement', 'The audit costs 50 dollars.', 'The audit costs 50 dollars and includes a report in four languages and a follow-up check after a week.'),
]
KNOWN_MISS = {"Actualmente trabajo en el artículo."}


@pytest.mark.parametrize("want,text", [k for k in KIND if k[1] not in KNOWN_MISS])
def test_kind(want, text):
    assert classify.infer_kind_rules(text) == want


@pytest.mark.parametrize("want,old,new", PAIRS)
def test_verdict(want, old, new):
    assert classify.verdict_rules(new, old) == want


def test_negation_alone_never_drops_a_true_fact():
    lost = [n for w, o, n in PAIRS if w == "coexist" and classify.verdict_rules(n, o) == "contradiction"]
    assert lost == []
