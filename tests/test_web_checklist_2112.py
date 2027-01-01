# SPDX-License-Identifier: LicenseRef-PADAM-1.3
"""padam web-checklist: 23 пункта защиты сайта, у каждого правила пара «находит» и «молчит» (21.12.2026)."""
from __future__ import annotations

import json

import pytest

from padam import cli
from padam.shield import web_checklist as wc
from padam.shield.finding_triage import file_context, triage

POST = "export async function POST(req) {\n"
ENV = "process.env."
CASES = [
    ("OMEGA-CHK-01", "app/api/items/route.ts", POST + "await db.item.delete({ id: 1 }) }", True),
    ("OMEGA-CHK-01", "app/api/items/route.ts", POST + "const s = await getSession(); await db.item.delete({ id: 1 }) }", False),
    ("OMEGA-CHK-03", "firestore.rules", "allow read, write: if true;", True),
    ("OMEGA-CHK-03", "firestore.rules", "allow read: if request.auth.uid == uid;", False),
    ("OMEGA-CHK-03", "docker-compose.yml", 'ports:\n  - "5432:5432"\n', True),
    ("OMEGA-CHK-03", "docker-compose.yml", 'ports:\n  - "127.0.0.1:5432:5432"\n', False),
    ("OMEGA-CHK-05", "main.py", "if request.password != user.password:\n    deny()", True),
    ("OMEGA-CHK-05", "main.py", "if not verify_password(p, user.password):\n    deny()", False),
    ("OMEGA-CHK-05", "app/api/x/route.ts", "await db.user.create({ data: { email, password: req.body.password } })", True),
    ("OMEGA-CHK-05", "app/api/x/route.ts", "await db.user.create({ data: { email, password: await bcrypt.hash(p, 12) } })", False),
    ("OMEGA-CHK-06", "app/api/x/route.ts", POST + "const b = await req.json(); use(b) }", True),
    ("OMEGA-CHK-06", "app/api/x/route.ts", POST + "const b = schema.safeParse(await req.json()) }", False),
    ("OMEGA-CHK-08", "app/api/login/route.ts", POST + "return json({}, { status: 401 }) }", True),
    ("OMEGA-CHK-08", "app/api/login/route.ts", POST + "logger.warn('login failed'); return json({}, { status: 401 }) }", False),
    ("OMEGA-CHK-09", "app/api/admin/users/route.ts", "export async function GET() { return list() }", True),
    ("OMEGA-CHK-09", "app/api/admin/users/route.ts", "export async function GET(r) { await requireAdmin(r); return list() }", False),
    ("OMEGA-CHK-11", "lib/a.ts", "const k = " + ENV + "JWT_SECRET || 'dev-value-1'", True),
    ("OMEGA-CHK-11", "lib/a.ts", "const k = " + ENV + "JWT_SECRET || ''", False),
    ("OMEGA-CHK-11", "lib/a.py", "p = os.getenv('SSH_PRIVATE_KEY_PATH', '~/.ssh/id')", False),
    ("OMEGA-CHK-12", "app/api/login/route.ts", POST + "check() }", True),
    ("OMEGA-CHK-12", "app/api/login/route.ts", POST + "await rateLimit(ip) }", False),
    ("OMEGA-CHK-13", "main.py", "allow_origins=['*'], allow_credentials=True", True),
    ("OMEGA-CHK-13", "main.py", "allow_origins=['*'], allow_credentials=False", False),
    ("OMEGA-CHK-13", "srv.js", "app.use(cors({ origin: true, credentials: true }))", True),
    ("OMEGA-CHK-14", "app/api/forgot/route.ts", POST + "const resetToken = make(); save(resetToken) }", True),
    ("OMEGA-CHK-14", "app/api/forgot/route.ts", POST + "const resetToken = make(); save(resetToken, { expiresAt }) }", False),
    ("OMEGA-CHK-15", "srv.js", "const up = multer({ dest: 'x' }); app.post('/up', up.single('f'))", True),
    ("OMEGA-CHK-15", "srv.js", "const up = multer({ limits: { fileSize: 5 }, fileFilter }); app.post('/up', up.single('f'))", False),
    ("OMEGA-CHK-16", "app/api/checkout/route.ts", POST + "pay({ amount: body.amount }) }", True),
    ("OMEGA-CHK-16", "app/api/checkout/route.ts", POST + "pay({ amount: PRICES[body.id] }) }", False),
    ("OMEGA-CHK-17", "next.config.js", "module.exports = { productionBrowserSourceMaps: true }", True),
    ("OMEGA-CHK-17", "next.config.js", "module.exports = { productionBrowserSourceMaps: false }", False),
    # 28.12.2026: шесть ошибок, которые команда раньше пропускала.
    ("OMEGA-CHK-02", "main.py", "client = Client('" + "ghp_" + "a1B2" * 9 + "')", True),
    ("OMEGA-CHK-02", "main.py", "PAYMENT_API_KEY = '" + "q7Rz" + "91LmXc" * 3 + "'", True),
    ("OMEGA-CHK-02", "main.py", "PAYMENT_API_KEY = 'your-api-key-goes-here'", False),
    ("OMEGA-CHK-02", "main.py", "PAYMENT_API_KEY = os.environ['PAYMENT_API_KEY']", False),
    ("OMEGA-CHK-02", "lib/a.ts", "const TOKEN_COOKIE_NAME = 'aifa_session_v2_2026'", False),
    ("OMEGA-CHK-05", "main.py", "h = hashlib.md5(password.encode()).hexdigest()", True),
    ("OMEGA-CHK-05", "main.py", "etag = hashlib.md5(body).hexdigest()", False),
    ("OMEGA-CHK-09", "main.py", "@app.route('/admin')\ndef admin():\n    return render(rows())\n@app.get('/me')\ndef me():\n    return current_user\n", True),
    ("OMEGA-CHK-09", "main.py", "@app.route('/admin')\n@login_required\ndef admin():\n    return render(rows())\n", False),
    ("OMEGA-CHK-09", "srv.js", "app.use('/admin', requireRole); app.use(authGuard)\napp.get('/admin/users', list)", False),
    ("OMEGA-CHK-10", "main.py", "db.execute(f\"SELECT * FROM users WHERE name = '{name}'\")", True),
    ("OMEGA-CHK-10", "main.py", "db.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")", True),
    ("OMEGA-CHK-10", "main.py", "db.execute('SELECT * FROM users WHERE name = %s' % name)", True),
    ("OMEGA-CHK-10", "main.py", "db.execute('SELECT * FROM users WHERE name = %s', (name,))", False),
    ("OMEGA-CHK-10", "main.py", "db.execute(f'SELECT * FROM {TABLE} WHERE id = ?', (i,))", False),
    ("OMEGA-CHK-10", "lib/a.ts", "await pool.query(`SELECT * FROM users WHERE id = ${id}`)", True),
    ("OMEGA-CHK-10", "lib/a.ts", "await pool.query(`SELECT * FROM users WHERE name LIKE '%${q}%'`)", True),
    ("OMEGA-CHK-10", "lib/a.ts", "await pool.query(`SELECT * FROM users WHERE ${column} = $1`, [value])", False),
    ("OMEGA-CHK-10", "lib/a.ts", "await sql`SELECT * FROM users WHERE id = ${id}`", False),
    ("OMEGA-CHK-24", "main.py", "resp.headers['Access-Control-Allow-Origin'] = '*'", True),
    ("OMEGA-CHK-24", "srv.js", "app.use(cors())", True),
    ("OMEGA-CHK-24", "srv.js", "app.use(cors({ origin: 'https://aifa.works' }))", False),
    ("OMEGA-CHK-25", "main.py", "app.run(host='0.0.0.0', debug=True)", True),
    ("OMEGA-CHK-25", "main.py", "app.run(debug=os.getenv('DEBUG') == '1')", False),
]


@pytest.mark.parametrize(("rule", "path", "source", "expected"), CASES)
def test_rule_finds_and_stays_silent(rule, path, source, expected):
    assert (rule in {f["rule_id"] for f in wc.scan_web_file(source, path)}) is expected


def test_key_value_never_reaches_the_report():
    value = "q7Rz" + "91LmXc" * 3
    found = wc.scan_web_file("PAYMENT_API_KEY = '" + value + "'", "main.py")
    assert [f["rule_id"] for f in found] == ["OMEGA-CHK-02"]
    assert value not in json.dumps(found, ensure_ascii=False)


def test_every_rule_has_a_fix_and_english_text():
    assert set(wc.CHK_RULES) == set(wc.FIXES)
    assert set(wc.CHK_RULES) <= set(wc.EN)
    assert len(wc.CHECKLIST) == len(wc.TITLES_EN) == 23


def _project(tmp_path):
    (tmp_path / "app" / "api" / "admin").mkdir(parents=True)
    (tmp_path / "app" / "api" / "admin" / "route.ts").write_text("export async function GET() { return list() }", encoding="utf-8")
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"left-pad": "1.0.0"}}), encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(
        json.dumps({"packages": {"node_modules/left-pad": {"version": "1.0.0"}}}), encoding="utf-8")
    return tmp_path


def test_report_does_not_call_unchecked_points_clean(tmp_path):
    points = {p["number"]: p for p in wc.run(_project(tmp_path), lang="en")["points"]}
    assert points[9]["state"] == "look"
    assert points[19]["state"] == "look"
    assert points[7]["state"] == points[18]["state"] == points[21]["state"] == "not_checked"
    assert points[1]["state"] == "partial"
    assert points[22]["state"] == points[23]["state"] == "manual"


def test_online_check_sends_only_names_and_versions(tmp_path):
    sent = []

    def query(body):
        sent.append(body)
        return {"results": [{"vulns": [{"id": "GHSA-test"}]}]}

    report = wc.run(_project(tmp_path), online_deps=True, lang="en", query=query)
    assert sent == [{"queries": [{"package": {"name": "left-pad", "ecosystem": "npm"}, "version": "1.0.0"}]}]
    assert next(p for p in report["points"] if p["number"] == 18)["state"] == "look"


def test_no_network_without_the_flag(tmp_path):
    def query(body):
        raise AssertionError("network call without --online-deps")

    wc.run(_project(tmp_path), query=query)


def test_check_that_switches_itself_off_is_found_only_in_product_code():
    source = "if (!process.env.API_SECRET) {\n  return next();\n}\n"
    keep, _ = triage([], source, "src/guard.ts")
    assert [f["rule_id"] for f in keep] == ["OMEGA-AUTH-06"]
    assert triage([], source, "tests/guard.test.ts") == ([], [])
    assert file_context("tests/a.py", "") == "test"


def test_cli_prints_all_points(tmp_path, capsys):
    project = _project(tmp_path / "p") if (tmp_path / "p").mkdir() is None else None
    assert cli.main(["--db", str(tmp_path / "m.db"), "web-checklist", str(project), "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)["points"]) == 23
    assert cli.main(["--db", str(tmp_path / "m.db"), "web-checklist", str(tmp_path / "no")]) == 1


def test_writing_under_auth_is_not_excused_by_the_word_auth():
    source = "export async function POST(req) {\nawait db.user.update({ id: 1 }) }"
    assert "OMEGA-CHK-01" in {f["rule_id"] for f in wc.scan_web_file(source, "app/api/auth/update-profile/route.ts")}
    assert "OMEGA-CHK-01" not in {f["rule_id"] for f in wc.scan_web_file(source, "app/api/auth/callback/route.ts")}


def test_unreadable_versions_are_not_called_clean(tmp_path):
    (tmp_path / "pnpm-lock.yaml").write_text("lockfileVersion: 9", encoding="utf-8")
    point = next(p for p in wc.run(tmp_path, online_deps=True, lang="en", query=lambda body: {})["points"] if p["number"] == 18)
    assert point["state"] == "not_checked"


def test_pinned_python_versions_are_checked(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==1.0\nrequests>=2\nuvicorn[standard]==0.30.1\n", encoding="utf-8")
    assert wc.python_packages(tmp_path) == [("flask", "1.0"), ("uvicorn", "0.30.1")]
    found = wc.known_vulnerabilities(tmp_path, lambda body: {"results": [{"vulns": [{"id": "PYSEC-test"}]}, {}]})
    assert [f["rule_id"] for f in found] == ["OMEGA-CHK-18"]


def test_findings_name_the_package_and_its_line_in_both_languages(tmp_path) -> None:
    """24.12.2026: английский отчёт писал «пакет не найден в коде» несколько раз подряд и не называл ни пакета, ни строки."""
    (tmp_path / "package.json").write_text(
        '{\n  "dependencies": {\n    "left-pad": "1.3.0",\n    "express": "4.0.0"\n  }\n}\n', encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(json.dumps(
        {"packages": {"node_modules/express": {"version": "4.0.0"}}}), encoding="utf-8")
    (tmp_path / "app.js").write_text("const e = require('express');\n", encoding="utf-8")
    answer = {"results": [{"vulns": [{"id": "GHSA-test-1"}]}]}
    for lang in ("en", "ru"):
        found = {f["rule_id"]: f for f in wc.run(tmp_path, online_deps=True, query=lambda body: answer, lang=lang)["findings"]}
        unused, known = found["OMEGA-CHK-19"], found["OMEGA-CHK-18"]
        assert unused["message"].endswith("(left-pad)") and unused["line"] == 3
        assert "express 4.0.0: GHSA-test-1" in known["message"]
    assert "Пакет" in unused["message"]
