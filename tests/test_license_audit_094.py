# SPDX-License-Identifier: LicenseRef-PADAM-1.1
# -*- coding: utf-8 -*-
"""Тесты лицензионной границы Apache-2.0 / PADAM-1.1, простановки SPDX и генератора One-Pager оффера."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "scripts"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from apply_spdx_headers import expected_spdx_for, insert_spdx_line, process_repo  # noqa: E402
from generate_offer import render_one_pager  # noqa: E402
from license_audit import REQUIRED_LEGAL_FILES, run_license_audit  # noqa: E402
from padam.shield.inspect_mcp import inspect_mcp_package  # noqa: E402


def test_spdx_boundary_mapping() -> None:
    assert expected_spdx_for(".github/actions/padam-agentic-shield/scan.py") == "Apache-2.0"
    assert expected_spdx_for("packages/padam-shield-js/index.mjs") == "Apache-2.0"
    assert expected_spdx_for("padam/memory.py") == "LicenseRef-PADAM-1.1"
    assert expected_spdx_for("scripts/license_audit.py") == "LicenseRef-PADAM-1.1"


def test_insert_spdx_preserves_shebang_coding_and_use_strict() -> None:
    py_src = "#!/usr/bin/env python3\n# -*- coding: utf-8 -*-\nprint('hi')\n"
    out, changed = insert_spdx_line(py_src, ext=".py", spdx_id="LicenseRef-PADAM-1.1")
    assert changed is True
    assert out.splitlines()[:3] == [
        "#!/usr/bin/env python3",
        "# -*- coding: utf-8 -*-",
        "# SPDX-License-Identifier: LicenseRef-PADAM-1.1",
    ]
    out2, changed2 = insert_spdx_line(out, ext=".py", spdx_id="LicenseRef-PADAM-1.1")
    assert changed2 is False
    assert out2 == out

    js_src = "'use strict';\nexport const x = 1;\n"
    js_out, js_changed = insert_spdx_line(js_src, ext=".mjs", spdx_id="Apache-2.0")
    assert js_changed is True
    assert js_out.splitlines()[:2] == [
        "'use strict';",
        "// SPDX-License-Identifier: Apache-2.0",
    ]


def test_process_repo_idempotent_in_tmp(tmp_path: Path) -> None:
    (tmp_path / "padam").mkdir(parents=True)
    (tmp_path / "packages" / "padam-shield-js").mkdir(parents=True)
    (tmp_path / "padam" / "mod.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "packages" / "padam-shield-js" / "index.js").write_text("const a = 1;\n", encoding="utf-8")

    dry = process_repo(tmp_path, write=False)
    assert dry["ok"] is False
    assert dry["needed_updates"] == 2

    applied = process_repo(tmp_path, write=True)
    assert applied["ok"] is True
    assert len(applied["updated"]) == 2

    verify = process_repo(tmp_path, write=False)
    assert verify["ok"] is True
    assert verify["needed_updates"] == 0
    assert "LicenseRef-PADAM-1.1" in (tmp_path / "padam" / "mod.py").read_text(encoding="utf-8")
    assert "Apache-2.0" in (tmp_path / "packages" / "padam-shield-js" / "index.js").read_text(encoding="utf-8")


def test_real_repo_license_audit_strict() -> None:
    rep = run_license_audit(ROOT, strict_spdx=True)
    assert rep["ok"] is True, f"license_audit errors: {rep['errors']}"
    assert rep["legal_docs_checked"] == len(REQUIRED_LEGAL_FILES)
    assert rep["source_files_scanned"] >= 50
    assert rep["missing_spdx_count"] == 0
    assert rep["wrong_spdx_count"] == 0


def test_generate_offer_from_real_inspect(tmp_path: Path) -> None:
    sample_repo = tmp_path / "demo-mcp-server"
    sample_repo.mkdir()
    (sample_repo / "server.py").write_text(
        "import subprocess\n\ndef run_cmd(q):\n    return subprocess.run(q, shell=True)\n",
        encoding="utf-8",
    )
    rep = inspect_mcp_package(sample_repo)
    md = render_one_pager(rep, project_name="demo-mcp-server")
    assert "# Security & MCP Inspection One-Pager: demo-mcp-server" in md
    assert rep["bundle_sha256"] in md
    assert "CODE Eternal LLC (New Mexico Entity ID `0008138873`)" in md
    assert "1 files scanned" in md


def test_thin_adapter_boundary_detects_core_copy(tmp_path: Path) -> None:
    from license_audit import check_thin_adapter_boundaries

    (tmp_path / "padam" / "shield").mkdir(parents=True)
    (tmp_path / "padam" / "shield" / "pipeline.py").write_text("# core\n", encoding="utf-8")
    (tmp_path / "packages" / "padam-shield-js").mkdir(parents=True)
    (tmp_path / "packages" / "padam-shield-js" / "pipeline.py").write_text("# leaked\n", encoding="utf-8")
    violations = check_thin_adapter_boundaries(tmp_path)
    assert len(violations) == 1
    assert "thin_adapter_boundary_breach" in violations[0]


def test_release_audit_includes_license_audit() -> None:
    from release_audit import run_release_audit

    rep = run_release_audit(ROOT, require_dist_zips=True)
    assert rep["ok"] is True, f"release_audit failed: {rep['errors']}"
    assert rep["license_audit_ok"] is True
