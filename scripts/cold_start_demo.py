# SPDX-License-Identifier: LicenseRef-PADAM-1.2
"""CLI-стенд сквозного цикла автономии Phoenix (холодный старт, забвение и воскрешение)."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from padam.phoenix_autonomy.cold_start import run_chaos_drill, run_cold_start_cycle
from padam.phoenix_autonomy.life_capsule import ArweaveL3BundlePipeline
from padam.phoenix_autonomy.shamir_vss_mitosis import FeldmanVSS
from padam.pqc_mlkem import generate_xwing_keypair


def main(argv: list[str] | None = None) -> int:
    """Точка входа CLI-демонстрации сквозного восстановления капсулы жизни."""
    parser = argparse.ArgumentParser(description="Сквозная проверка PADAM Phoenix Autonomy")
    parser.add_argument("--work-dir", type=Path, default=None, help="Рабочий каталог стенда (по умолчанию временный)")
    parser.add_argument("--chaos", action="store_true", help="Выполнить учения Chaos Engineering")
    parser.add_argument("--export-bundle", type=Path, default=None, help="Путь сохранения JSON-бандла для l3-verify-web.html")
    parser.add_argument("--json", action="store_true", help="Вывести результат строго в JSON")
    args = parser.parse_args(argv)

    if args.work_dir is not None:
        report = run_cold_start_cycle(args.work_dir)
    else:
        with tempfile.TemporaryDirectory(prefix="phoenix_cold_start_") as tmp:
            report = run_cold_start_cycle(Path(tmp))

    if args.chaos:
        report["chaos_drill"] = run_chaos_drill()
        report["ok"] = bool(report["ok"] and report["chaos_drill"]["ok"])

    if args.export_bundle is not None:
        xw = generate_xwing_keypair()
        key = bytearray(32)
        key[0] = 0x11
        shards = FeldmanVSS.split_verifiable(bytes(key), threshold=2, total_shares=3, epoch=1)
        bundle = ArweaveL3BundlePipeline.build_l3_bundle(
            files={"report.json": json.dumps(report, ensure_ascii=False, sort_keys=True).encode("utf-8")},
            active_leaves=[f"sister:{report['anchor_sister_id']}", f"sha:{report['master_kek_snapshot_sha']}"],
            tombstone_hashes=[report["tombstone_hash"]],
            mlkem_public=bytes(xw["mlkem_public"]),
            x25519_public=bytes(xw["x25519_public"]),
            shard_passports=[s.to_passport_string() for s in shards],
        )
        args.export_bundle.parent.mkdir(parents=True, exist_ok=True)
        args.export_bundle.write_text(json.dumps(bundle, ensure_ascii=False, indent=2), encoding="utf-8")
        report["exported_bundle_path"] = str(args.export_bundle)
        report["exported_merkle_root"] = bundle["merkle_root"]

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("PADAM NOCTURNE · Сквозной цикл автономии Phoenix")
        print(f"Статус прогона: {'УСПЕХ' if report['ok'] else 'ОШИБКА'}")
        print(f"Якорь идентичности: {report['anchor_sister_id']}")
        print(f"Бэкенд X-Wing (ML-KEM-768 + X25519): {report['xwing_backend']}")
        print(
            f"Голографический MDS Коши: всего={report['erasure_total_fragments']}, "
            f"потеряно={report['erasure_lost_fragments']}, восстановлено из={report['erasure_surviving_fragments']}"
        )
        print(f"Tombstone забывания: {report['tombstone_hash']}")
        print(f"Забытая запись уничтожена: {not report['forgotten_still_present']}")
        print(f"Выжившие записи целостны: {report['all_surviving_intact']}")

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
