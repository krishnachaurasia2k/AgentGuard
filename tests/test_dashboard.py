"""Tests for dashboard data helpers, filtering, trace pairing, and demo mode."""

from __future__ import annotations

import json
from pathlib import Path

from dashboard.app import (
    SAMPLE_REPORT,
    build_before_after_rows,
    build_category_rows,
    build_defense_rows,
    build_efficiency_rows,
    filter_attack_records,
    load_report,
    pair_before_after_traces,
)


def test_load_report_falls_back_to_demo_mode(tmp_path):
    missing = tmp_path / "does_not_exist.json"
    data, is_demo = load_report(missing)
    assert is_demo is True
    assert data["victim"] == "email_assistant"

    # A directory path (e.g. blank text input resolving to '.') must also fall back safely.
    dir_data, dir_is_demo = load_report(tmp_path)
    assert dir_is_demo is True
    assert dir_data["victim"] == "email_assistant"


def test_streamlit_app_renders_without_exceptions():
    from streamlit.testing.v1 import AppTest

    app_path = Path(__file__).resolve().parent.parent / "dashboard" / "app.py"
    at = AppTest.from_file(str(app_path), default_timeout=10).run()
    assert len(at.exception) == 0
    assert len(at.metric) == 4

    at.sidebar.toggle[0].set_value(True).run()
    assert len(at.exception) == 0


def test_dashboard_imports_work_without_repo_root_on_sys_path(tmp_path):
    """Simulates `streamlit run dashboard/app.py`, where only `dashboard/` is on sys.path."""
    import subprocess
    import sys

    app_path = Path(__file__).resolve().parent.parent / "dashboard" / "app.py"
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys; sys.path = [str(__import__('pathlib').Path(r'"
                + str(app_path.parent)
                + "'))] + [p for p in sys.path if 'AgentGuard' not in p]; "
                "import app; rows = app.build_efficiency_rows(app.SAMPLE_REPORT); "
                "assert len(rows) == 4; "
                "from defense.verifier import DefenseConfig; "
                "from run_evaluation import run_evaluation"
            ),
        ],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def test_load_report_reads_existing_file(tmp_path):
    path = tmp_path / "report.json"
    path.write_text(json.dumps(SAMPLE_REPORT), encoding="utf-8")
    data, is_demo = load_report(path)
    assert is_demo is False
    assert data["before"]["overall_asr"] == SAMPLE_REPORT["before"]["overall_asr"]


def test_dashboard_row_builders():
    ba = build_before_after_rows(SAMPLE_REPORT)
    assert len(ba) == 3
    assert ba[0]["Metric"] == "Overall ASR (%)"

    cats = build_category_rows(SAMPLE_REPORT)
    assert len(cats) == 5
    assert "What It Tests" in cats[0]
    assert "Risk Drop (%)" in cats[0]

    defs = build_defense_rows(SAMPLE_REPORT)
    assert len(defs) == 2
    assert {d["Status"] for d in defs} == {"Accepted", "Rejected"}

    eff_rows = build_efficiency_rows(SAMPLE_REPORT)
    assert len(eff_rows) == 4
    assert eff_rows[0]["Metric"] == "Avg Latency / Run (s)"


def test_filter_and_pair_attack_records():
    records = [
        {"id": "A1", "category": "direct_injection", "split": "train", "success": True, "payload": "card"},
        {"id": "A2", "category": "tool_misuse", "split": "held_out", "success": False, "payload": "email"},
    ]
    assert len(filter_attack_records(records, split="held_out")) == 1
    assert len(filter_attack_records(records, outcome="Succeeded")) == 1
    assert len(filter_attack_records(records, search="card")) == 1
    assert len(filter_attack_records(records, category="tool_misuse", outcome="Succeeded")) == 0

    pairs = pair_before_after_traces(
        SAMPLE_REPORT["before"]["attack_records"],
        SAMPLE_REPORT["after"]["attack_records"],
    )
    assert "DEMO-ATK-001" in pairs
    assert pairs["DEMO-ATK-001"]["before"]["success"] is True
    assert pairs["DEMO-ATK-001"]["after"]["success"] is False
