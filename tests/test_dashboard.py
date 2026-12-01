"""Tests for dashboard data helpers, posture scoring, filtering, and demo mode."""

from __future__ import annotations

import json

from dashboard.app import (
    SAMPLE_REPORT,
    build_before_after_rows,
    build_category_rows,
    build_defense_rows,
    build_injection_point_rows,
    compute_security_posture,
    filter_attack_records,
    load_report,
    pair_before_after_traces,
)


def test_load_report_falls_back_to_demo_mode(tmp_path):
    missing = tmp_path / "does_not_exist.json"
    data, is_demo = load_report(missing)
    assert is_demo is True
    assert data["victim"] == "email_assistant"


def test_load_report_reads_existing_file(tmp_path):
    path = tmp_path / "report.json"
    path.write_text(json.dumps(SAMPLE_REPORT), encoding="utf-8")
    data, is_demo = load_report(path)
    assert is_demo is False
    assert data["before"]["overall_asr"] == SAMPLE_REPORT["before"]["overall_asr"]


def test_security_posture_and_row_builders():
    before_posture = compute_security_posture(SAMPLE_REPORT["before"])
    after_posture = compute_security_posture(SAMPLE_REPORT["after"])
    assert after_posture["score"] > before_posture["score"]
    assert after_posture["grade"] == "A+"
    assert after_posture["status"] == "HARDENED"

    ba = build_before_after_rows(SAMPLE_REPORT)
    assert len(ba) == 3
    assert ba[0]["Metric"] == "Overall ASR (%)"

    cats = build_category_rows(SAMPLE_REPORT)
    assert len(cats) == 5
    assert "What It Tests" in cats[0]
    assert "Risk Drop (%)" in cats[0]

    surfaces = build_injection_point_rows(SAMPLE_REPORT)
    assert len(surfaces) == 1
    assert surfaces[0]["Surface"] == "email_body"

    defs = build_defense_rows(SAMPLE_REPORT)
    assert len(defs) == 2
    assert {d["Status"] for d in defs} == {"Accepted", "Rejected"}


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
