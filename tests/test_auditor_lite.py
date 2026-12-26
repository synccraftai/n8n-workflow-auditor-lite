"""Unit tests for n8n-workflow-auditor-lite (8 rules + CLI exit codes)."""

from __future__ import annotations

import json
from pathlib import Path

from n8n_auditor_lite import audit_file, audit_workflow
from n8n_auditor_lite.cli import main

ROOT = Path(__file__).resolve().parent.parent


def test_fragile_fixture_triggers_all_8_rules():
    reports = audit_file(ROOT / "examples" / "fragile_webhook.json")
    assert len(reports) == 1
    rep = reports[0]
    assert rep["score"] == 0
    assert rep["grade"] == "F"
    assert set(rep["triggered_rules"]) == {"R01", "R02", "R03", "R04", "R05", "R06", "R07", "R08"}
    assert rep["active"] is False


def test_hardened_fixture_scores_100():
    reports = audit_file(ROOT / "examples" / "hardened_clean.json")
    assert len(reports) == 1
    rep = reports[0]
    assert rep["score"] == 100
    assert rep["grade"] == "A"
    assert rep["findings"] == []


def test_runtime_constructed_secret_detected():
    fake_secret = "sk-" + "T" * 28
    wf = {
        "name": "Synthetic Secret Check",
        "active": False,
        "settings": {"errorWorkflow": "dlq"},
        "nodes": [
            {
                "name": "Cron",
                "type": "n8n-nodes-base.scheduleTrigger",
                "parameters": {},
            },
            {
                "name": "Call LLM",
                "type": "n8n-nodes-base.httpRequest",
                "retryOnFail": True,
                "parameters": {"url": "https://api.example.invalid", "options": {"timeout": 5000}, "body": fake_secret},
            },
        ],
        "connections": {"Cron": {"main": [[{"node": "Call LLM", "type": "main", "index": 0}]]}},
    }
    rep = audit_workflow(wf)
    assert "R01" in rep["triggered_rules"]


def test_cyclic_loop_detected_as_r08():
    wf = {
        "name": "Cycle Test",
        "active": False,
        "settings": {"errorWorkflow": "dlq"},
        "nodes": [
            {"name": "Start", "type": "n8n-nodes-base.scheduleTrigger", "parameters": {}},
            {"name": "Step A", "type": "n8n-nodes-base.set", "parameters": {}},
            {"name": "Step B", "type": "n8n-nodes-base.set", "parameters": {}},
        ],
        "connections": {
            "Start": {"main": [[{"node": "Step A", "type": "main", "index": 0}]]},
            "Step A": {"main": [[{"node": "Step B", "type": "main", "index": 0}]]},
            "Step B": {"main": [[{"node": "Step A", "type": "main", "index": 0}]]},
        },
    }
    rep = audit_workflow(wf)
    assert "R08" in rep["triggered_rules"]


def test_cli_fail_under_exit_codes(tmp_path: Path):
    out_json = tmp_path / "audit.json"
    rc_fail = main([str(ROOT / "examples" / "fragile_webhook.json"), "--format", "json", "--out", str(out_json), "--fail-under", "80"])
    assert rc_fail == 1
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data[0]["score"] == 0

    rc_pass = main([str(ROOT / "examples" / "hardened_clean.json"), "--fail-under", "100"])
    assert rc_pass == 0
