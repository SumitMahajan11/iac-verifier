"""
tests/test_cli_escalation.py

Integration tests verifying that CLI verify correctly detects privilege escalation reachability
across GCP impersonation chains (2-hop, 3-hop, safe) and AWS/Azure chains without omissions
or duplicated findings.
"""

import io
import json
import os
import sys
from unittest.mock import patch

from cli.main import run_verify, run_repair
from solver.engine import VerificationEngine
from parser import parse_iac_file


FIXTURES_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "fixtures"))


def test_cli_gcp_2hop_impersonation_chain_matches_engine():
    """Verify CLI verify on GCP 2-hop impersonation chain (case05) matches engine results."""
    target_file = os.path.join(FIXTURES_DIR, "phase12", "gcp_corpus", "case05_impersonation_2hop_chain.tf")
    assert os.path.exists(target_file)

    # Engine-level execution
    graph = parse_iac_file(target_file)
    engine = VerificationEngine(use_cache=False)
    engine_results = engine.verify_graph(graph)

    engine_esc = [r for r in engine_results if r.pattern == "PRIVILEGE_ESCALATION_REACHABILITY"]
    assert len(engine_esc) == 1
    assert engine_esc[0].status == "SAT"
    assert engine_esc[0].resource_address == "google_service_account.sa_target"

    # CLI text run
    stdout_buf = io.StringIO()
    with patch("sys.stdout", stdout_buf):
        exit_code = run_verify(target_file, json_output=False)
    assert exit_code == 1
    text_out = stdout_buf.getvalue()
    assert "[SAT] google_service_account.sa_target: Privilege escalation path found" in text_out

    # CLI json run
    json_buf = io.StringIO()
    with patch("sys.stdout", json_buf):
        exit_code_json = run_verify(target_file, json_output=True)
    assert exit_code_json == 1
    data = json.loads(json_buf.getvalue())
    cli_esc = [r for r in data["results"] if r.get("pattern") == "PRIVILEGE_ESCALATION_REACHABILITY"]
    assert len(cli_esc) == 1
    assert cli_esc[0]["status"] == "SAT"
    assert cli_esc[0]["resource_address"] == "google_service_account.sa_target"
    assert cli_esc[0]["witness"]["path_length"] == 2


def test_cli_gcp_3hop_impersonation_chain_matches_engine():
    """Verify CLI verify on GCP 3-hop impersonation chain (case06) matches engine results."""
    target_file = os.path.join(FIXTURES_DIR, "phase12", "gcp_corpus", "case06_impersonation_3hop_chain.tf")
    assert os.path.exists(target_file)

    # Engine-level execution
    graph = parse_iac_file(target_file)
    engine = VerificationEngine(use_cache=False)
    engine_results = engine.verify_graph(graph)

    engine_esc = [r for r in engine_results if r.pattern == "PRIVILEGE_ESCALATION_REACHABILITY"]
    assert len(engine_esc) == 1
    assert engine_esc[0].status == "SAT"
    assert engine_esc[0].resource_address == "google_service_account.sa_admin"

    # CLI text run
    stdout_buf = io.StringIO()
    with patch("sys.stdout", stdout_buf):
        exit_code = run_verify(target_file, json_output=False)
    assert exit_code == 1
    text_out = stdout_buf.getvalue()
    assert "[SAT] google_service_account.sa_admin: Privilege escalation path found" in text_out

    # CLI json run
    json_buf = io.StringIO()
    with patch("sys.stdout", json_buf):
        exit_code_json = run_verify(target_file, json_output=True)
    assert exit_code_json == 1
    data = json.loads(json_buf.getvalue())
    cli_esc = [r for r in data["results"] if r.get("pattern") == "PRIVILEGE_ESCALATION_REACHABILITY"]
    assert len(cli_esc) == 1
    assert cli_esc[0]["status"] == "SAT"
    assert cli_esc[0]["resource_address"] == "google_service_account.sa_admin"
    assert cli_esc[0]["witness"]["path_length"] == 3


def test_cli_gcp_safe_impersonation_matches_engine():
    """Verify CLI verify on GCP safe isolated accounts (case18) returns UNSAT proof matching engine."""
    target_file = os.path.join(FIXTURES_DIR, "phase12", "gcp_corpus", "case18_safe_impersonation_isolated_accounts.tf")
    assert os.path.exists(target_file)

    # Engine-level execution
    graph = parse_iac_file(target_file)
    engine = VerificationEngine(use_cache=False)
    engine_results = engine.verify_graph(graph)

    engine_esc = [r for r in engine_results if r.pattern == "PRIVILEGE_ESCALATION_REACHABILITY"]
    assert len(engine_esc) == 1
    assert engine_esc[0].status == "UNSAT"

    # CLI text run
    stdout_buf = io.StringIO()
    with patch("sys.stdout", stdout_buf):
        exit_code = run_verify(target_file, json_output=False)
    assert exit_code == 0
    text_out = stdout_buf.getvalue()
    assert "[UNSAT] graph: Privilege escalation complete proof of unreachability" in text_out

    # CLI json run
    json_buf = io.StringIO()
    with patch("sys.stdout", json_buf):
        exit_code_json = run_verify(target_file, json_output=True)
    assert exit_code_json == 0
    data = json.loads(json_buf.getvalue())
    cli_esc = [r for r in data["results"] if r.get("pattern") == "PRIVILEGE_ESCALATION_REACHABILITY"]
    assert len(cli_esc) == 1
    assert cli_esc[0]["status"] == "UNSAT"


def test_cli_repair_privilege_escalation_gap_fixture():
    """Verify CLI repair on checkov-tfsec-gap main.tf successfully remediates privilege escalation path."""
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    target_file = os.path.join(repo_root, "examples", "checkov-tfsec-gap", "main.tf")
    assert os.path.exists(target_file)

    # 1. Test using legacy alias pattern PRIVILEGE_ESCALATION_PATH
    json_buf = io.StringIO()
    with patch("sys.stdout", json_buf):
        exit_code = run_repair(target_file, "aws_iam_role.jump_role", "PRIVILEGE_ESCALATION_PATH", json_output=True)
    assert exit_code == 0
    raw1 = json_buf.getvalue()
    json_str1 = raw1[raw1.find("{") :]
    data = json.loads(json_str1)
    assert data["status"] == "REMEDIATED_MINIMAL"
    assert data["reverified_status"] == "UNSAT"
    assert len(data["deleted_rules"]) == 1
    assert data["deleted_rules"][0]["resource_address"] == "aws_iam_role.jump_role"

    # 2. Test using standard pattern PRIVILEGE_ESCALATION_REACHABILITY
    json_buf2 = io.StringIO()
    with patch("sys.stdout", json_buf2):
        exit_code2 = run_repair(target_file, "aws_iam_role.jump_role", "PRIVILEGE_ESCALATION_REACHABILITY", json_output=True)
    assert exit_code2 == 0
    raw2 = json_buf2.getvalue()
    json_str2 = raw2[raw2.find("{") :]
    data2 = json.loads(json_str2)
    assert data2["status"] == "REMEDIATED_MINIMAL"
    assert data2["reverified_status"] == "UNSAT"
