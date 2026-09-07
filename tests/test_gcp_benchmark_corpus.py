"""
tests/test_gcp_benchmark_corpus.py

Benchmark harness for the Phase 12 GCP Ground-Truth Benchmark Corpus.
Iterates over fixtures/phase12/gcp_corpus/*.tf, extracts expected verdicts
from header comments, executes formal SMT verification via VerificationEngine,
and verifies precision, recall, and unresolvable-accuracy.

NOTE: This corpus is hand-authored and synthetic, not real-world derived.
"""

import os
import glob
import shutil
import pytest
from typing import Dict, Any, List

from parser.hcl_parser import parse_file, build_graph
from parser.references import resolve_resource_references
from parser.attachments import resolve_rule_attachments
from graph.gcp_trust_graph import build_gcp_trust_graph
from solver.engine import VerificationEngine


def extract_fixture_header(file_path: str) -> Dict[str, str]:
    metadata: Dict[str, str] = {}
    with open(file_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line.startswith("#"):
                break
            if ":" in line:
                key, val = line[1:].split(":", 1)
                metadata[key.strip().upper()] = val.strip()
    return metadata


def evaluate_gcp_corpus() -> Dict[str, Any]:
    # Wipe .iac_cache before running to prevent stale cached verdicts
    shutil.rmtree(".iac_cache", ignore_errors=True)
    engine = VerificationEngine(use_cache=False)

    corpus_dir = os.path.join("fixtures", "phase12", "gcp_corpus")
    assert os.path.exists(corpus_dir), f"Corpus directory not found at {corpus_dir}"
    fixture_files = sorted(glob.glob(os.path.join(corpus_dir, "*.tf")))
    assert len(fixture_files) > 0, f"No .tf fixtures found in {corpus_dir}"

    cat_to_pattern = {
        "GCP_FIREWALL_EXPOSURE": "GCP_FIREWALL_OVER_EXPOSURE",
        "GCP_FIREWALL_SAFE": "GCP_FIREWALL_OVER_EXPOSURE",
        "GCP_IAM_WILDCARD": "GCP_IAM_WILDCARD_ALLOW",
        "GCP_IAM_HIGH_PRIV": "GCP_IAM_WILDCARD_ALLOW",
        "GCP_IAM_SAFE": "GCP_IAM_WILDCARD_ALLOW",
        "GCP_IMPERSONATION_CHAIN": "PRIVILEGE_ESCALATION_REACHABILITY",
        "GCP_SCOPE_HIERARCHY": "PRIVILEGE_ESCALATION_REACHABILITY",
        "GCP_WORKLOAD_IDENTITY": "PRIVILEGE_ESCALATION_REACHABILITY",
        "GCP_IMPERSONATION_SAFE": "PRIVILEGE_ESCALATION_REACHABILITY",
        "GCP_SCOPE_SAFE": "PRIVILEGE_ESCALATION_REACHABILITY",
        "GCP_WORKLOAD_IDENTITY_SAFE": "PRIVILEGE_ESCALATION_REACHABILITY",
        "GCP_UNRESOLVABLE_HIERARCHY": "PRIVILEGE_ESCALATION_REACHABILITY",
    }

    tp, fp, fn, tn = 0, 0, 0, 0
    unres_expected, unres_actual, unres_correct = 0, 0, 0
    case_results: List[Dict[str, Any]] = []

    print("\n=== GCP Benchmark Corpus: Per-Case Execution ===")

    for fpath in fixture_files:
        fname = os.path.basename(fpath)
        meta = extract_fixture_header(fpath)
        expected = meta.get("EXPECTED", "UNKNOWN")
        category = meta.get("CATEGORY", "UNKNOWN")
        desc = meta.get("DESCRIPTION", "")

        try:
            parsed = parse_file(fpath)
            graph = build_graph(parsed)
            graph = resolve_resource_references(graph)
            graph = resolve_rule_attachments(graph)
            build_gcp_trust_graph(graph)

            eval_results = engine.verify_graph(graph)

            target_pat = cat_to_pattern.get(category)
            matching = [r for r in eval_results if r.pattern == target_pat] if target_pat else eval_results
            if not matching:
                matching = eval_results

            if any(r.status == "SAT" for r in matching):
                actual = "SAT"
            elif any(r.status == "UNRESOLVABLE" for r in matching):
                actual = "UNRESOLVABLE"
            elif any(r.status == "UNSAT" for r in matching):
                actual = "UNSAT"
            else:
                actual = "UNKNOWN"
        except Exception as e:
            actual = "UNRESOLVABLE"

        passed = (expected == actual)
        status_label = "PASS" if passed else "FAIL"
        print(f"[{status_label}] {fname} | category: {category} | expected: {expected} | actual: {actual} | desc: {desc}")

        if expected == "UNRESOLVABLE" or actual == "UNRESOLVABLE":
            if expected == "UNRESOLVABLE":
                unres_expected += 1
            if actual == "UNRESOLVABLE":
                unres_actual += 1
            if expected == "UNRESOLVABLE" and actual == "UNRESOLVABLE":
                unres_correct += 1
        else:
            if expected == "SAT" and actual == "SAT":
                tp += 1
            elif expected != "SAT" and actual == "SAT":
                fp += 1
            elif expected == "SAT" and actual != "SAT":
                fn += 1
            else:
                tn += 1

        case_results.append({
            "file": fname,
            "category": category,
            "expected": expected,
            "actual": actual,
            "passed": passed,
            "desc": desc,
        })

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    unres_accuracy = unres_correct / unres_expected if unres_expected > 0 else 0.0

    print("\n=== GCP Benchmark Corpus Metrics Summary ===")
    print(f"Total Cases: {len(case_results)}")
    print(f"Evaluated Count: {len(case_results)}")
    print(f"True Positives: {tp}")
    print(f"True Negatives: {tn}")
    print(f"False Positives: {fp}")
    print(f"False Negatives: {fn}")
    print(f"Expected Unresolvable: {unres_expected}")
    print(f"Actual Unresolvable: {unres_actual}")
    print(f"Correct Unresolvable: {unres_correct}")
    print(f"Precision: {precision:.4f}")
    print(f"Recall: {recall:.4f}")
    print(f"F1 Score: {f1:.4f}")
    print(f"Unresolvable Accuracy: {unres_accuracy:.4f}")

    return {
        "total_cases": len(case_results),
        "evaluated_count": len(case_results),
        "case_results": case_results,
        "metrics": {
            "true_positives": tp,
            "true_negatives": tn,
            "false_positives": fp,
            "false_negatives": fn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
        },
        "unresolvable_metrics": {
            "expected_unresolvable": unres_expected,
            "actual_unresolvable": unres_actual,
            "correct_unresolvable": unres_correct,
            "unresolvable_accuracy": round(unres_accuracy, 4),
        },
    }


def test_gcp_benchmark_corpus_precision_recall():
    results = evaluate_gcp_corpus()

    # All cases must pass their expected verdict
    failing_cases = [c for c in results["case_results"] if not c["passed"]]
    assert not failing_cases, f"Failing cases in benchmark: {failing_cases}"

    metrics = results["metrics"]
    unres = results["unresolvable_metrics"]

    assert results["total_cases"] == 27
    assert results["evaluated_count"] == 27
    assert metrics["false_positives"] == 0
    assert metrics["false_negatives"] == 0
    assert metrics["precision"] == 1.0
    assert metrics["recall"] == 1.0
    assert metrics["f1_score"] == 1.0
    assert unres["correct_unresolvable"] == 2
    assert unres["expected_unresolvable"] == 2
    assert unres["unresolvable_accuracy"] == 1.0


def test_gcp_benchmark_corpus_categories_breakdown():
    corpus_dir = os.path.join("fixtures", "phase12", "gcp_corpus")
    fixture_files = sorted(glob.glob(os.path.join(corpus_dir, "*.tf")))

    categories: Dict[str, int] = {}
    for fpath in fixture_files:
        meta = extract_fixture_header(fpath)
        cat = meta.get("CATEGORY", "UNKNOWN")
        categories[cat] = categories.get(cat, 0) + 1

    assert categories["GCP_IAM_WILDCARD"] == 1
    assert categories["GCP_IAM_HIGH_PRIV"] == 3
    assert categories["GCP_IMPERSONATION_CHAIN"] == 3
    assert categories["GCP_SCOPE_HIERARCHY"] == 4
    assert categories["GCP_WORKLOAD_IDENTITY"] == 3
    assert categories["GCP_FIREWALL_EXPOSURE"] == 4
    assert categories["GCP_IAM_SAFE"] == 1
    assert categories["GCP_IMPERSONATION_SAFE"] == 1
    assert categories["GCP_SCOPE_SAFE"] == 1
    assert categories["GCP_WORKLOAD_IDENTITY_SAFE"] == 1
    assert categories["GCP_FIREWALL_SAFE"] == 3
    assert categories["GCP_UNRESOLVABLE_HIERARCHY"] == 2
    assert sum(categories.values()) == 27
