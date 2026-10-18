import io
import json
import os
import sys
from unittest.mock import patch
import pytest

from cli.main import run_verify
from parser import parse_iac_file
from solver.engine import VerificationEngine


def test_cli_not_modeled_reporting(tmp_path):
    """(Item 5a) Test that CLI prints 'Not modeled' listing resource types parsed but not verified."""
    tf_file = tmp_path / "mixed_resources.tf"
    tf_file.write_text("""
resource "google_compute_instance" "server" {
  name         = "web-server"
  machine_type = "n1-standard-1"
  zone         = "us-central1-a"
}

resource "google_storage_bucket" "data_bucket" {
  name     = "my-data-bucket"
  location = "US"
}

resource "google_compute_firewall" "allow_ssh" {
  name      = "allow-ssh"
  network   = "default"
  direction = "INGRESS"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
""", encoding="utf-8")

    # Text mode
    stdout_buf = io.StringIO()
    with patch("sys.stdout", stdout_buf):
        exit_code = run_verify(str(tf_file), json_output=False)
    text_out = stdout_buf.getvalue()
    assert "Not modeled: google_compute_instance, google_storage_bucket" in text_out

    # JSON mode
    json_buf = io.StringIO()
    with patch("sys.stdout", json_buf):
        exit_code_json = run_verify(str(tf_file), json_output=True)
    json_data = json.loads(json_buf.getvalue())
    assert "not_modeled" in json_data
    assert json_data["not_modeled"] == ["google_compute_instance", "google_storage_bucket"]


def test_cli_not_modeled_none_when_all_modeled(tmp_path):
    """(Item 5a) Test that CLI prints 'Not modeled: none' when all resources are modeled."""
    tf_file = tmp_path / "modeled_only.tf"
    tf_file.write_text("""
resource "google_compute_firewall" "allow_web" {
  name      = "allow-web"
  network   = "default"
  direction = "INGRESS"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["80"]
  }
}
""", encoding="utf-8")

    stdout_buf = io.StringIO()
    with patch("sys.stdout", stdout_buf):
        run_verify(str(tf_file), json_output=False)
    text_out = stdout_buf.getvalue()
    assert "Not modeled: none" in text_out


def test_gcp_iam_public_exposure_allusers_sat(tmp_path):
    """(Item 5b) Test that GCP IAM binding with allUsers is SAT under GCP_IAM_PUBLIC_EXPOSURE for any role."""
    tf_file = tmp_path / "public_allusers.tf"
    tf_file.write_text("""
resource "google_project_iam_binding" "public_viewer" {
  project = "demo-project"
  role    = "roles/viewer"
  members = ["allUsers"]
}
""", encoding="utf-8")

    graph = parse_iac_file(str(tf_file))
    engine = VerificationEngine(use_cache=False)
    results = engine.verify_graph(graph)

    pub_results = [r for r in results if r.pattern == "GCP_IAM_PUBLIC_EXPOSURE"]
    assert len(pub_results) == 1
    res = pub_results[0]
    assert res.status == "SAT"
    assert res.pattern == "GCP_IAM_PUBLIC_EXPOSURE"
    assert res.witness["exposed_member"] == "allUsers"
    assert res.witness["smt_counterexample_role"] == "roles/viewer"


def test_gcp_iam_public_exposure_allauthenticatedusers_sat(tmp_path):
    """(Item 5b) Test that GCP IAM member with allAuthenticatedUsers is SAT under GCP_IAM_PUBLIC_EXPOSURE."""
    tf_file = tmp_path / "public_allauth.tf"
    tf_file.write_text("""
resource "google_storage_bucket_iam_member" "public_auth_read" {
  bucket = "company-assets"
  role   = "roles/storage.objectViewer"
  member = "allAuthenticatedUsers"
}
""", encoding="utf-8")

    graph = parse_iac_file(str(tf_file))
    engine = VerificationEngine(use_cache=False)
    results = engine.verify_graph(graph)

    pub_results = [r for r in results if r.pattern == "GCP_IAM_PUBLIC_EXPOSURE"]
    assert len(pub_results) == 1
    res = pub_results[0]
    assert res.status == "SAT"
    assert res.pattern == "GCP_IAM_PUBLIC_EXPOSURE"
    assert res.witness["exposed_member"] == "allAuthenticatedUsers"
    assert res.witness["smt_counterexample_role"] == "roles/storage.objectViewer"


def test_gcp_iam_unsat_message_admin_wildcard_only(tmp_path):
    """(Item 5c) Test that GCP IAM UNSAT message declares admin/wildcard roles checked only, not 'enforces least privilege'."""
    tf_file = tmp_path / "safe_iam.tf"
    tf_file.write_text("""
resource "google_project_iam_binding" "safe_viewer" {
  project = "demo-project"
  role    = "roles/viewer"
  members = ["user:auditor@example.com"]
}
""", encoding="utf-8")

    graph = parse_iac_file(str(tf_file))
    engine = VerificationEngine(use_cache=False)
    results = engine.verify_graph(graph)

    iam_results = [r for r in results if r.pattern == "GCP_IAM_WILDCARD_ALLOW"]
    assert len(iam_results) == 1
    res = iam_results[0]
    assert res.status == "UNSAT"
    assert "admin/wildcard roles checked only" in res.message
    assert "enforces least privilege" not in res.message.lower()


def test_aws_iam_witness_smt_model_value(tmp_path):
    """(Item 3d) Verifies that AWS IAM smt_counterexample_action witness comes from the Z3 solver model
    and is NOT the wildcard '*' silent fallback for a policy specifying a concrete action."""
    tf_file = tmp_path / "iam_policy.tf"
    tf_file.write_text("""
resource "aws_iam_policy" "scoped_action_policy" {
  name = "scoped_action_policy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "*"
      }
    ]
  })
}
""", encoding="utf-8")

    graph = parse_iac_file(str(tf_file))
    engine = VerificationEngine(use_cache=False)
    results = engine.verify_graph(graph)

    assert len(results) == 1
    res = results[0]
    assert res.status == "SAT"
    assert res.pattern == "IAM_WILDCARD_ALLOW"
    witness_action = res.witness.get("smt_counterexample_action")
    assert witness_action is not None
    assert witness_action != "*", "AWS IAM action witness fell back silently to '*'"
    assert witness_action == "s3:GetObject"


def test_gcp_iam_public_exposure_allusers_owner_pattern(tmp_path):
    """(Item 5) Test that a GCP IAM binding with both allUsers and roles/owner reports BOTH GCP_IAM_PUBLIC_EXPOSURE and GCP_IAM_WILDCARD_ALLOW."""
    tf_file = tmp_path / "public_owner.tf"
    tf_file.write_text("""
resource "google_project_iam_binding" "public_owner" {
  project = "demo-project"
  role    = "roles/owner"
  members = ["allUsers"]
}
""", encoding="utf-8")

    graph = parse_iac_file(str(tf_file))
    engine = VerificationEngine(use_cache=False)
    results = engine.verify_graph(graph)

    binding_results = [r for r in results if r.resource_address == "google_project_iam_binding.public_owner"]
    assert len(binding_results) == 2
    patterns = {r.pattern: r for r in binding_results}
    assert "GCP_IAM_PUBLIC_EXPOSURE" in patterns
    assert "GCP_IAM_WILDCARD_ALLOW" in patterns

    res_pub = patterns["GCP_IAM_PUBLIC_EXPOSURE"]
    assert res_pub.status == "SAT"
    assert "rule-based check" in res_pub.message
    assert res_pub.witness["exposed_member"] == "allUsers"
    assert res_pub.witness["smt_counterexample_role"] == "roles/owner"

    res_wild = patterns["GCP_IAM_WILDCARD_ALLOW"]
    assert res_wild.status == "SAT"
    assert res_wild.witness["smt_counterexample_role"] == "roles/owner"


def test_cache_miss_on_changed_version(tmp_path, monkeypatch):
    """(Item 5) Test that changing CACHE_VERSION produces a different cache key and causes a cache miss."""
    import solver.engine as engine_mod
    from solver.engine import compute_cache_key, VerificationCache

    tf_file = tmp_path / "cached_resource.tf"
    tf_file.write_text("""
resource "google_compute_firewall" "allow_ssh" {
  name      = "allow-ssh"
  network   = "default"
  direction = "INGRESS"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
""", encoding="utf-8")

    graph = parse_iac_file(str(tf_file))
    addr = "google_compute_firewall.allow_ssh"
    pattern = "GCP_FIREWALL_OVER_EXPOSURE"

    cache_dir = tmp_path / ".iac_cache"
    cache = VerificationCache(cache_dir=str(cache_dir))

    # Key under original version
    key_v1 = compute_cache_key(graph, addr, pattern, version="v1.0.0")
    key_v2 = compute_cache_key(graph, addr, pattern, version="v2.0.0")
    assert key_v1 != key_v2, "Cache keys must differ across code versions"

    # Engine run under version 1
    monkeypatch.setattr(engine_mod, "CACHE_VERSION", "v1.0.0")
    engine_v1 = VerificationEngine(use_cache=True)
    engine_v1.cache = cache
    res1 = engine_v1.verify_graph(graph)
    assert len(res1) == 1

    # Verify key_v1 is cached and key_v2 is a miss
    assert cache.get(key_v1) is not None
    assert cache.get(key_v2) is None, "Cache lookup on key_v2 must be a miss"

    # Engine run under version 2 causes a miss and re-verification
    monkeypatch.setattr(engine_mod, "CACHE_VERSION", "v2.0.0")
    engine_v2 = VerificationEngine(use_cache=True)
    engine_v2.cache = cache
    res2 = engine_v2.verify_graph(graph)
    assert len(res2) == 1
    assert cache.get(key_v2) is not None


def test_cache_key_different_on_source_hash(tmp_path):
    """(Item 3) Test that a different source hash produces a different cache key."""
    from solver.engine import compute_cache_key, SOURCE_CODE_HASH

    assert isinstance(SOURCE_CODE_HASH, str)
    assert len(SOURCE_CODE_HASH) == 64

    tf_file = tmp_path / "cached_resource.tf"
    tf_file.write_text("""
resource "google_compute_firewall" "allow_ssh" {
  name      = "allow-ssh"
  network   = "default"
  direction = "INGRESS"
  source_ranges = ["0.0.0.0/0"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
""", encoding="utf-8")

    graph = parse_iac_file(str(tf_file))
    addr = "google_compute_firewall.allow_ssh"
    pattern = "GCP_FIREWALL_OVER_EXPOSURE"

    key_orig = compute_cache_key(graph, addr, pattern)
    key_custom = compute_cache_key(graph, addr, pattern, source_hash="0" * 64)
    key_custom2 = compute_cache_key(graph, addr, pattern, source_hash="1" * 64)

    assert key_orig != key_custom, "Cache key must differ when source hash changes"
    assert key_custom != key_custom2, "Cache key must differ between distinct source hashes"


def test_source_code_hash_deterministic_and_valid():
    """(Item 4) Test that SOURCE_CODE_HASH is a 64-char hex string and deterministic across calls."""
    from solver.engine import SOURCE_CODE_HASH, _compute_source_code_hash

    assert isinstance(SOURCE_CODE_HASH, str)
    assert len(SOURCE_CODE_HASH) == 64
    assert all(c in "0123456789abcdef" for c in SOURCE_CODE_HASH)

    # Determinism check across two calls
    hash_second_call = _compute_source_code_hash()
    assert hash_second_call == SOURCE_CODE_HASH

