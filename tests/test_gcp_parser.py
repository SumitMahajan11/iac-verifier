import pytest
from parser.gcp_parser import extract_gcp_rule_sources
from parser.graph import GcpFirewallRule, GcpIamBinding

def test_extract_gcp_firewall_rule():
    attrs = {
        "name": "allow-ssh",
        "network": "default",
        "direction": "INGRESS",
        "priority": "1000",
        "allow": [
            {"protocol": "tcp", "ports": ["22"]}
        ],
        "source_ranges": ["0.0.0.0/0"]
    }
    rules = extract_gcp_rule_sources("google_compute_firewall", attrs)
    assert len(rules) == 1
    rule = rules[0]
    assert isinstance(rule, GcpFirewallRule)
    assert rule.name == "allow-ssh"
    assert rule.network == "default"
    assert rule.direction == "INGRESS"
    assert rule.priority == 1000
    assert rule.action == "allow"
    assert rule.source_ranges == ["0.0.0.0/0"]
    assert len(rule.allowed) == 1
    assert rule.allowed[0]["protocol"] == "tcp"
    assert rule.allowed[0]["ports"] == ["22"]

def test_extract_gcp_iam_binding():
    attrs = {
        "role": "roles/viewer",
        "members": ["user:test@example.com"],
        "project": "my-project"
    }
    rules = extract_gcp_rule_sources("google_project_iam_binding", attrs)
    assert len(rules) == 1
    rule = rules[0]
    assert isinstance(rule, GcpIamBinding)
    assert rule.role == "roles/viewer"
    assert rule.members == ["user:test@example.com"]
    assert rule.resource_id == "my-project"
    assert rule.resource_type == "project"

def test_extract_gcp_iam_member():
    attrs = {
        "role": "roles/viewer",
        "member": "user:test@example.com",
        "project": "my-project"
    }
    rules = extract_gcp_rule_sources("google_project_iam_member", attrs)
    assert len(rules) == 1
    rule = rules[0]
    assert isinstance(rule, GcpIamBinding)
    assert rule.role == "roles/viewer"
    assert rule.members == ["user:test@example.com"]
    assert rule.resource_id == "my-project"
    assert rule.resource_type == "project"

def test_extract_gcp_organization_iam_binding():
    attrs = {
        "role": "roles/owner",
        "members": ["domain:example.com"],
        "org_id": "123456789"
    }
    rules = extract_gcp_rule_sources("google_organization_iam_binding", attrs)
    assert len(rules) == 1
    rule = rules[0]
    assert isinstance(rule, GcpIamBinding)
    assert rule.role == "roles/owner"
    assert rule.members == ["domain:example.com"]
    assert rule.resource_id == "123456789"
    assert rule.resource_type == "organization"
