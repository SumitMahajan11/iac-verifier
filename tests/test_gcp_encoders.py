"""
tests/test_gcp_encoders.py

Full unit test suite for:
- GCP Firewall Z3 Encoder (encoder/gcp_firewall_encoder.py)
- GCP IAM Z3 Encoder (encoder/gcp_iam_encoder.py)

Follows the established AWS/Azure encoder test patterns:
- Safe cases (UNSAT)
- Unsafe cases (SAT)
- Edge cases with Unresolved inputs (fail-closed, defer to UNRESOLVABLE)
- Boundary CIDR and port cases
- Over-exposure detection (0.0.0.0/0 + sensitive ports)
- Wildcard role detection and trust_graph.unresolvable_roles consumption
"""

from __future__ import annotations

import ipaddress
import pytest
import z3

from encoder.gcp_firewall_encoder import (
    encode_gcp_firewall,
    encode_gcp_firewall_rule_symbolic,
    is_gcp_allowed_sensitive,
    parse_gcp_port_spec,
)
from encoder.gcp_iam_encoder import (
    encode_gcp_iam,
    is_dangerous_gcp_role,
    DANGEROUS_GCP_ROLES,
)
from encoder.sg_encoder import SENSITIVE_PORTS, PRIVATE_RANGES
from graph.trust_graph import TrustGraph
from parser.graph import (
    GcpFirewallRule,
    GcpIamBinding,
    Resource,
    ResourceGraph,
    ResourceReference,
    Unresolved,
)


# ===========================================================================
# Part 1: GCP Firewall Encoder Tests
# ===========================================================================

def test_parse_gcp_port_spec():
    """Validates GCP port specification parsing for integers, ranges, and comma-separated lists."""
    # Integer
    assert parse_gcp_port_spec(22) == [(22, 22)]
    # Single string
    assert parse_gcp_port_spec("80") == [(80, 80)]
    # Port range
    assert parse_gcp_port_spec("80-443") == [(80, 443)]
    # Comma-separated list with ranges
    assert parse_gcp_port_spec("22, 80, 443-445") == [(22, 22), (80, 80), (443, 445)]
    # With extra whitespace
    assert parse_gcp_port_spec("  3389 - 3389  ") == [(3389, 3389)]
    # Empty string
    assert parse_gcp_port_spec("") == []


def test_is_gcp_allowed_sensitive():
    """Validates detection of sensitive ports across GCP allowed rule blocks."""
    # Direct sensitive port 22 (SSH)
    assert is_gcp_allowed_sensitive({"protocol": "tcp", "ports": ["22"]}) is True
    # Range covering sensitive ports (20-25 covers 21, 22, 23)
    assert is_gcp_allowed_sensitive({"protocol": "tcp", "ports": ["20-25"]}) is True
    # Range not covering sensitive ports (80-443)
    assert is_gcp_allowed_sensitive({"protocol": "tcp", "ports": ["80-443"]}) is False
    # Specific non-sensitive port
    assert is_gcp_allowed_sensitive({"protocol": "tcp", "ports": ["8080"]}) is False
    # Broad port range covering 1433, 3306, 3389
    assert is_gcp_allowed_sensitive({"protocol": "tcp", "ports": ["1000-5000"]}) is True
    # Protocol "all" with no ports specified -> covers all ports
    assert is_gcp_allowed_sensitive({"protocol": "all"}) is True
    # Protocol "tcp" with empty ports list -> covers all ports
    assert is_gcp_allowed_sensitive({"protocol": "tcp", "ports": []}) is True
    # ICMP cannot carry TCP sensitive ports
    assert is_gcp_allowed_sensitive({"protocol": "icmp"}) is False
    # UDP DNS (port 53)
    assert is_gcp_allowed_sensitive({"protocol": "udp", "ports": ["53"]}) is False

    # Unresolved protocol or ports
    unres_proto = is_gcp_allowed_sensitive({"protocol": Unresolved(reason="dynamic")})
    assert isinstance(unres_proto, Unresolved)
    unres_ports = is_gcp_allowed_sensitive({"protocol": "tcp", "ports": Unresolved(reason="dynamic")})
    assert isinstance(unres_ports, Unresolved)


def test_gcp_firewall_public_ssh_over_exposure_sat():
    """Unsafe case: 0.0.0.0/0 exposed on port 22 produces SAT with a public counterexample IP."""
    rule = GcpFirewallRule(
        name="allow-public-ssh",
        direction="INGRESS",
        action="allow",
        source_ranges=["0.0.0.0/0"],
        allowed=[{"protocol": "tcp", "ports": ["22"]}],
    )
    solver = z3.Solver()
    res = encode_gcp_firewall(rule, solver=solver)
    assert not isinstance(res, Unresolved)
    src_ip_var, unsafe_formula = res

    check_res = solver.check()
    assert check_res == z3.sat

    # Verify model counterexample IP is not in RFC 1918 / loopback / link-local private ranges
    model = solver.model()
    ip_int = model[src_ip_var].as_long()
    ip_obj = ipaddress.IPv4Address(ip_int)
    for priv_cidr in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16"]:
        assert ip_obj not in ipaddress.IPv4Network(priv_cidr), f"IP {ip_obj} should not be in private range {priv_cidr}"


def test_gcp_firewall_default_source_ranges_sat():
    """Unsafe case: In GCP, omitting source_ranges for an ingress allow rule defaults to 0.0.0.0/0."""
    rule = GcpFirewallRule(
        name="allow-default-ssh",
        direction="INGRESS",
        action="allow",
        source_ranges=[],  # Empty source_ranges defaults to 0.0.0.0/0
        allowed=[{"protocol": "tcp", "ports": ["22"]}],
    )
    solver = z3.Solver()
    res = encode_gcp_firewall(rule, solver=solver)
    assert not isinstance(res, Unresolved)
    assert solver.check() == z3.sat


def test_gcp_firewall_private_cidrs_unsat():
    """Safe case: Rule restricted entirely to RFC 1918 internal subnets produces UNSAT."""
    rule = GcpFirewallRule(
        name="allow-internal-admin",
        direction="INGRESS",
        action="allow",
        source_ranges=["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
        allowed=[{"protocol": "tcp", "ports": ["22", "3389", "5432"]}],
    )
    solver = z3.Solver()
    res = encode_gcp_firewall(rule, solver=solver)
    assert not isinstance(res, Unresolved)
    assert solver.check() == z3.unsat


def test_gcp_firewall_non_sensitive_web_ports_unsat():
    """Safe case: 0.0.0.0/0 open to public web traffic (ports 80, 443) does not trigger sensitive exposure."""
    rule = GcpFirewallRule(
        name="allow-http-https",
        direction="INGRESS",
        action="allow",
        source_ranges=["0.0.0.0/0"],
        allowed=[{"protocol": "tcp", "ports": ["80", "443"]}],
    )
    solver = z3.Solver()
    res = encode_gcp_firewall(rule, solver=solver)
    assert not isinstance(res, Unresolved)
    assert solver.check() == z3.unsat


def test_gcp_firewall_boundary_ports():
    """Boundary testing for sensitive ports: exactly on vs adjacent to sensitive port thresholds."""
    # Port 21 (FTP sensitive) -> SAT
    rule_21 = GcpFirewallRule(
        name="ftp",
        direction="INGRESS",
        action="allow",
        source_ranges=["0.0.0.0/0"],
        allowed=[{"protocol": "tcp", "ports": ["21"]}],
    )
    s1 = z3.Solver()
    encode_gcp_firewall(rule_21, solver=s1)
    assert s1.check() == z3.sat

    # Port 20 (FTP data, not in sensitive list) -> UNSAT
    rule_20 = GcpFirewallRule(
        name="ftp-data",
        direction="INGRESS",
        action="allow",
        source_ranges=["0.0.0.0/0"],
        allowed=[{"protocol": "tcp", "ports": ["20"]}],
    )
    s2 = z3.Solver()
    encode_gcp_firewall(rule_20, solver=s2)
    assert s2.check() == z3.unsat

    # Port 3389 (RDP sensitive) -> SAT
    rule_3389 = GcpFirewallRule(
        name="rdp",
        direction="INGRESS",
        action="allow",
        source_ranges=["0.0.0.0/0"],
        allowed=[{"protocol": "tcp", "ports": ["3389"]}],
    )
    s3 = z3.Solver()
    encode_gcp_firewall(rule_3389, solver=s3)
    assert s3.check() == z3.sat

    # Port 3388 (one below RDP) -> UNSAT
    rule_3388 = GcpFirewallRule(
        name="not-rdp",
        direction="INGRESS",
        action="allow",
        source_ranges=["0.0.0.0/0"],
        allowed=[{"protocol": "tcp", "ports": ["3388"]}],
    )
    s4 = z3.Solver()
    encode_gcp_firewall(rule_3388, solver=s4)
    assert s4.check() == z3.unsat


def test_gcp_firewall_boundary_cidrs():
    """Boundary testing for CIDRs: private boundaries (/32 inside RFC 1918) vs public single IPs."""
    # 10.255.255.255/32 is inside 10.0.0.0/8 -> UNSAT
    rule_private_edge = GcpFirewallRule(
        name="private-edge",
        direction="INGRESS",
        action="allow",
        source_ranges=["10.255.255.255/32"],
        allowed=[{"protocol": "tcp", "ports": ["22"]}],
    )
    s1 = z3.Solver()
    encode_gcp_firewall(rule_private_edge, solver=s1)
    assert s1.check() == z3.unsat

    # 11.0.0.0/32 is outside 10.0.0.0/8 (public) -> SAT
    rule_public_single = GcpFirewallRule(
        name="public-single",
        direction="INGRESS",
        action="allow",
        source_ranges=["11.0.0.0/32"],
        allowed=[{"protocol": "tcp", "ports": ["22"]}],
    )
    s2 = z3.Solver()
    encode_gcp_firewall(rule_public_single, solver=s2)
    assert s2.check() == z3.sat


def test_gcp_firewall_deny_rule_safe():
    """Safe case: Explicit deny rule on sensitive ports does not create ingress exposure."""
    rule_deny = GcpFirewallRule(
        name="deny-ssh",
        direction="INGRESS",
        action="deny",
        source_ranges=["0.0.0.0/0"],
        denied=[{"protocol": "tcp", "ports": ["22"]}],
    )
    solver = z3.Solver()
    res = encode_gcp_firewall(rule_deny, solver=solver)
    assert not isinstance(res, Unresolved)
    assert solver.check() == z3.unsat


def test_gcp_firewall_egress_rule_safe():
    """Safe case: Egress rules do not create ingress over-exposure."""
    rule_egress = GcpFirewallRule(
        name="egress-ssh",
        direction="EGRESS",
        action="allow",
        destination_ranges=["0.0.0.0/0"],
        allowed=[{"protocol": "tcp", "ports": ["22"]}],
    )
    solver = z3.Solver()
    res = encode_gcp_firewall(rule_egress, solver=solver)
    assert not isinstance(res, Unresolved)
    assert solver.check() == z3.unsat


def test_gcp_firewall_source_tags_constrained_safe():
    """Safe case: Ingress rule without source_ranges but with source_tags is constrained to internal tags."""
    rule_tagged = GcpFirewallRule(
        name="allow-tagged-ssh",
        direction="INGRESS",
        action="allow",
        source_ranges=[],
        source_tags=["bastion-host"],
        allowed=[{"protocol": "tcp", "ports": ["22"]}],
    )
    solver = z3.Solver()
    res = encode_gcp_firewall(rule_tagged, solver=solver)
    assert not isinstance(res, Unresolved)
    assert solver.check() == z3.unsat


def test_gcp_firewall_unresolved_inputs_fail_closed():
    """Edge case: Unresolved CIDR or port expressions fail closed and return Unresolved."""
    # 1. Unresolved source_ranges
    rule_unres_cidr = GcpFirewallRule(
        name="dyn-cidr",
        direction="INGRESS",
        action="allow",
        source_ranges=[Unresolved(reason="Dynamic remote CIDR", expression="var.remote_cidr")],
        allowed=[{"protocol": "tcp", "ports": ["22"]}],
    )
    s1 = z3.Solver()
    res1 = encode_gcp_firewall(rule_unres_cidr, solver=s1)
    assert isinstance(res1, Unresolved)
    assert "Dynamic remote CIDR" in res1.reason
    assert len(s1.assertions()) == 0  # No silent False/safe constraint added

    # 2. Unresolved ports
    rule_unres_port = GcpFirewallRule(
        name="dyn-port",
        direction="INGRESS",
        action="allow",
        source_ranges=["0.0.0.0/0"],
        allowed=[{"protocol": "tcp", "ports": [Unresolved(reason="Dynamic port from module")]}],
    )
    s2 = z3.Solver()
    res2 = encode_gcp_firewall(rule_unres_port, solver=s2)
    assert isinstance(res2, Unresolved)
    assert "Dynamic port from module" in res2.reason
    assert len(s2.assertions()) == 0


def test_gcp_firewall_resource_graph_encoding():
    """Validates encode_gcp_firewall on a ResourceGraph containing multiple firewall resources."""
    rg = ResourceGraph(
        resources={
            "google_compute_firewall.safe_web": Resource(
                address="google_compute_firewall.safe_web",
                type="google_compute_firewall",
                attributes={
                    "name": "web",
                    "direction": "INGRESS",
                    "source_ranges": ["0.0.0.0/0"],
                    "allowed": [{"protocol": "tcp", "ports": ["80", "443"]}],
                },
            ),
            "google_compute_firewall.unsafe_ssh": Resource(
                address="google_compute_firewall.unsafe_ssh",
                type="google_compute_firewall",
                attributes={
                    "name": "ssh",
                    "direction": "INGRESS",
                    "source_ranges": ["0.0.0.0/0"],
                    "allowed": [{"protocol": "tcp", "ports": ["22"]}],
                },
            ),
        }
    )

    solver = z3.Solver()
    res = encode_gcp_firewall(rg, solver=solver)
    assert not isinstance(res, Unresolved)
    assert solver.check() == z3.sat


# ===========================================================================
# Part 2: GCP IAM Encoder Tests
# ===========================================================================

def test_is_dangerous_gcp_role():
    """Validates classification of dangerous / control / high-privilege roles."""
    # Built-in control roles
    assert is_dangerous_gcp_role("roles/owner") is True
    assert is_dangerous_gcp_role("roles/editor") is True
    assert is_dangerous_gcp_role("roles/iam.securityAdmin") is True  # case-insensitive
    assert is_dangerous_gcp_role("roles/iam.serviceAccountUser") is True
    assert is_dangerous_gcp_role("roles/iam.serviceAccountTokenCreator") is True
    assert is_dangerous_gcp_role("roles/iam.workloadIdentityUser") is True

    # Wildcards
    assert is_dangerous_gcp_role("*") is True
    assert is_dangerous_gcp_role("roles/*") is True
    assert is_dangerous_gcp_role("roles/iam.*") is True

    # Safe roles
    assert is_dangerous_gcp_role("roles/viewer") is False
    assert is_dangerous_gcp_role("roles/compute.viewer") is False
    assert is_dangerous_gcp_role("roles/storage.objectViewer") is False

    # Extra target roles
    assert is_dangerous_gcp_role("roles/custom.escalate", extra_dangerous={"roles/custom.escalate"}) is True
    assert is_dangerous_gcp_role("roles/custom.escalate", extra_dangerous={"roles/other"}) is False


def test_gcp_iam_wildcard_roles_sat():
    """Unsafe case: Granting full wildcard ('*') or roles/owner produces SAT."""
    # 1. Full wildcard role "*"
    res_wildcard = Resource(
        address="google_project_iam_binding.star",
        type="google_project_iam_binding",
        attributes={"role": "*", "project": "proj-1"},
        rule_sources=[
            GcpIamBinding(
                role="*",
                members=["user:admin@example.com"],
                resource_id="proj-1",
                resource_type="project",
            )
        ],
    )
    s1 = z3.Solver()
    res1 = encode_gcp_iam(res_wildcard, solver=s1)
    assert not isinstance(res1, Unresolved)
    assert s1.check() == z3.sat

    # 2. Built-in roles/owner
    res_owner = Resource(
        address="google_project_iam_binding.owner",
        type="google_project_iam_binding",
        attributes={"role": "roles/owner", "project": "proj-1"},
        rule_sources=[
            GcpIamBinding(
                role="roles/owner",
                members=["serviceAccount:ci@proj-1.iam.gserviceaccount.com"],
                resource_id="proj-1",
                resource_type="project",
            )
        ],
    )
    s2 = z3.Solver()
    res2 = encode_gcp_iam(res_owner, solver=s2)
    assert not isinstance(res2, Unresolved)
    assert s2.check() == z3.sat


def test_gcp_iam_impersonation_roles_sat():
    """Unsafe case: Granting service account impersonation roles produces SAT."""
    res_impersonate = Resource(
        address="google_service_account_iam_binding.token_creator",
        type="google_service_account_iam_binding",
        attributes={
            "role": "roles/iam.serviceAccountTokenCreator",
            "service_account_id": "projects/proj-1/serviceAccounts/admin@proj-1.iam.gserviceaccount.com",
        },
        rule_sources=[
            GcpIamBinding(
                role="roles/iam.serviceAccountTokenCreator",
                members=["user:dev@example.com"],
                resource_id="admin@proj-1.iam.gserviceaccount.com",
                resource_type="service_account",
            )
        ],
    )
    solver = z3.Solver()
    res = encode_gcp_iam(res_impersonate, solver=solver)
    assert not isinstance(res, Unresolved)
    assert solver.check() == z3.sat

    role_var, _ = res
    model = solver.model()
    solved_role = str(model[role_var]).strip('"')
    assert solved_role == "roles/iam.serviceaccounttokencreator"


def test_gcp_iam_least_privilege_viewer_unsat():
    """Safe case: Granting roles/viewer or read-only roles produces UNSAT."""
    res_viewer = Resource(
        address="google_project_iam_binding.viewer",
        type="google_project_iam_binding",
        attributes={"role": "roles/viewer", "project": "proj-1"},
        rule_sources=[
            GcpIamBinding(
                role="roles/viewer",
                members=["user:auditor@example.com"],
                resource_id="proj-1",
                resource_type="project",
            )
        ],
    )
    solver = z3.Solver()
    res = encode_gcp_iam(res_viewer, solver=solver)
    assert not isinstance(res, Unresolved)
    assert solver.check() == z3.unsat


def test_gcp_iam_custom_target_roles():
    """Validates custom target roles configured via gcp_target_roles parameter."""
    res_custom = Resource(
        address="google_project_iam_binding.custom",
        type="google_project_iam_binding",
        attributes={"role": "roles/custom.secops", "project": "proj-1"},
        rule_sources=[
            GcpIamBinding(
                role="roles/custom.secops",
                members=["user:secops@example.com"],
                resource_id="proj-1",
            )
        ],
    )

    # Without target role configuration -> UNSAT (treated as non-dangerous)
    s1 = z3.Solver()
    encode_gcp_iam(res_custom, solver=s1)
    assert s1.check() == z3.unsat

    # With target role configured -> SAT
    s2 = z3.Solver()
    encode_gcp_iam(res_custom, solver=s2, gcp_target_roles={"roles/custom.secops"})
    assert s2.check() == z3.sat


def test_gcp_iam_unresolved_inputs_fail_closed():
    """Edge case: Unresolved role, member, or resource_id fails closed returning Unresolved."""
    # 1. Unresolved role
    res_unres_role = Resource(
        address="google_project_iam_binding.dyn_role",
        type="google_project_iam_binding",
        attributes={"role": Unresolved(reason="Role from data source")},
        rule_sources=[GcpIamBinding(role=Unresolved(reason="Role from data source"))],
    )
    s1 = z3.Solver()
    res1 = encode_gcp_iam(res_unres_role, solver=s1)
    assert isinstance(res1, Unresolved)
    assert "Role from data source" in res1.reason
    assert len(s1.assertions()) == 0

    # 2. Unresolved member
    res_unres_member = Resource(
        address="google_project_iam_binding.dyn_member",
        type="google_project_iam_binding",
        attributes={"role": "roles/viewer"},
        rule_sources=[
            GcpIamBinding(
                role="roles/viewer",
                members=[Unresolved(reason="Dynamic user member")],
            )
        ],
    )
    s2 = z3.Solver()
    res2 = encode_gcp_iam(res_unres_member, solver=s2)
    assert isinstance(res2, Unresolved)
    assert "Dynamic user member" in res2.reason
    assert len(s2.assertions()) == 0

    # 3. Unresolved resource_id
    res_unres_target = Resource(
        address="google_project_iam_binding.dyn_proj",
        type="google_project_iam_binding",
        attributes={"role": "roles/viewer"},
        rule_sources=[
            GcpIamBinding(
                role="roles/viewer",
                resource_id=Unresolved(reason="Dynamic project resource id"),
            )
        ],
    )
    s3 = z3.Solver()
    res3 = encode_gcp_iam(res_unres_target, solver=s3)
    assert isinstance(res3, Unresolved)
    assert "Dynamic project resource id" in res3.reason
    assert len(s3.assertions()) == 0


def test_gcp_iam_consumes_trust_graph_unresolvable_roles_fails_closed():
    """
    Critical requirement: Must consume trust_graph.unresolvable_roles.
    When an unresolvable binding or hierarchy exists in the graph, encode_gcp_iam()
    MUST defer to UNRESOLVABLE instead of silently encoding False/safe constraint.
    """
    # Graph containing a binding with roles/viewer (normally safe / UNSAT)
    # BUT the project declares no org_id or folder_id, causing unresolvable_roles gating
    rg = ResourceGraph(
        resources={
            "google_project.orphan_proj": Resource(
                address="google_project.orphan_proj",
                type="google_project",
                attributes={"project_id": "orphan-proj-99"},  # Missing org_id and folder_id
            ),
            "google_service_account.worker_sa": Resource(
                address="google_service_account.worker_sa",
                type="google_service_account",
                attributes={
                    "account_id": "worker",
                    "email": "worker@orphan-proj-99.iam.gserviceaccount.com",
                    "project": "orphan-proj-99",
                },
            ),
            "google_service_account.admin_sa": Resource(
                address="google_service_account.admin_sa",
                type="google_service_account",
                attributes={
                    "account_id": "admin",
                    "email": "admin@orphan-proj-99.iam.gserviceaccount.com",
                    "project": "orphan-proj-99",
                },
            ),
            # Binding on an organization with control role (evaluates org -> project hierarchy subsumption)
            "google_organization_iam_binding.org_user": Resource(
                address="google_organization_iam_binding.org_user",
                type="google_organization_iam_binding",
                attributes={
                    "org_id": "organizations/11111111",
                    "role": "roles/iam.serviceAccountTokenCreator",
                    "members": ["user:contractor@example.com"],
                },
                rule_sources=[
                    GcpIamBinding(
                        role="roles/iam.serviceAccountTokenCreator",
                        members=["user:contractor@example.com"],
                        resource_id="organizations/11111111",
                        resource_type="organization",
                    )
                ],
            ),
        }
    )

    solver = z3.Solver()
    # When evaluated on the graph, encode_gcp_iam builds the trust graph and consumes unresolvable_roles
    res = encode_gcp_iam(rg, solver=solver)

    # Must defer to Unresolved (fail-closed)
    assert isinstance(res, Unresolved), f"Expected Unresolved due to orphan project hierarchy, got {res}"
    assert "unresolvable" in res.reason.lower()
    # Crucial: solver must NOT contain a silently-passing False/safe assertion
    assert len(solver.assertions()) == 0


def test_unresolved_binding_produces_unresolvable_not_silent_sat_or_unsat():
    """
    Verifies that feeding an Unresolved binding into encode_gcp_iam directly produces
    an Unresolved outcome, not a silently-passing SAT or UNSAT result.
    """
    unresolved_binding = GcpIamBinding(
        role=Unresolved(reason="Policy expression could not be evaluated statically", expression="jsondecode(data)"),
        members=["user:test@example.com"],
    )

    solver = z3.Solver()
    result = encode_gcp_iam(unresolved_binding, solver=solver)

    # Must be Unresolved object, NOT a tuple (var, formula)
    assert isinstance(result, Unresolved)
    assert result.reason == "Policy expression could not be evaluated statically"
    assert result.expression == "jsondecode(data)"

    # Solver must have zero assertions added
    assert len(solver.assertions()) == 0


def test_unresolved_firewall_rule_produces_unresolvable_not_silent_sat_or_unsat():
    """
    Verifies that feeding an Unresolved firewall rule into encode_gcp_firewall directly produces
    an Unresolved outcome, not a silently-passing SAT or UNSAT result.
    """
    unresolved_rule = GcpFirewallRule(
        name="dynamic-firewall",
        direction="INGRESS",
        action="allow",
        source_ranges=[
            Unresolved(
                reason="Dynamic remote CIDR from VPC state",
                expression="data.terraform_remote_state.vpc.outputs.mgmt_cidr",
            )
        ],
        allowed=[{"protocol": "tcp", "ports": ["22"]}],
    )

    solver = z3.Solver()
    result = encode_gcp_firewall(unresolved_rule, solver=solver)

    # Must be Unresolved object, NOT a tuple (var, formula)
    assert isinstance(result, Unresolved)
    assert result.reason == "Dynamic remote CIDR from VPC state"
    assert result.expression == "data.terraform_remote_state.vpc.outputs.mgmt_cidr"

    # Solver must have zero assertions added
    assert len(solver.assertions()) == 0



def test_gcp_firewall_case13_witness_smt_model_value():
    """
    Verifies that for case13 (whose source_ranges 203.0.113.0/24 excludes 0.0.0.0),
    the verification result's smt_counterexample_ip witness comes directly from the
    Z3 solver model satisfying assignment, lies strictly inside 203.0.113.0/24,
    and is NOT the 0.0.0.0 silent fallback.
    """
    import os
    from parser import parse_iac_file
    from solver.engine import VerificationEngine
    from encoder.sg_encoder import is_cidr_private

    file_path = os.path.join(os.path.dirname(__file__), "..", "fixtures", "phase12", "gcp_corpus", "case13_firewall_ingress_open_ssh.tf")
    graph = parse_iac_file(file_path)
    engine = VerificationEngine(use_cache=False)
    results = engine.verify_graph(graph)

    assert len(results) == 1
    res = results[0]
    assert res.status == "SAT"
    assert res.pattern == "GCP_FIREWALL_OVER_EXPOSURE"
    witness_ip = res.witness.get("smt_counterexample_ip")

    assert witness_ip is not None
    assert witness_ip != "0.0.0.0", "Witness fell back silently to 0.0.0.0 instead of solver model"

    ip_obj = ipaddress.IPv4Address(witness_ip)
    target_cidr = ipaddress.IPv4Network("203.0.113.0/24")
    assert ip_obj in target_cidr, f"Witness {witness_ip} is outside expected CIDR {target_cidr}"
    assert not is_cidr_private(f"{witness_ip}/32")

    # Verify that the witness IP actually satisfies the symbolic formula
    res_obj = list(graph.resources.values())[0]
    src_ip_var, formula = encode_gcp_firewall(res_obj)
    check_solver = z3.Solver()
    check_solver.add(formula)
    check_solver.add(src_ip_var == int(ip_obj))
    assert check_solver.check() == z3.sat

def test_gcp_iam_witness_smt_model_value(tmp_path):
    """Verifies that GCP IAM smt_counterexample_role witness comes from the Z3 solver model
    and is NOT the wildcard '*' silent fallback."""
    tf_file = tmp_path / "gcp_iam_role.tf"
    tf_file.write_text('''
resource "google_project_iam_binding" "owner_binding" {
  project = "my-project"
  role    = "roles/owner"
  members = ["user:auditor@example.com"]
}
''', encoding="utf-8")

    from parser import parse_iac_file
    from solver.engine import VerificationEngine

    graph = parse_iac_file(str(tf_file))
    engine = VerificationEngine(use_cache=False)
    results = engine.verify_graph(graph)

    iam_results = [r for r in results if r.pattern == "GCP_IAM_WILDCARD_ALLOW"]
    assert len(iam_results) == 1
    res = iam_results[0]
    assert res.status == "SAT"
    witness_role = res.witness.get("smt_counterexample_role")
    assert witness_role == "roles/owner", f"Expected roles/owner, got {witness_role}"

