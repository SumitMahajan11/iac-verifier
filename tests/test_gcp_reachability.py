"""
tests/test_gcp_reachability.py

Comprehensive tests for GCP IAM Trust Graph wiring, scope hierarchy inheritance,
fail-closed gating for unresolvable expressions, and end-to-end Z3 SMT reachability checks.
"""

import pytest

from graph.gcp_trust_graph import build_gcp_trust_graph, is_scope_subsumed
from parser.graph import (
    GcpIamBinding,
    IamPolicyStatement,
    Resource,
    ResourceGraph,
    ResourceReference,
    Unresolved,
)
from solver.engine import VerificationEngine


# ---------------------------------------------------------------------------
# Scope Inheritance Tests (is_scope_subsumed)
# ---------------------------------------------------------------------------

def test_is_scope_subsumed_org_to_project_inheritance():
    """
    Proves that organization-level scope subsumes child projects and resources
    by walking the declared hierarchy in the resource graph.
    """
    rg = ResourceGraph(
        resources={
            "google_organization.org": Resource(
                address="google_organization.org",
                type="google_organization",
                attributes={"org_id": "123456789012"},
            ),
            "google_project.prod": Resource(
                address="google_project.prod",
                type="google_project",
                attributes={
                    "project_id": "prod-project-101",
                    "org_id": "123456789012",
                },
            ),
            "google_service_account.app_sa": Resource(
                address="google_service_account.app_sa",
                type="google_service_account",
                attributes={
                    "account_id": "app-sa",
                    "project": "prod-project-101",
                },
            ),
        }
    )

    # 1. Org scope directly subsumes the project
    assert is_scope_subsumed("organizations/123456789012", "projects/prod-project-101", rg) is True
    assert is_scope_subsumed("organizations/123456789012", "google_project.prod", rg) is True

    # 2. Org scope subsumes the service account inside the project
    assert is_scope_subsumed("organizations/123456789012", "google_service_account.app_sa", rg) is True

    # 3. Project scope subsumes the service account
    assert is_scope_subsumed("projects/prod-project-101", "google_service_account.app_sa", rg) is True

    # 4. Scope mismatch: different org does NOT subsume project or SA
    assert is_scope_subsumed("organizations/999999999999", "google_service_account.app_sa", rg) is False
    assert is_scope_subsumed("organizations/999999999999", "projects/prod-project-101", rg) is False


def test_is_scope_subsumed_multi_hop_folder_hierarchy():
    """
    Proves multi-hop hierarchy inheritance: Organization -> Top Folder -> Sub Folder -> Project -> Resource.
    """
    rg = ResourceGraph(
        resources={
            "google_folder.top": Resource(
                address="google_folder.top",
                type="google_folder",
                attributes={
                    "folder_id": "top_folder",
                    "parent": "organizations/123456789012",
                },
            ),
            "google_folder.sub": Resource(
                address="google_folder.sub",
                type="google_folder",
                attributes={
                    "folder_id": "sub_folder",
                    "parent": ResourceReference("google_folder.top", "id"),
                },
            ),
            "google_project.app_proj": Resource(
                address="google_project.app_proj",
                type="google_project",
                attributes={
                    "project_id": "app-proj",
                    "folder_id": ResourceReference("google_folder.sub", "id"),
                },
            ),
            "google_service_account.worker_sa": Resource(
                address="google_service_account.worker_sa",
                type="google_service_account",
                attributes={
                    "account_id": "worker",
                    "project": ResourceReference("google_project.app_proj", "project_id"),
                },
            ),
        }
    )

    # Org subsumes across 2 folder hops to SA
    assert is_scope_subsumed("organizations/123456789012", "google_service_account.worker_sa", rg) is True
    # Top folder subsumes SA
    assert is_scope_subsumed("folders/top_folder", "google_service_account.worker_sa", rg) is True
    # Sub folder subsumes SA
    assert is_scope_subsumed("folders/sub_folder", "google_service_account.worker_sa", rg) is True
    # Unrelated folder does not subsume
    assert is_scope_subsumed("folders/other_folder", "google_service_account.worker_sa", rg) is False


def test_is_scope_subsumed_unresolvable_fails_closed():
    """
    Proves that an unresolvable expression in the hierarchy (e.g., dynamic org_id or project)
    fails closed by returning an Unresolved instance rather than defaulting to True or False.
    """
    rg = ResourceGraph(
        resources={
            "google_project.dynamic_proj": Resource(
                address="google_project.dynamic_proj",
                type="google_project",
                attributes={
                    "project_id": "dynamic-proj",
                    "org_id": Unresolved(reason="Dynamic data source lookup", expression="data.google_organization.my_org.id"),
                },
            ),
            "google_service_account.sa_dynamic": Resource(
                address="google_service_account.sa_dynamic",
                type="google_service_account",
                attributes={
                    "account_id": "sa-dyn",
                    "project": "dynamic-proj",
                },
            ),
            "google_service_account.sa_unresolved_proj": Resource(
                address="google_service_account.sa_unresolved_proj",
                type="google_service_account",
                attributes={
                    "account_id": "sa-unresolved-proj",
                    "project": Unresolved(reason="Project computed at runtime", expression="var.project_name"),
                },
            ),
        }
    )

    # 1. Project has Unresolved org_id -> parent org check must return Unresolved (neither True nor False)
    res1 = is_scope_subsumed("organizations/123456789012", "google_service_account.sa_dynamic", rg)
    assert isinstance(res1, Unresolved), f"Expected Unresolved, got {type(res1)}: {res1}"
    assert res1 is not True and res1 is not False
    assert "Dynamic data source lookup" in res1.reason

    # 2. Resource has Unresolved project -> parent org check must return Unresolved
    res2 = is_scope_subsumed("organizations/123456789012", "google_service_account.sa_unresolved_proj", rg)
    assert isinstance(res2, Unresolved)
    assert res2 is not True and res2 is not False
    assert "Project computed at runtime" in res2.reason

    # 3. Direct Unresolved parent scope fails closed
    unres_scope = Unresolved(reason="Scope expression unresolvable")
    res3 = is_scope_subsumed(unres_scope, "google_service_account.sa_dynamic", rg)
    assert isinstance(res3, Unresolved)


# ---------------------------------------------------------------------------
# End-to-End GCP Privilege Escalation Solver Tests
# ---------------------------------------------------------------------------

def test_gcp_privilege_escalation_end_to_end_sat():
    """
    End-to-end SMT solver reachability test proving GCP privilege escalation
    is checked and solved via VerificationEngine.verify_privilege_escalation.
    
    Path:
      user:attacker@example.com (external entry point)
        --[roles/iam.serviceAccountTokenCreator]-->
      google_service_account.deployer_sa
        --[roles/iam.serviceAccountTokenCreator]-->
      google_service_account.admin_sa (target holding roles/owner)
    """
    rg = ResourceGraph(
        resources={
            "google_project.main": Resource(
                address="google_project.main",
                type="google_project",
                attributes={"project_id": "main-project-99"},
            ),
            "google_service_account.deployer_sa": Resource(
                address="google_service_account.deployer_sa",
                type="google_service_account",
                attributes={
                    "account_id": "deployer",
                    "email": "deployer@main-project-99.iam.gserviceaccount.com",
                    "project": "main-project-99",
                },
            ),
            "google_service_account.admin_sa": Resource(
                address="google_service_account.admin_sa",
                type="google_service_account",
                attributes={
                    "account_id": "admin",
                    "email": "admin@main-project-99.iam.gserviceaccount.com",
                    "project": "main-project-99",
                },
            ),
            # Binding 1: External user can impersonate deployer SA
            "google_service_account_iam_binding.user_to_deployer": Resource(
                address="google_service_account_iam_binding.user_to_deployer",
                type="google_service_account_iam_binding",
                attributes={
                    "service_account_id": ResourceReference("google_service_account.deployer_sa", "name"),
                    "role": "roles/iam.serviceAccountTokenCreator",
                    "members": ["user:attacker@example.com"],
                },
                rule_sources=[
                    GcpIamBinding(
                        role="roles/iam.serviceAccountTokenCreator",
                        members=["user:attacker@example.com"],
                        resource_id=ResourceReference("google_service_account.deployer_sa", "name"),
                        resource_type="service_account",
                    )
                ],
            ),
            # Binding 2: Deployer SA can impersonate admin SA
            "google_service_account_iam_binding.deployer_to_admin": Resource(
                address="google_service_account_iam_binding.deployer_to_admin",
                type="google_service_account_iam_binding",
                attributes={
                    "service_account_id": ResourceReference("google_service_account.admin_sa", "name"),
                    "role": "roles/iam.serviceAccountTokenCreator",
                    "members": ["serviceAccount:deployer@main-project-99.iam.gserviceaccount.com"],
                },
                rule_sources=[
                    GcpIamBinding(
                        role="roles/iam.serviceAccountTokenCreator",
                        members=["serviceAccount:deployer@main-project-99.iam.gserviceaccount.com"],
                        resource_id=ResourceReference("google_service_account.admin_sa", "name"),
                        resource_type="service_account",
                    )
                ],
            ),
            # Binding 3: Admin SA holds roles/owner on the project (marking it as a high-privilege target role)
            "google_project_iam_binding.admin_owner": Resource(
                address="google_project_iam_binding.admin_owner",
                type="google_project_iam_binding",
                attributes={
                    "project": "main-project-99",
                    "role": "roles/owner",
                    "members": ["serviceAccount:admin@main-project-99.iam.gserviceaccount.com"],
                },
                rule_sources=[
                    GcpIamBinding(
                        role="roles/owner",
                        members=["serviceAccount:admin@main-project-99.iam.gserviceaccount.com"],
                        resource_id="main-project-99",
                        resource_type="project",
                    )
                ],
            ),
        }
    )

    engine = VerificationEngine()
    result = engine.verify_privilege_escalation(rg)

    assert result.status == "SAT", f"Expected SAT result, got {result.status}: {result.message}"
    assert result.witness is not None
    assert result.witness["entry_point"] == "user:attacker@example.com"
    assert result.witness["target_resource"] == "google_service_account.admin_sa"
    assert result.witness["path_length"] == 2
    assert len(result.witness["hops"]) == 2


def test_gcp_privilege_escalation_end_to_end_unsat():
    """
    Verifies that when service accounts have no impersonation or cross-role bindings,
    the SMT solver proves unreachability (UNSAT).
    """
    rg = ResourceGraph(
        resources={
            "google_service_account.sa1": Resource(
                address="google_service_account.sa1",
                type="google_service_account",
                attributes={"account_id": "sa-1", "email": "sa1@proj.iam.gserviceaccount.com"},
            ),
            "google_service_account.admin_sa": Resource(
                address="google_service_account.admin_sa",
                type="google_service_account",
                attributes={"account_id": "admin", "email": "admin@proj.iam.gserviceaccount.com"},
            ),
            # Only an external entry point on sa1, but no link to admin_sa
            "google_service_account_iam_binding.ext_to_sa1": Resource(
                address="google_service_account_iam_binding.ext_to_sa1",
                type="google_service_account_iam_binding",
                attributes={
                    "service_account_id": ResourceReference("google_service_account.sa1", "name"),
                    "role": "roles/iam.serviceAccountUser",
                    "members": ["user:contractor@example.com"],
                },
                rule_sources=[
                    GcpIamBinding(
                        role="roles/iam.serviceAccountUser",
                        members=["user:contractor@example.com"],
                        resource_id=ResourceReference("google_service_account.sa1", "name"),
                        resource_type="service_account",
                    )
                ],
            ),
            "google_project_iam_binding.admin_owner": Resource(
                address="google_project_iam_binding.admin_owner",
                type="google_project_iam_binding",
                attributes={
                    "project": "proj",
                    "role": "roles/owner",
                    "members": ["serviceAccount:admin@proj.iam.gserviceaccount.com"],
                },
                rule_sources=[
                    GcpIamBinding(
                        role="roles/owner",
                        members=["serviceAccount:admin@proj.iam.gserviceaccount.com"],
                        resource_id="proj",
                        resource_type="project",
                    )
                ],
            ),
        }
    )

    engine = VerificationEngine()
    result = engine.verify_privilege_escalation(rg)
    assert result.status == "UNSAT"


def test_gcp_privilege_escalation_unresolvable_gating():
    """
    Verifies fail-closed behavior: an unresolved hierarchy or binding causes
    verify_privilege_escalation to return UNRESOLVABLE.
    """
    rg = ResourceGraph(
        resources={
            "google_project.unresolved_proj": Resource(
                address="google_project.unresolved_proj",
                type="google_project",
                attributes={
                    "project_id": "unres-proj",
                    "org_id": Unresolved(reason="Dynamic remote org", expression="data.remote.org"),
                },
            ),
            "google_service_account.target_sa": Resource(
                address="google_service_account.target_sa",
                type="google_service_account",
                attributes={
                    "account_id": "target",
                    "email": "target@unres-proj.iam.gserviceaccount.com",
                    "project": "unres-proj",
                },
            ),
            # Organization-level binding with an unresolvable hierarchy under it
            "google_organization_iam_binding.org_control": Resource(
                address="google_organization_iam_binding.org_control",
                type="google_organization_iam_binding",
                attributes={
                    "org_id": "123456789012",
                    "role": "roles/owner",
                    "members": ["user:attacker@example.com"],
                },
                rule_sources=[
                    GcpIamBinding(
                        role="roles/owner",
                        members=["user:attacker@example.com"],
                        resource_id="123456789012",
                        resource_type="organization",
                    )
                ],
            ),
        }
    )

    engine = VerificationEngine()
    result = engine.verify_privilege_escalation(rg)
    assert result.status == "UNRESOLVABLE"
    assert "unresolvable" in result.message.lower()


def test_mixed_cloud_graph_dispatch():
    """
    Verifies that a mixed-cloud graph containing both AWS and GCP resources
    evaluates reachability without dropping either provider's nodes.
    """
    rg = ResourceGraph(
        resources={
            # AWS IAM Role
            "aws_iam_role.aws_admin": Resource(
                address="aws_iam_role.aws_admin",
                type="aws_iam_role",
                attributes={
                    "assume_role_policy": {
                        "Statement": [{
                            "Effect": "Allow",
                            "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                            "Action": "sts:AssumeRole",
                        }]
                    }
                },
                rule_sources=[
                    IamPolicyStatement(
                        effect="Allow",
                        actions=["*"],
                        resources=["*"],
                        principal="123456789012",
                    )
                ],
            ),
            # GCP Service Account + Binding
            "google_service_account.gcp_sa": Resource(
                address="google_service_account.gcp_sa",
                type="google_service_account",
                attributes={
                    "account_id": "gcp-sa",
                    "email": "gcp-sa@proj.iam.gserviceaccount.com",
                    "project": "proj",
                },
            ),
            "google_project_iam_binding.gcp_admin": Resource(
                address="google_project_iam_binding.gcp_admin",
                type="google_project_iam_binding",
                attributes={
                    "project": "proj",
                    "role": "roles/owner",
                    "members": ["user:gcp_attacker@example.com"],
                },
                rule_sources=[
                    GcpIamBinding(
                        role="roles/owner",
                        members=["user:gcp_attacker@example.com"],
                        resource_id="proj",
                        resource_type="project",
                    )
                ],
            ),
        }
    )

    engine = VerificationEngine()
    res = engine.verify_privilege_escalation(rg)
    # Both AWS and GCP nodes should be present in the underlying trust graph
    tg = rg.trust_graph
    assert tg is not None
    assert "aws_iam_role.aws_admin" in tg.nodes or "account:123456789012" in tg.nodes
    assert "user:gcp_attacker@example.com" in tg.nodes
    assert res.status in ("SAT", "UNSAT")


def test_gcp_verify_all_triggers_pattern_5():
    """
    Verifies that VerificationEngine.verify_all() recognizes GCP IAM resources
    and executes Pattern 5 (PRIVILEGE_ESCALATION_REACHABILITY).
    """
    rg = ResourceGraph(
        resources={
            "google_service_account.worker_sa": Resource(
                address="google_service_account.worker_sa",
                type="google_service_account",
                attributes={
                    "account_id": "worker-sa",
                    "email": "worker-sa@project-1.iam.gserviceaccount.com",
                    "project": "project-1",
                },
            ),
            "google_project_iam_binding.binding": Resource(
                address="google_project_iam_binding.binding",
                type="google_project_iam_binding",
                attributes={
                    "project": "project-1",
                    "role": "roles/owner",
                    "members": ["user:analyst@example.com"],
                },
                rule_sources=[
                    GcpIamBinding(
                        role="roles/owner",
                        members=["user:analyst@example.com"],
                        resource_id="project-1",
                        resource_type="project",
                    )
                ],
            ),
        }
    )

    engine = VerificationEngine()
    results = engine.verify_graph(rg)
    patterns = [r.pattern for r in results]
    assert "PRIVILEGE_ESCALATION_REACHABILITY" in patterns


def test_is_scope_subsumed_circular_folder_hierarchy():
    """
    Proves that circular folder dependencies (Folder A -> Folder B -> Folder A)
    are caught by the cycle-detection guard and fail closed returning an Unresolved object.
    """
    rg = ResourceGraph(
        resources={
            "google_folder.loop_a": Resource(
                address="google_folder.loop_a",
                type="google_folder",
                attributes={
                    "folder_id": "loop_a",
                    "parent": ResourceReference("google_folder.loop_b", "id"),
                },
            ),
            "google_folder.loop_b": Resource(
                address="google_folder.loop_b",
                type="google_folder",
                attributes={
                    "folder_id": "loop_b",
                    "parent": ResourceReference("google_folder.loop_a", "id"),
                },
            ),
        }
    )

    res = is_scope_subsumed("organizations/123456789012", "google_folder.loop_a", rg)
    assert isinstance(res, Unresolved)
    assert res is not True and res is not False
    assert "Circular folder hierarchy detected" in res.reason


