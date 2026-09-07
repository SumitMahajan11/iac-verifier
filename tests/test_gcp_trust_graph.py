"""
tests/test_gcp_trust_graph.py

Unit tests for graph/gcp_trust_graph.py covering:
- is_scope_subsumed() hierarchy walks, cycle detection, and fail-closed Unresolved gating.
- build_gcp_trust_graph() impersonation edges and workload identity principal resolution.
"""

import pytest

from graph.gcp_trust_graph import build_gcp_trust_graph, is_scope_subsumed
from parser.graph import (
    GcpIamBinding,
    Resource,
    ResourceGraph,
    ResourceReference,
    Unresolved,
)


def test_1_direct_project_scope_match():
    """Case 1: Direct project-scope match -> True"""
    rg = ResourceGraph(
        resources={
            "google_project.proj_1": Resource(
                address="google_project.proj_1",
                type="google_project",
                attributes={"project_id": "proj-1"},
            ),
            "google_service_account.sa_1": Resource(
                address="google_service_account.sa_1",
                type="google_service_account",
                attributes={"account_id": "sa-1", "project": "proj-1"},
            ),
        }
    )
    # Direct project-to-project scope match
    assert is_scope_subsumed("projects/proj-1", "projects/proj-1", rg) is True
    assert is_scope_subsumed("projects/proj-1", "google_project.proj_1", rg) is True
    assert is_scope_subsumed("google_project.proj_1", "google_project.proj_1", rg) is True

    # Direct project-to-enclosed-resource scope match
    assert is_scope_subsumed("projects/proj-1", "google_service_account.sa_1", rg) is True
    assert is_scope_subsumed("google_project.proj_1", "google_service_account.sa_1", rg) is True


def test_2_project_folder_org_single_hop():
    """Case 2: Project -> folder -> org, single hop -> True"""
    rg = ResourceGraph(
        resources={
            "google_organization.org": Resource(
                address="google_organization.org",
                type="google_organization",
                attributes={"org_id": "111111111111"},
            ),
            "google_folder.f1": Resource(
                address="google_folder.f1",
                type="google_folder",
                attributes={
                    "folder_id": "folder-1",
                    "parent": "organizations/111111111111",
                },
            ),
            "google_project.proj_1": Resource(
                address="google_project.proj_1",
                type="google_project",
                attributes={
                    "project_id": "proj-1",
                    "folder_id": "folders/folder-1",
                },
            ),
            "google_service_account.sa_1": Resource(
                address="google_service_account.sa_1",
                type="google_service_account",
                attributes={"account_id": "sa-1", "project": "proj-1"},
            ),
        }
    )
    assert is_scope_subsumed("organizations/111111111111", "google_project.proj_1", rg) is True
    assert is_scope_subsumed("organizations/111111111111", "google_service_account.sa_1", rg) is True
    assert is_scope_subsumed("folders/folder-1", "google_service_account.sa_1", rg) is True


def test_3_project_folder_folder_org_multi_hop():
    """Case 3: Project -> folder -> folder -> org, multi-hop -> True"""
    rg = ResourceGraph(
        resources={
            "google_organization.org": Resource(
                address="google_organization.org",
                type="google_organization",
                attributes={"org_id": "111111111111"},
            ),
            "google_folder.top": Resource(
                address="google_folder.top",
                type="google_folder",
                attributes={
                    "folder_id": "top-folder",
                    "parent": "organizations/111111111111",
                },
            ),
            "google_folder.sub": Resource(
                address="google_folder.sub",
                type="google_folder",
                attributes={
                    "folder_id": "sub-folder",
                    "parent": ResourceReference("google_folder.top", "id"),
                },
            ),
            "google_project.proj_1": Resource(
                address="google_project.proj_1",
                type="google_project",
                attributes={
                    "project_id": "proj-1",
                    "folder_id": ResourceReference("google_folder.sub", "id"),
                },
            ),
            "google_service_account.sa_1": Resource(
                address="google_service_account.sa_1",
                type="google_service_account",
                attributes={"account_id": "sa-1", "project": "proj-1"},
            ),
        }
    )
    assert is_scope_subsumed("organizations/111111111111", "google_service_account.sa_1", rg) is True
    assert is_scope_subsumed("folders/top-folder", "google_service_account.sa_1", rg) is True
    assert is_scope_subsumed("folders/sub-folder", "google_service_account.sa_1", rg) is True


def test_4_circular_folder_hierarchy_unresolved():
    """Case 4: Circular folder hierarchy -> Unresolved (confirm it still passes)"""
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


def test_5_project_declares_no_org_id_or_folder_id_unresolved():
    """Case 5: Project declares no org_id/folder_id -> Unresolved (new behavior)"""
    rg = ResourceGraph(
        resources={
            "google_project.orphan": Resource(
                address="google_project.orphan",
                type="google_project",
                attributes={"project_id": "orphan-proj"},
            ),
            "google_service_account.sa": Resource(
                address="google_service_account.sa",
                type="google_service_account",
                attributes={"account_id": "sa-orphan", "project": "orphan-proj"},
            ),
        }
    )
    # Direct check on the project resource
    res_proj = is_scope_subsumed("organizations/111111111111", "google_project.orphan", rg)
    assert isinstance(res_proj, Unresolved)
    assert "declares no org_id or folder_id" in res_proj.reason
    assert "google_project.orphan" in res_proj.reason

    # Scope check through a child resource enclosed by the project
    res_sa = is_scope_subsumed("organizations/111111111111", "google_service_account.sa", rg)
    assert isinstance(res_sa, Unresolved)
    assert "declares no org_id or folder_id" in res_sa.reason


def test_6_project_references_unresolvable_folder_id_unresolved():
    """Case 6: Project references a folder_id that doesn't resolve to any google_folder resource in the graph -> Unresolved"""
    rg = ResourceGraph(
        resources={
            "google_project.dangling_folder": Resource(
                address="google_project.dangling_folder",
                type="google_project",
                attributes={
                    "project_id": "dangling-proj",
                    "folder_id": "folders/nonexistent-folder-999",
                },
            ),
            "google_project.dangling_ref": Resource(
                address="google_project.dangling_ref",
                type="google_project",
                attributes={
                    "project_id": "dangling-ref-proj",
                    "folder_id": ResourceReference("google_folder.missing", "id"),
                },
            ),
        }
    )
    res_str = is_scope_subsumed("organizations/111111111111", "google_project.dangling_folder", rg)
    assert isinstance(res_str, Unresolved)
    assert "google_folder resource not found in graph" in res_str.reason

    res_ref = is_scope_subsumed("organizations/111111111111", "google_project.dangling_ref", rg)
    assert isinstance(res_ref, Unresolved)
    assert "Folder reference 'google_folder.missing' not found in graph" in res_ref.reason


def test_7_two_projects_under_different_orgs_false():
    """Case 7: Two projects under different orgs -> False (definitive, not Unresolved)"""
    rg = ResourceGraph(
        resources={
            "google_organization.org_a": Resource(
                address="google_organization.org_a",
                type="google_organization",
                attributes={"org_id": "111111111111"},
            ),
            "google_organization.org_b": Resource(
                address="google_organization.org_b",
                type="google_organization",
                attributes={"org_id": "222222222222"},
            ),
            "google_project.proj_a": Resource(
                address="google_project.proj_a",
                type="google_project",
                attributes={"project_id": "proj-a", "org_id": "111111111111"},
            ),
            "google_project.proj_b": Resource(
                address="google_project.proj_b",
                type="google_project",
                attributes={"project_id": "proj-b", "org_id": "222222222222"},
            ),
            "google_service_account.sa_a": Resource(
                address="google_service_account.sa_a",
                type="google_service_account",
                attributes={"account_id": "sa-a", "project": "proj-a"},
            ),
            "google_service_account.sa_b": Resource(
                address="google_service_account.sa_b",
                type="google_service_account",
                attributes={"account_id": "sa-b", "project": "proj-b"},
            ),
        }
    )
    # Definitive non-match: org_a does not subsume proj_b or sa_b
    assert is_scope_subsumed("organizations/111111111111", "google_project.proj_b", rg) is False
    assert is_scope_subsumed("organizations/111111111111", "google_service_account.sa_b", rg) is False

    # Definitive non-match: org_b does not subsume proj_a or sa_a
    assert is_scope_subsumed("organizations/222222222222", "google_project.proj_a", rg) is False
    assert is_scope_subsumed("organizations/222222222222", "google_service_account.sa_a", rg) is False


def test_8_impersonation_edge_service_account_token_creator():
    """Case 8: Impersonation edge: service account A can impersonate service account B via roles/iam.serviceAccountTokenCreator -> edge exists in trust_graph"""
    rg = ResourceGraph(
        resources={
            "google_service_account.sa_a": Resource(
                address="google_service_account.sa_a",
                type="google_service_account",
                attributes={"account_id": "sa-a", "email": "sa-a@proj.iam.gserviceaccount.com"},
            ),
            "google_service_account.sa_b": Resource(
                address="google_service_account.sa_b",
                type="google_service_account",
                attributes={"account_id": "sa-b", "email": "sa-b@proj.iam.gserviceaccount.com"},
            ),
            "google_service_account_iam_binding.impersonate": Resource(
                address="google_service_account_iam_binding.impersonate",
                type="google_service_account_iam_binding",
                attributes={
                    "service_account_id": ResourceReference("google_service_account.sa_b", "name"),
                    "role": "roles/iam.serviceAccountTokenCreator",
                    "members": ["serviceAccount:sa-a@proj.iam.gserviceaccount.com"],
                },
                rule_sources=[
                    GcpIamBinding(
                        role="roles/iam.serviceAccountTokenCreator",
                        members=["serviceAccount:sa-a@proj.iam.gserviceaccount.com"],
                        resource_id=ResourceReference("google_service_account.sa_b", "name"),
                        resource_type="service_account",
                    )
                ],
            ),
        }
    )

    build_gcp_trust_graph(rg)
    tg = rg.trust_graph
    assert tg is not None

    # Check that both service accounts are nodes in the trust graph
    assert "google_service_account.sa_a" in tg.nodes
    assert "google_service_account.sa_b" in tg.nodes

    # Check that an impersonation edge exists from sa_a to sa_b
    matching_edges = [
        e for e in tg.edges
        if e.from_node == "google_service_account.sa_a" and e.to_node == "google_service_account.sa_b"
    ]
    assert len(matching_edges) > 0, "Expected impersonation edge from sa_a to sa_b"
    edge = matching_edges[0]
    assert "roles/iam.serviceaccounttokencreator" in edge.trust_statement.actions


def test_9_workload_identity_binding_resolves_to_principal():
    """Case 9: Workload identity binding resolves correctly to the intended principal"""
    wif_principal = "serviceAccount:my-cluster-project.svc.id.goog[k8s-namespace/k8s-sa]"
    rg = ResourceGraph(
        resources={
            "google_service_account.sa_target": Resource(
                address="google_service_account.sa_target",
                type="google_service_account",
                attributes={"account_id": "target", "email": "target@proj.iam.gserviceaccount.com"},
            ),
            "google_service_account_iam_binding.workload_identity": Resource(
                address="google_service_account_iam_binding.workload_identity",
                type="google_service_account_iam_binding",
                attributes={
                    "service_account_id": ResourceReference("google_service_account.sa_target", "name"),
                    "role": "roles/iam.workloadIdentityUser",
                    "members": [wif_principal],
                },
                rule_sources=[
                    GcpIamBinding(
                        role="roles/iam.workloadIdentityUser",
                        members=[wif_principal],
                        resource_id=ResourceReference("google_service_account.sa_target", "name"),
                        resource_type="service_account",
                    )
                ],
            ),
        }
    )

    build_gcp_trust_graph(rg)
    tg = rg.trust_graph
    assert tg is not None

    # Workload identity principal correctly added as node and external entry point
    assert wif_principal in tg.nodes
    assert wif_principal in tg.external_entry_points

    # Edge exists from workload identity principal to target service account
    matching_edges = [
        e for e in tg.edges
        if e.from_node == wif_principal and e.to_node == "google_service_account.sa_target"
    ]
    assert len(matching_edges) == 1, f"Expected exactly 1 edge from {wif_principal} to google_service_account.sa_target"
    edge = matching_edges[0]
    assert "roles/iam.workloadidentityuser" in edge.trust_statement.actions


def test_10_direct_sa_binding_unaffected_by_unrelated_orphan_project_and_no_duplicates():
    """
    Regression test for Document 3 findings:
    1. Direct SA-to-SA binding must create exactly ONE TrustEdge (no duplicate).
    2. Direct SA-to-SA binding must remain fully resolved even if an unrelated
       project in the graph has no org_id or folder_id.
    """
    rg = ResourceGraph(
        resources={
            "google_project.proj_valid": Resource(
                address="google_project.proj_valid",
                type="google_project",
                attributes={"project_id": "valid-proj-1", "org_id": "123456789012"},
            ),
            "google_service_account.sa_caller": Resource(
                address="google_service_account.sa_caller",
                type="google_service_account",
                attributes={"account_id": "caller", "email": "caller@valid-proj-1.iam.gserviceaccount.com", "project": "valid-proj-1"},
            ),
            "google_service_account.sa_target": Resource(
                address="google_service_account.sa_target",
                type="google_service_account",
                attributes={"account_id": "target", "email": "target@valid-proj-1.iam.gserviceaccount.com", "project": "valid-proj-1"},
            ),
            # Direct SA-to-SA binding
            "google_service_account_iam_binding.caller_to_target": Resource(
                address="google_service_account_iam_binding.caller_to_target",
                type="google_service_account_iam_binding",
                attributes={
                    "service_account_id": ResourceReference("google_service_account.sa_target", "name"),
                    "role": "roles/iam.serviceAccountTokenCreator",
                    "members": ["serviceAccount:caller@valid-proj-1.iam.gserviceaccount.com"],
                },
                rule_sources=[
                    GcpIamBinding(
                        role="roles/iam.serviceAccountTokenCreator",
                        members=["serviceAccount:caller@valid-proj-1.iam.gserviceaccount.com"],
                        resource_id=ResourceReference("google_service_account.sa_target", "name"),
                        resource_type="service_account",
                    )
                ],
            ),
            # Completely unrelated orphan project (declares no org_id or folder_id) with an SA
            "google_project.orphan_proj": Resource(
                address="google_project.orphan_proj",
                type="google_project",
                attributes={"project_id": "orphan-proj-999"},
            ),
            "google_service_account.orphan_sa": Resource(
                address="google_service_account.orphan_sa",
                type="google_service_account",
                attributes={"account_id": "orphan", "email": "orphan@orphan-proj-999.iam.gserviceaccount.com", "project": "orphan-proj-999"},
            ),
        }
    )

    build_gcp_trust_graph(rg)
    tg = rg.trust_graph
    assert tg is not None

    # 1. Verify exactly ONE edge exists (no duplicate edge bug)
    matching_edges = [
        e for e in tg.edges
        if e.from_node == "google_service_account.sa_caller" and e.to_node == "google_service_account.sa_target"
    ]
    assert len(matching_edges) == 1, f"Expected exactly 1 edge, found {len(matching_edges)} (duplicate edge bug)"

    # 2. Verify direct SA binding was NOT poisoned by the unrelated orphan project
    assert len(tg.unresolvable_roles) == 0, f"Expected 0 unresolvable roles, got: {tg.unresolvable_roles}"
    assert len(tg.unresolvable_reasons) == 0, f"Expected 0 unresolvable reasons, got: {tg.unresolvable_reasons}"


def test_11_project_binding_to_compute_instance_unaffected_by_unrelated_orphan_project():
    """
    Regression test for compute_attached_sabs path:
    A project-level control binding granting access to a compute instance (and thus its attached SA)
    must create exactly one TrustEdge to the attached SA and NOT be poisoned into UNRESOLVABLE
    by an unrelated orphan project (declaring no org_id or folder_id) elsewhere in the graph.
    """
    rg = ResourceGraph(
        resources={
            "google_project.proj_valid": Resource(
                address="google_project.proj_valid",
                type="google_project",
                attributes={"project_id": "valid-proj-1", "org_id": "123456789012"},
            ),
            "google_service_account.vm_sa": Resource(
                address="google_service_account.vm_sa",
                type="google_service_account",
                attributes={
                    "account_id": "vm-sa",
                    "email": "vm-sa@valid-proj-1.iam.gserviceaccount.com",
                    "project": "valid-proj-1",
                },
            ),
            "google_compute_instance.vm": Resource(
                address="google_compute_instance.vm",
                type="google_compute_instance",
                attributes={
                    "name": "workload-vm",
                    "project": "valid-proj-1",
                    "service_account": {
                        "email": ResourceReference("google_service_account.vm_sa", "email")
                    },
                },
            ),
            # Project-level binding granting roles/iam.serviceAccountUser to external user
            "google_project_iam_binding.user_to_proj": Resource(
                address="google_project_iam_binding.user_to_proj",
                type="google_project_iam_binding",
                attributes={
                    "project": "valid-proj-1",
                    "role": "roles/iam.serviceAccountUser",
                    "members": ["user:operator@example.com"],
                },
                rule_sources=[
                    GcpIamBinding(
                        role="roles/iam.serviceAccountUser",
                        members=["user:operator@example.com"],
                        resource_id="valid-proj-1",
                        resource_type="project",
                    )
                ],
            ),
            # Unrelated orphan project with its own compute instance and SA
            "google_project.orphan_proj": Resource(
                address="google_project.orphan_proj",
                type="google_project",
                attributes={"project_id": "orphan-proj-999"},
            ),
            "google_service_account.orphan_sa": Resource(
                address="google_service_account.orphan_sa",
                type="google_service_account",
                attributes={
                    "account_id": "orphan-sa",
                    "email": "orphan-sa@orphan-proj-999.iam.gserviceaccount.com",
                    "project": "orphan-proj-999",
                },
            ),
            "google_compute_instance.orphan_vm": Resource(
                address="google_compute_instance.orphan_vm",
                type="google_compute_instance",
                attributes={
                    "name": "orphan-vm",
                    "project": "orphan-proj-999",
                    "service_account": {
                        "email": ResourceReference("google_service_account.orphan_sa", "email")
                    },
                },
            ),
        }
    )

    build_gcp_trust_graph(rg)
    tg = rg.trust_graph
    assert tg is not None

    # 1. Edge exists from external user to the valid VM's attached service account
    matching_edges = [
        e for e in tg.edges
        if e.from_node == "user:operator@example.com" and e.to_node == "google_service_account.vm_sa"
    ]
    assert len(matching_edges) == 1, f"Expected exactly 1 edge to vm_sa, got {len(matching_edges)}"

    # 2. NO edge to the orphan VM's attached service account (valid project does not subsume orphan instance)
    orphan_edges = [
        e for e in tg.edges
        if e.from_node == "user:operator@example.com" and e.to_node == "google_service_account.orphan_sa"
    ]
    assert len(orphan_edges) == 0, f"Expected 0 edges to orphan_sa, got {len(orphan_edges)}"

    # 3. The binding on valid-proj-1 must NOT be poisoned by the unrelated orphan project
    assert len(tg.unresolvable_roles) == 0, f"Expected 0 unresolvable roles, got: {tg.unresolvable_roles}"
    assert len(tg.unresolvable_reasons) == 0, f"Expected 0 unresolvable reasons, got: {tg.unresolvable_reasons}"
