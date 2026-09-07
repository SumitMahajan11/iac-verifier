"""
graph/gcp_trust_graph.py

GCP IAM privilege escalation trust graph builder.
Models GCP IAM scope inheritance (Organization -> Folder -> Project -> Resource),
built-in and custom role permissions, and service account impersonation edges.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Set, Tuple

from graph.trust_graph import TrustEdge, TrustGraph
from parser.graph import (
    IamPolicyStatement,
    Resource,
    ResourceGraph,
    ResourceReference,
    Unresolved,
    GcpIamBinding
)

GCP_CONTROL_BUILTIN_ROLES = {
    "roles/owner",
    "roles/editor",
    "roles/iam.securityadmin",
    "roles/iam.serviceaccountuser",
    "roles/iam.serviceaccounttokencreator",
    "roles/iam.workloadidentityuser",
}

GCP_HIGH_PRIV_BUILTIN_ROLES = {
    "roles/owner",
    "roles/editor",
    "roles/iam.securityadmin",
}

def _clean_str(val: Any) -> str:
    if isinstance(val, str):
        return val.strip().strip('"\'')
    return str(val)

def _resolve_scope(resource_id: str | Unresolved | ResourceReference | None, resource_type: str | None, resource_graph: ResourceGraph) -> str:
    if resource_id is None:
        return "unknown"
    if isinstance(resource_id, Unresolved):
        return "unresolved"
    if isinstance(resource_id, ResourceReference):
        target_res = resource_graph.resources.get(resource_id.target_address)
        if target_res:
            if target_res.type == "google_project":
                pid = target_res.attributes.get("project_id")
                if isinstance(pid, str):
                    return f"projects/{_clean_str(pid)}"
            elif target_res.type == "google_folder":
                fid = target_res.attributes.get("folder_id") or target_res.attributes.get("name")
                if isinstance(fid, str):
                    return f"folders/{_clean_str(fid)}"
            elif target_res.type == "google_organization":
                oid = target_res.attributes.get("org_id")
                if isinstance(oid, str):
                    return f"organizations/{_clean_str(oid)}"
            return resource_id.target_address
        return resource_id.target_address
    
    clean_id = _clean_str(resource_id)
    if resource_type == "project":
        if clean_id.startswith("projects/"):
            return clean_id
        return f"projects/{clean_id}"
    elif resource_type == "folder":
        if clean_id.startswith("folders/"):
            return clean_id
        return f"folders/{clean_id}"
    elif resource_type == "organization":
        if clean_id.startswith("organizations/"):
            return clean_id
        return f"organizations/{clean_id}"
    elif resource_type == "service_account":
        if clean_id.startswith("serviceAccounts/"):
            return clean_id
        return f"serviceAccounts/{clean_id}"
    
    return clean_id

def is_scope_subsumed(
    parent_scope: str | ResourceReference | Unresolved,
    child_scope: str | ResourceReference | Unresolved,
    resource_graph: ResourceGraph,
) -> bool | Unresolved:
    """
    Determines if parent_scope covers or inherits to child_scope according to GCP's hierarchy:
    Organization -> Folder -> Project -> Resource.
    Returns True if subsumed, False if isolated, or Unresolved if hierarchy resolution fails closed.
    """
    if isinstance(parent_scope, Unresolved):
        return parent_scope
    if isinstance(child_scope, Unresolved):
        return child_scope

    if parent_scope == child_scope:
        return True

    # Build canonical identifiers for parent_scope
    parent_identifiers: Set[str] = set()
    
    p_res = None
    if isinstance(parent_scope, ResourceReference):
        p_res = resource_graph.resources.get(parent_scope.target_address)
        if not p_res:
            return Unresolved(reason=f"Parent scope reference '{parent_scope.target_address}' not found in resource graph")
        parent_identifiers.add(p_res.address)
        p_str = p_res.address
    else:
        p_str = _clean_str(parent_scope)
        parent_identifiers.add(p_str)
        p_res = resource_graph.resources.get(p_str)

    if p_res:
        parent_identifiers.add(p_res.address)
        if p_res.type == "google_organization":
            oid = p_res.attributes.get("org_id") or p_res.attributes.get("name")
            if isinstance(oid, Unresolved):
                return oid
            if oid:
                oid_clean = _clean_str(oid).removeprefix("organizations/")
                parent_identifiers.add(f"organizations/{oid_clean}")
                parent_identifiers.add(oid_clean)
        elif p_res.type == "google_folder":
            fid = p_res.attributes.get("folder_id") or p_res.attributes.get("name") or p_res.attributes.get("id")
            if isinstance(fid, Unresolved):
                return fid
            if fid:
                fid_clean = _clean_str(fid).removeprefix("folders/")
                parent_identifiers.add(f"folders/{fid_clean}")
                parent_identifiers.add(fid_clean)
        elif p_res.type == "google_project":
            pid = p_res.attributes.get("project_id") or p_res.attributes.get("name") or p_res.attributes.get("id")
            if isinstance(pid, Unresolved):
                return pid
            if pid:
                pid_clean = _clean_str(pid).removeprefix("projects/")
                parent_identifiers.add(f"projects/{pid_clean}")
                parent_identifiers.add(pid_clean)

    if p_str.startswith("organizations/"):
        oid_clean = p_str.removeprefix("organizations/")
        parent_identifiers.add(p_str)
        parent_identifiers.add(oid_clean)
        for r in resource_graph.resources.values():
            if r.type == "google_organization":
                r_oid = r.attributes.get("org_id") or r.attributes.get("name")
                if isinstance(r_oid, str) and _clean_str(r_oid).removeprefix("organizations/") == oid_clean:
                    parent_identifiers.add(r.address)
    elif p_str.startswith("folders/"):
        fid_clean = p_str.removeprefix("folders/")
        parent_identifiers.add(p_str)
        parent_identifiers.add(fid_clean)
        for r in resource_graph.resources.values():
            if r.type == "google_folder":
                r_fid = r.attributes.get("folder_id") or r.attributes.get("name") or r.attributes.get("id")
                if isinstance(r_fid, str) and _clean_str(r_fid).removeprefix("folders/") == fid_clean:
                    parent_identifiers.add(r.address)
    elif p_str.startswith("projects/"):
        pid_clean = p_str.removeprefix("projects/")
        parent_identifiers.add(p_str)
        parent_identifiers.add(pid_clean)
        for r in resource_graph.resources.values():
            if r.type == "google_project":
                r_pid = r.attributes.get("project_id") or r.attributes.get("name") or r.attributes.get("id")
                if isinstance(r_pid, str) and _clean_str(r_pid).removeprefix("projects/") == pid_clean:
                    parent_identifiers.add(r.address)

    # Determine child address and check direct match
    if isinstance(child_scope, ResourceReference):
        child_addr = child_scope.target_address
    else:
        child_addr = _clean_str(child_scope)

    if child_addr in parent_identifiers:
        return True

    child_res = resource_graph.resources.get(child_addr)

    # If child is an organization
    if child_res and child_res.type == "google_organization":
        oid = child_res.attributes.get("org_id") or child_res.attributes.get("name")
        if isinstance(oid, Unresolved):
            return oid
        if oid:
            oid_clean = _clean_str(oid).removeprefix("organizations/")
            if f"organizations/{oid_clean}" in parent_identifiers or oid_clean in parent_identifiers:
                return True
        return False

    # Step 1: Resolve enclosing project (if child is resource or project reference/string)
    proj_res: Optional[Resource] = None
    curr_folder_ref: Any = None

    if child_res and child_res.type == "google_project":
        proj_res = child_res
    elif child_res and child_res.type == "google_folder":
        curr_folder_ref = child_res
    elif child_res:
        # Child is a resource under a project (e.g. google_service_account, google_compute_instance)
        proj_attr = child_res.attributes.get("project")
        if isinstance(proj_attr, Unresolved):
            return proj_attr
        if isinstance(proj_attr, ResourceReference):
            proj_target = resource_graph.resources.get(proj_attr.target_address)
            if not proj_target:
                return Unresolved(reason=f"Resource '{child_res.address}' references nonexistent project '{proj_attr.target_address}'")
            proj_res = proj_target
        elif isinstance(proj_attr, str) and proj_attr:
            clean_p = _clean_str(proj_attr).removeprefix("projects/")
            if f"projects/{clean_p}" in parent_identifiers or clean_p in parent_identifiers:
                return True
            for r in resource_graph.resources.values():
                if r.type == "google_project":
                    r_pid = r.attributes.get("project_id") or r.attributes.get("name") or r.attributes.get("id")
                    if isinstance(r_pid, str) and _clean_str(r_pid).removeprefix("projects/") == clean_p:
                        proj_res = r
                        break
                    if r.address == proj_attr:
                        proj_res = r
                        break
            if not proj_res:
                return Unresolved(reason=f"Cannot resolve hierarchy for project '{clean_p}': google_project resource not found in graph")
        else:
            return False
    elif child_addr.startswith("projects/"):
        clean_p = child_addr.removeprefix("projects/")
        if child_addr in parent_identifiers or clean_p in parent_identifiers:
            return True
        for r in resource_graph.resources.values():
            if r.type == "google_project":
                r_pid = r.attributes.get("project_id") or r.attributes.get("name") or r.attributes.get("id")
                if isinstance(r_pid, str) and _clean_str(r_pid).removeprefix("projects/") == clean_p:
                    proj_res = r
                    break
        if not proj_res:
            return Unresolved(reason=f"Cannot resolve hierarchy for project '{clean_p}': google_project resource not found in graph")
    elif child_addr.startswith("folders/"):
        curr_folder_ref = child_addr

    # Step 2: If we have a project resource, check match and its org_id / folder_id
    if proj_res:
        pid = proj_res.attributes.get("project_id") or proj_res.attributes.get("name") or proj_res.attributes.get("id")
        if isinstance(pid, Unresolved):
            return pid
        if pid:
            pid_clean = _clean_str(pid).removeprefix("projects/")
            if f"projects/{pid_clean}" in parent_identifiers or pid_clean in parent_identifiers or proj_res.address in parent_identifiers:
                return True

        # If parent_scope does not contain an ancestor container (organization or folder),
        # this project cannot possibly be subsumed by parent_scope.
        parent_has_ancestor = any(
            x.startswith("organizations/") or x.startswith("folders/") or
            (resource_graph.resources.get(x) and resource_graph.resources[x].type in ("google_organization", "google_folder"))
            for x in parent_identifiers
        )
        if not parent_has_ancestor:
            return False

        org_attr = proj_res.attributes.get("org_id")
        folder_attr = proj_res.attributes.get("folder_id")

        if isinstance(org_attr, Unresolved):
            return org_attr
        if isinstance(folder_attr, Unresolved):
            return folder_attr

        if org_attr:
            if isinstance(org_attr, ResourceReference):
                target_org = resource_graph.resources.get(org_attr.target_address)
                if not target_org:
                    return Unresolved(reason=f"Project '{proj_res.address}' references nonexistent organization '{org_attr.target_address}'")
                oid = target_org.attributes.get("org_id") or target_org.attributes.get("name")
                if isinstance(oid, Unresolved):
                    return oid
                oid_clean = _clean_str(oid).removeprefix("organizations/") if oid else ""
                if f"organizations/{oid_clean}" in parent_identifiers or oid_clean in parent_identifiers or target_org.address in parent_identifiers:
                    return True
                return False
            elif isinstance(org_attr, str):
                oid_clean = _clean_str(org_attr).removeprefix("organizations/")
                if f"organizations/{oid_clean}" in parent_identifiers or oid_clean in parent_identifiers:
                    return True
                return False

        if folder_attr:
            curr_folder_ref = folder_attr
        else:
            # Project declares neither org_id nor folder_id
            return Unresolved(reason=f"Project '{proj_res.address}' declares no org_id or folder_id — hierarchy cannot be confirmed")

    # Step 3: Walk folder hierarchy if applicable
    if curr_folder_ref:
        curr_folder_res: Optional[Resource] = None
        if isinstance(curr_folder_ref, Resource) and curr_folder_ref.type == "google_folder":
            curr_folder_res = curr_folder_ref
        elif isinstance(curr_folder_ref, ResourceReference):
            curr_folder_res = resource_graph.resources.get(curr_folder_ref.target_address)
            if not curr_folder_res:
                return Unresolved(reason=f"Folder reference '{curr_folder_ref.target_address}' not found in graph")
        elif isinstance(curr_folder_ref, str):
            fid_clean = _clean_str(curr_folder_ref).removeprefix("folders/")
            if f"folders/{fid_clean}" in parent_identifiers or fid_clean in parent_identifiers:
                return True
            for r in resource_graph.resources.values():
                if r.type == "google_folder":
                    r_fid = r.attributes.get("folder_id") or r.attributes.get("name") or r.attributes.get("id")
                    if isinstance(r_fid, str) and _clean_str(r_fid).removeprefix("folders/") == fid_clean:
                        curr_folder_res = r
                        break
                    if r.address == curr_folder_ref:
                        curr_folder_res = r
                        break
            if not curr_folder_res:
                return Unresolved(reason=f"Cannot resolve folder hierarchy for '{fid_clean}': google_folder resource not found in graph")

        visited_folders: Set[str] = set()
        while curr_folder_res:
            if curr_folder_res.address in visited_folders:
                return Unresolved(reason=f"Circular folder hierarchy detected involving '{curr_folder_res.address}'")
            visited_folders.add(curr_folder_res.address)

            fid = curr_folder_res.attributes.get("folder_id") or curr_folder_res.attributes.get("name") or curr_folder_res.attributes.get("id")
            if isinstance(fid, Unresolved):
                return fid
            if fid:
                fid_clean = _clean_str(fid).removeprefix("folders/")
                if f"folders/{fid_clean}" in parent_identifiers or fid_clean in parent_identifiers or curr_folder_res.address in parent_identifiers:
                    return True

            parent_attr = curr_folder_res.attributes.get("parent")
            if isinstance(parent_attr, Unresolved):
                return parent_attr
            if not parent_attr:
                return Unresolved(reason=f"Folder '{curr_folder_res.address}' declares no parent — hierarchy cannot be confirmed")

            if isinstance(parent_attr, ResourceReference):
                parent_target = resource_graph.resources.get(parent_attr.target_address)
                if not parent_target:
                    return Unresolved(reason=f"Folder '{curr_folder_res.address}' references nonexistent parent '{parent_attr.target_address}'")
                if parent_target.type == "google_organization":
                    oid = parent_target.attributes.get("org_id") or parent_target.attributes.get("name")
                    if isinstance(oid, Unresolved):
                        return oid
                    oid_clean = _clean_str(oid).removeprefix("organizations/") if oid else ""
                    if f"organizations/{oid_clean}" in parent_identifiers or oid_clean in parent_identifiers or parent_target.address in parent_identifiers:
                        return True
                    return False
                elif parent_target.type == "google_folder":
                    curr_folder_res = parent_target
                    continue
                else:
                    return False
            elif isinstance(parent_attr, str):
                clean_p = _clean_str(parent_attr)
                if clean_p.startswith("organizations/"):
                    oid_clean = clean_p.removeprefix("organizations/")
                    if clean_p in parent_identifiers or oid_clean in parent_identifiers:
                        return True
                    return False
                elif clean_p.startswith("folders/"):
                    fid_clean = clean_p.removeprefix("folders/")
                    if clean_p in parent_identifiers or fid_clean in parent_identifiers:
                        return True
                    found_next = None
                    for r in resource_graph.resources.values():
                        if r.type == "google_folder":
                            r_fid = r.attributes.get("folder_id") or r.attributes.get("name") or r.attributes.get("id")
                            if isinstance(r_fid, str) and _clean_str(r_fid).removeprefix("folders/") == fid_clean:
                                found_next = r
                                break
                    if not found_next:
                        return Unresolved(reason=f"Cannot resolve folder hierarchy for '{clean_p}': google_folder resource not found in graph")
                    curr_folder_res = found_next
                    continue
                else:
                    return False

    return False


def _add_trust_edge(trust_graph: TrustGraph, edge: TrustEdge) -> None:
    for existing in trust_graph.edges:
        if existing.from_node == edge.from_node and existing.to_node == edge.to_node:
            return
    trust_graph.edges.append(edge)


def build_gcp_trust_graph(
    resource_graph: ResourceGraph,
    trust_graph: Optional[TrustGraph] = None,
) -> Set[str]:
    """
    Populates TrustGraph with GCP IAM nodes and directed privilege escalation edges.
    """
    if trust_graph is None:
        trust_graph = TrustGraph()
    resource_graph.trust_graph = trust_graph

    service_accounts: Dict[str, Resource] = {}
    compute_instances: Dict[str, Resource] = {}
    iam_bindings: List[Tuple[str, Resource, GcpIamBinding]] = []
    
    gcp_target_roles: Set[str] = set()

    for address, res in resource_graph.resources.items():
        if res.type == "google_service_account":
            trust_graph.nodes.add(address)
            service_accounts[address] = res
        elif res.type == "google_compute_instance":
            compute_instances[address] = res
        
        for rule_source in res.rule_sources:
            if isinstance(rule_source, GcpIamBinding):
                iam_bindings.append((address, res, rule_source))

    # Resolve workload identity bindings (compute instances -> service accounts)
    compute_attached_sabs: Dict[str, Set[str]] = {}
    for address, res in compute_instances.items():
        attached_ids: Set[str] = set()
        sa_attr = res.attributes.get("service_account")
        if isinstance(sa_attr, dict):
            email = sa_attr.get("email")
            if isinstance(email, ResourceReference):
                attached_ids.add(email.target_address)
            elif isinstance(email, str):
                attached_ids.add(_clean_str(email))
        elif isinstance(sa_attr, list):
            for block in sa_attr:
                if isinstance(block, dict):
                    email = block.get("email")
                    if isinstance(email, ResourceReference):
                        attached_ids.add(email.target_address)
                    elif isinstance(email, str):
                        attached_ids.add(_clean_str(email))
        
        # map SA string emails or refs to addresses in graph
        resolved_ids = set()
        for sa in attached_ids:
            if sa in service_accounts:
                resolved_ids.add(sa)
            else:
                for sa_addr, sa_res in service_accounts.items():
                    if sa_res.attributes.get("email") == sa or sa_res.attributes.get("account_id") == sa:
                        resolved_ids.add(sa_addr)
                        break
        
        if resolved_ids:
            compute_attached_sabs[address] = resolved_ids
            for att_id in resolved_ids:
                trust_graph.nodes.add(att_id)

    # Process IAM Bindings
    for binding_addr, res, binding in iam_bindings:
        role = binding.role
        if isinstance(role, Unresolved) or role is None:
            trust_graph.unresolvable_roles.add(binding_addr)
            trust_graph.unresolvable_reasons.append(f"Binding {binding_addr} has unresolved role")
            continue
            
        role_str = _clean_str(role).lower()
        is_control = role_str in GCP_CONTROL_BUILTIN_ROLES
        is_high_priv = role_str in GCP_HIGH_PRIV_BUILTIN_ROLES
        
        if isinstance(binding.resource_id, Unresolved):
            trust_graph.unresolvable_roles.add(binding_addr)
            trust_graph.unresolvable_reasons.append(f"Binding {binding_addr} has unresolved resource_id: {binding.resource_id.reason}")
            continue

        scope = _resolve_scope(binding.resource_id, binding.resource_type, resource_graph)
        
        for member in binding.members:
            if isinstance(member, Unresolved):
                trust_graph.unresolvable_roles.add(binding_addr)
                trust_graph.unresolvable_reasons.append(f"Binding {binding_addr} has unresolved member")
                continue
                
            member_str = member.target_address if isinstance(member, ResourceReference) else _clean_str(member)
            
            # Extract principal node name. Note: GKE Workload Identity members also start with
            # "serviceAccount:" (e.g. serviceAccount:<proj>.svc.id.goog[<ns>/<ksa>]).
            # We must only match against internal GSAs if it is not a federated GKE identity.
            principal_node = member_str
            if member_str.startswith("serviceAccount:") and ".svc.id.goog" not in member_str:
                email = member_str.split(":", 1)[1]
                # match to SA in graph
                for sa_addr, sa_res in service_accounts.items():
                    if sa_res.attributes.get("email") == email:
                        principal_node = sa_addr
                        break
            
            trust_graph.nodes.add(principal_node)
            if not principal_node.startswith("google_service_account."):
                trust_graph.external_entry_points.add(principal_node)
                
            if is_high_priv:
                # If the principal itself is an internal service account, it is a high-priv target
                if principal_node.startswith("google_service_account.") or principal_node in service_accounts:
                    gcp_target_roles.add(principal_node)

            # Create edges for impersonation
            if is_control:
                # If scope is a service account directly
                if binding.resource_type == "service_account" and binding.resource_id:
                    target_sa = _resolve_scope(binding.resource_id, "service_account", resource_graph)
                    # Convert serviceAccounts/xxx to actual SA address if possible
                    target_node = target_sa
                    for sa_addr, sa_res in service_accounts.items():
                        sa_name = f"serviceAccounts/{sa_res.attributes.get('email', '')}"
                        if target_sa == sa_name or (isinstance(binding.resource_id, ResourceReference) and binding.resource_id.target_address == sa_addr):
                            target_node = sa_addr
                            break
                    
                    if target_node != principal_node:
                        fake_stmt = IamPolicyStatement(
                            effect="Allow",
                            actions=[role_str],
                            resources=[target_node],
                            principal=principal_node,
                        )
                        _add_trust_edge(
                            trust_graph,
                            TrustEdge(
                                from_node=principal_node,
                                to_node=target_node,
                                trust_statement=fake_stmt,
                            ),
                        )
                else:
                    # If scope is a project, folder, or org, it subsumes SAs in that hierarchy
                    for sa_addr, sa_res in service_accounts.items():
                        if sa_addr == principal_node:
                            continue
                        subsumed = is_scope_subsumed(scope, sa_addr, resource_graph)
                        if isinstance(subsumed, Unresolved):
                            trust_graph.unresolvable_roles.add(binding_addr)
                            trust_graph.unresolvable_reasons.append(
                                f"Binding {binding_addr} has unresolvable scope hierarchy: {subsumed.reason}"
                            )
                        elif subsumed:
                            # If an external principal is granted a high-priv role over a container scope,
                            # the subsumed service accounts under that container are high-priv targets
                            if is_high_priv and not principal_node.startswith("google_service_account.") and principal_node not in service_accounts:
                                gcp_target_roles.add(sa_addr)
                            fake_stmt = IamPolicyStatement(
                                effect="Allow",
                                actions=[role_str],
                                resources=[scope],
                                principal=principal_node,
                            )
                            _add_trust_edge(
                                trust_graph,
                                TrustEdge(
                                    from_node=principal_node,
                                    to_node=sa_addr,
                                    trust_statement=fake_stmt,
                                ),
                            )
                            
                    # If scope subsumes a compute instance, and that instance has SAs, the principal can access the instance and therefore the SA
                    for comp_addr, att_sabs in compute_attached_sabs.items():
                        subsumed = is_scope_subsumed(scope, comp_addr, resource_graph)
                        if isinstance(subsumed, Unresolved):
                            trust_graph.unresolvable_roles.add(binding_addr)
                            trust_graph.unresolvable_reasons.append(
                                f"Binding {binding_addr} has unresolvable scope hierarchy: {subsumed.reason}"
                            )
                        elif subsumed:
                            for sa_node in att_sabs:
                                if is_high_priv and not principal_node.startswith("google_service_account.") and principal_node not in service_accounts:
                                    gcp_target_roles.add(sa_node)
                                if sa_node != principal_node:
                                    fake_stmt = IamPolicyStatement(
                                        effect="Allow",
                                        actions=[role_str],
                                        resources=[comp_addr],
                                        principal=principal_node,
                                    )
                                    _add_trust_edge(
                                        trust_graph,
                                        TrustEdge(
                                            from_node=principal_node,
                                            to_node=sa_node,
                                            trust_statement=fake_stmt,
                                        ),
                                    )

    trust_graph.target_roles.update(gcp_target_roles)
    return gcp_target_roles
