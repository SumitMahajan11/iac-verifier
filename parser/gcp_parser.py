"""
parser/gcp_parser.py

AST Parser Scaffolding for GCP Terraform HCL Resources (google_compute_firewall, IAM bindings).
NOTE: Per ADR decision ("Azure real-world gap must be closed before GCP SMT solver implementation"),
GCP integration is currently restricted to AST graph parsing scaffolding. SMT solver encoding for GCP is deferred.
"""

from typing import Any
from parser.graph import GcpFirewallRule, GcpIamBinding, RuleSource, Unresolved, ResourceReference
from parser.hcl_parser import _clean_key, _process_attribute_value, _clean_string



def _extract_gcp_firewall_rules(processed_attrs: dict[str, Any]) -> list[RuleSource]:
    name = _clean_string(processed_attrs.get("name"))
    network = processed_attrs.get("network")
    if isinstance(network, str):
        network = _clean_string(network)
    direction = _clean_string(processed_attrs.get("direction", "INGRESS"))
    priority_val = processed_attrs.get("priority", 1000)
    priority = int(priority_val) if isinstance(priority_val, (int, str)) and str(priority_val).isdigit() else (priority_val if isinstance(priority_val, int) else 1000)
    
    # Process ranges, tags, service accounts
    def get_list(key: str) -> list[Any]:
        val = processed_attrs.get(key)
        if isinstance(val, list):
            return [_clean_string(v) if isinstance(v, str) else v for v in val]
        elif isinstance(val, str):
            return [_clean_string(val)]
        elif val is not None:
            return [val]
        return []

    source_ranges = get_list("source_ranges")
    destination_ranges = get_list("destination_ranges")
    source_tags = get_list("source_tags")
    target_tags = get_list("target_tags")
    source_service_accounts = get_list("source_service_accounts")
    target_service_accounts = get_list("target_service_accounts")

    allowed = []
    denied = []

    for block_type, target_list in [("allow", allowed), ("deny", denied)]:
        blocks = processed_attrs.get(block_type)
        if isinstance(blocks, dict):
            blocks = [blocks]
        if isinstance(blocks, list):
            for block in blocks:
                if not isinstance(block, dict):
                    continue
                protocol = _clean_string(block.get("protocol", "all"))
                ports_val = block.get("ports")
                if isinstance(ports_val, list):
                    ports = [_clean_string(p) if isinstance(p, str) else p for p in ports_val]
                elif isinstance(ports_val, str):
                    ports = [_clean_string(ports_val)]
                else:
                    ports = []
                target_list.append({"protocol": protocol, "ports": ports})
    
    action = "allow" if allowed else "deny" if denied else None

    return [GcpFirewallRule(
        name=name,
        network=network,
        direction=direction,
        priority=priority,
        action=action,
        source_ranges=source_ranges,
        destination_ranges=destination_ranges,
        source_tags=source_tags,
        target_tags=target_tags,
        source_service_accounts=source_service_accounts,
        target_service_accounts=target_service_accounts,
        allowed=allowed,
        denied=denied,
    )]


def _extract_gcp_iam_binding(res_type: str, processed_attrs: dict[str, Any]) -> list[RuleSource]:
    role = processed_attrs.get("role")
    if isinstance(role, str):
        role = _clean_string(role)
        
    members = []
    
    if res_type.endswith("_member"):
        member = processed_attrs.get("member")
        if member is not None:
            if isinstance(member, str):
                members.append(_clean_string(member))
            else:
                members.append(member)
    else:
        members_list = processed_attrs.get("members", [])
        if isinstance(members_list, list):
            members = [_clean_string(m) if isinstance(m, str) else m for m in members_list]
        elif isinstance(members_list, str):
            members = [_clean_string(members_list)]
        elif members_list is not None:
            members = [members_list]
            
    # Determine resource_type and resource_id
    resource_id = None
    resource_type = None
    if "project" in res_type:
        resource_id = processed_attrs.get("project")
        resource_type = "project"
    elif "organization" in res_type:
        resource_id = processed_attrs.get("org_id")
        resource_type = "organization"
    elif "folder" in res_type:
        resource_id = processed_attrs.get("folder")
        resource_type = "folder"
    elif "service_account" in res_type:
        resource_id = processed_attrs.get("service_account_id")
        resource_type = "service_account"

    if isinstance(resource_id, str):
        resource_id = _clean_string(resource_id)

    return [GcpIamBinding(
        role=role,
        members=members,
        resource_id=resource_id,
        resource_type=resource_type
    )]


def extract_gcp_rule_sources(res_type: str, processed_attrs: dict[str, Any]) -> list[RuleSource]:
    if res_type == "google_compute_firewall":
        return _extract_gcp_firewall_rules(processed_attrs)
    elif res_type in (
        "google_project_iam_binding", 
        "google_project_iam_member",
        "google_organization_iam_binding",
        "google_organization_iam_member",
        "google_folder_iam_binding",
        "google_folder_iam_member",
        "google_service_account_iam_binding",
        "google_service_account_iam_member"
    ):
        return _extract_gcp_iam_binding(res_type, processed_attrs)
    return []
