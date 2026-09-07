from __future__ import annotations

from typing import Any, List, Optional, Set, Tuple, Union
import z3

from graph.gcp_trust_graph import (
    GCP_CONTROL_BUILTIN_ROLES,
    GCP_HIGH_PRIV_BUILTIN_ROLES,
    build_gcp_trust_graph,
)
from parser.graph import (
    GcpIamBinding,
    Resource,
    ResourceGraph,
    ResourceReference,
    Unresolved,
)

# Set of roles granting control, impersonation, or high administrative privilege
DANGEROUS_GCP_ROLES: Set[str] = {
    r.lower() for r in (GCP_CONTROL_BUILTIN_ROLES | GCP_HIGH_PRIV_BUILTIN_ROLES)
}


def is_dangerous_gcp_role(role: Any, extra_dangerous: Optional[Set[str]] = None) -> bool:
    """
    Checks if a role matches a full wildcard ('*', 'roles/*') or belongs to
    the built-in GCP control / high-privilege role sets.
    """
    if not isinstance(role, str):
        return False
    r = role.strip().lower()
    if r == "*" or r.endswith("/*") or r.endswith(".*") or r.endswith(":*"):
        return True
    if r in DANGEROUS_GCP_ROLES:
        return True
    if extra_dangerous and r in {x.lower() for x in extra_dangerous}:
        return True
    return False


def encode_gcp_iam(
    graph_or_resource: Any,
    solver: Optional[z3.Solver] = None,
    gcp_target_roles: Optional[Set[str]] = None,
) -> Union[Tuple[z3.SeqRef, z3.BoolRef], Unresolved, None]:
    """
    Encodes GCP IAM bindings into symbolic Z3 String constraints.
    
    Mirrors AWS wildcard-role detection: flags grants of roles in GCP_HIGH_PRIV_BUILTIN_ROLES
    and GCP_CONTROL_BUILTIN_ROLES (or wildcard roles) as unsafe/reachable-to-escalation.
    
    Consumes trust_graph.unresolvable_roles fail-closed: if any relevant binding
    is in that set, defers to Unresolved instead of silently encoding False/safe.
    
    If solver is provided, asserts unsafe_formula into solver context.
    Returns (role_var, unsafe_formula) or Unresolved.
    """
    # 1. ResourceGraph scope
    if isinstance(graph_or_resource, ResourceGraph):
        trust_graph = getattr(graph_or_resource, "trust_graph", None)
        if trust_graph is None:
            build_gcp_trust_graph(graph_or_resource)
            trust_graph = getattr(graph_or_resource, "trust_graph", None)

        # Fail-closed gating: defer to UNRESOLVABLE if any relevant binding is unresolvable
        if trust_graph and trust_graph.unresolvable_roles:
            reasons = "; ".join(trust_graph.unresolvable_reasons) or str(list(trust_graph.unresolvable_roles))
            return Unresolved(
                reason=f"GCP IAM evaluation unresolvable due to unresolvable trust data: {reasons}"
            )

        bindings: List[Tuple[str, GcpIamBinding]] = []
        for address, res in graph_or_resource.resources.items():
            if res.type.startswith("google_") and ("iam" in res.type or res.type == "google_service_account"):
                # Collect from rule_sources
                for rs in res.rule_sources:
                    if isinstance(rs, Unresolved):
                        return rs
                    if isinstance(rs, GcpIamBinding):
                        bindings.append((address, rs))

                # If no rule_sources, check attributes
                if not any(isinstance(rs, GcpIamBinding) for rs in res.rule_sources):
                    role_attr = res.attributes.get("role")
                    if isinstance(role_attr, Unresolved):
                        return role_attr
                    if role_attr:
                        members_attr = res.attributes.get("members", [])
                        if not members_attr and "member" in res.attributes:
                            members_attr = [res.attributes["member"]]
                        binding = GcpIamBinding(
                            role=role_attr,
                            members=members_attr,
                            resource_id=res.attributes.get("project") or res.attributes.get("service_account_id"),
                        )
                        bindings.append((address, binding))

        return _encode_bindings_symbolic(bindings, solver=solver, extra_dangerous=gcp_target_roles)

    # 2. Single Resource scope
    if isinstance(graph_or_resource, Resource):
        address = graph_or_resource.address
        # Check direct unresolved attributes
        for k, v in graph_or_resource.attributes.items():
            if isinstance(v, Unresolved):
                return v

        bindings: List[Tuple[str, GcpIamBinding]] = []
        for rs in graph_or_resource.rule_sources:
            if isinstance(rs, Unresolved):
                return rs
            if isinstance(rs, GcpIamBinding):
                bindings.append((address, rs))

        if not bindings:
            role_attr = graph_or_resource.attributes.get("role")
            if isinstance(role_attr, Unresolved):
                return role_attr
            if role_attr:
                members_attr = graph_or_resource.attributes.get("members", [])
                if not members_attr and "member" in graph_or_resource.attributes:
                    members_attr = [graph_or_resource.attributes["member"]]
                binding = GcpIamBinding(
                    role=role_attr,
                    members=members_attr,
                    resource_id=graph_or_resource.attributes.get("project") or graph_or_resource.attributes.get("service_account_id"),
                )
                bindings.append((address, binding))

        return _encode_bindings_symbolic(bindings, solver=solver, extra_dangerous=gcp_target_roles)

    # 3. Direct GcpIamBinding
    if isinstance(graph_or_resource, GcpIamBinding):
        return _encode_bindings_symbolic([("binding", graph_or_resource)], solver=solver, extra_dangerous=gcp_target_roles)

    role_var = z3.String("gcp_role_unknown")
    return role_var, z3.BoolVal(False)


def _encode_bindings_symbolic(
    bindings: List[Tuple[str, GcpIamBinding]],
    solver: Optional[z3.Solver] = None,
    extra_dangerous: Optional[Set[str]] = None,
) -> Union[Tuple[z3.SeqRef, z3.BoolRef], Unresolved]:
    """
    Encodes a list of (address, GcpIamBinding) tuples into a symbolic Z3 String formula.
    """
    role_var = z3.String("gcp_granted_role")
    unsafe_role_exprs: List[z3.BoolRef] = []

    for addr, binding in bindings:
        role = binding.role
        if isinstance(role, Unresolved):
            return role
        if isinstance(binding.resource_id, Unresolved):
            return binding.resource_id
        for m in binding.members:
            if isinstance(m, Unresolved):
                return m

        if not role:
            continue

        role_str = str(role).strip()
        if is_dangerous_gcp_role(role_str, extra_dangerous):
            if role_str == "*" or role_str == "roles/*":
                unsafe_role_exprs.append(z3.BoolVal(True))
            elif role_str.endswith("*"):
                prefix = role_str[:-1]
                unsafe_role_exprs.append(z3.PrefixOf(z3.StringVal(prefix), role_var))
            else:
                unsafe_role_exprs.append(role_var == z3.StringVal(role_str.lower()))

    if not unsafe_role_exprs:
        # No dangerous / wildcard roles granted -> safe
        unsafe_formula = z3.BoolVal(False)
    else:
        unsafe_formula = z3.Or(unsafe_role_exprs)

    if solver is not None:
        solver.add(unsafe_formula)

    return role_var, unsafe_formula
