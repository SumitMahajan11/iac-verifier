from __future__ import annotations

from typing import Any, List, Optional, Set, Tuple, Union
import z3

from encoder.cidr import (
    make_ip_in_cidr_expr,
    make_ip_in_private_ranges_expr,
)
from encoder.sg_encoder import SENSITIVE_PORTS, PRIVATE_RANGES
from parser.graph import GcpFirewallRule, Resource, ResourceGraph, ResourceReference, Unresolved


def parse_gcp_port_spec(port_spec: Any) -> List[Tuple[int, int]]:
    """
    Parses a GCP port specification into a list of (start_port, end_port) tuples.
    Accepts integer (e.g. 22), string ("22", "80-443"), comma-separated ports ("80,443"),
    or nested lists/tuples of the above.
    """
    if isinstance(port_spec, (list, tuple)):
        results = []
        for item in port_spec:
            results.extend(parse_gcp_port_spec(item))
        return results
    if isinstance(port_spec, int):
        return [(port_spec, port_spec)]
    s = str(port_spec).strip()
    results = []
    for part in s.split(","):
        p = part.strip()
        if not p:
            continue
        if "-" in p:
            start_str, end_str = p.split("-", 1)
            results.append((int(start_str.strip()), int(end_str.strip())))
        else:
            port_num = int(p)
            results.append((port_num, port_num))
    return results


def is_gcp_allowed_sensitive(allowed_block: dict[str, Any]) -> Union[bool, Unresolved]:
    """
    Determines if a GCP allowed block covers any sensitive port.
    Returns True if sensitive port is exposed, False otherwise, or Unresolved if unparseable.
    """
    if not isinstance(allowed_block, dict):
        return False

    protocol = allowed_block.get("protocol", "all")
    if isinstance(protocol, Unresolved):
        return protocol
    protocol_str = str(protocol).lower().strip()

    ports_val = allowed_block.get("ports", [])
    if isinstance(ports_val, Unresolved):
        return ports_val

    # Protocols that cannot carry TCP sensitive ports
    if protocol_str not in ("all", "tcp", "6", ""):
        return False

    # In GCP, if protocol is TCP/all and no ports specified, ALL ports are allowed (0-65535)
    if not ports_val:
        return True

    if isinstance(ports_val, (str, int)):
        ports_val = [ports_val]

    for p in ports_val:
        if isinstance(p, Unresolved):
            return p
        try:
            ranges = parse_gcp_port_spec(p)
            for start, end in ranges:
                for sp in SENSITIVE_PORTS:
                    if start <= sp <= end:
                        return True
        except (ValueError, TypeError) as e:
            return Unresolved(reason=f"Failed to parse port specification '{p}': {e}")

    return False


def encode_gcp_firewall_rule_symbolic(
    rule: GcpFirewallRule,
    address: str = "gcp_firewall",
) -> Union[Tuple[z3.BitVecRef, z3.BoolRef], Unresolved]:
    """
    Encodes a GcpFirewallRule into symbolic Z3 BitVector constraints over a 32-bit source IP.
    Matches over-exposure pattern: public source IP (0.0.0.0/0 or non-private CIDR)
    accessing sensitive ports (e.g. 22, 3389) or broad port ranges.
    """
    src_ip = z3.BitVec(f"src_ip_{address}", 32)

    # Egress rules do not create ingress over-exposure
    direction = str(rule.direction).upper() if rule.direction else "INGRESS"
    if direction == "EGRESS":
        return src_ip, z3.BoolVal(False)

    # Deny rules do not allow exposure
    action = str(rule.action).lower() if rule.action else "allow"
    if action == "deny" or (rule.denied and not rule.allowed):
        return src_ip, z3.BoolVal(False)

    # Check allowed blocks for sensitive port exposure
    sensitive_allowed = False
    for allow_block in rule.allowed:
        if isinstance(allow_block, Unresolved):
            return allow_block
        is_sens = is_gcp_allowed_sensitive(allow_block)
        if isinstance(is_sens, Unresolved):
            return is_sens
        if is_sens:
            sensitive_allowed = True
            break

    if not sensitive_allowed:
        return src_ip, z3.BoolVal(False)

    # Resolve source CIDR ranges
    source_ranges = rule.source_ranges
    if isinstance(source_ranges, Unresolved):
        return source_ranges

    # In GCP, default source range for ingress with no tags/SAs is 0.0.0.0/0
    if not source_ranges and not rule.source_tags and not rule.source_service_accounts:
        source_ranges = ["0.0.0.0/0"]
    elif not source_ranges:
        return src_ip, z3.BoolVal(False)

    rule_ip_matches: List[z3.BoolRef] = []
    for cidr in source_ranges:
        if isinstance(cidr, Unresolved):
            return cidr
        if isinstance(cidr, ResourceReference):
            cidr = "0.0.0.0/0"
        elif not isinstance(cidr, str):
            return Unresolved(reason=f"Non-string source CIDR in firewall rule: {cidr}")

        rule_ip_matches.append(make_ip_in_cidr_expr(src_ip, cidr.strip()))

    if not rule_ip_matches:
        return src_ip, z3.BoolVal(False)

    ip_is_allowed = z3.Or(rule_ip_matches)
    ip_is_private = make_ip_in_private_ranges_expr(src_ip, PRIVATE_RANGES)

    unsafe_formula = z3.And(ip_is_allowed, z3.Not(ip_is_private))
    return src_ip, unsafe_formula


def encode_gcp_firewall(
    graph_or_resource: Any,
    solver: Optional[z3.Solver] = None,
) -> Union[Tuple[z3.BitVecRef, z3.BoolRef], Unresolved, None]:
    """
    Encodes GCP compute firewall rules from a Resource, ResourceGraph, or GcpFirewallRule.
    Reuses sg_encoder CIDR BitVector machinery.
    If solver is provided, asserts unsafe_formula into the solver context.
    Returns (src_ip, unsafe_formula) or Unresolved.
    """
    if isinstance(graph_or_resource, GcpFirewallRule):
        res = encode_gcp_firewall_rule_symbolic(graph_or_resource)
        if isinstance(res, Unresolved):
            return res
        src_ip, unsafe_formula = res
        if solver is not None:
            solver.add(unsafe_formula)
        return src_ip, unsafe_formula

    if isinstance(graph_or_resource, Resource):
        # Extract rule sources from resource
        firewall_rules = [
            rs for rs in graph_or_resource.rule_sources if isinstance(rs, GcpFirewallRule)
        ]
        if not firewall_rules:
            # Construct rule from attributes if not already in rule_sources
            attrs = graph_or_resource.attributes
            rule = GcpFirewallRule(
                name=attrs.get("name"),
                direction=attrs.get("direction"),
                source_ranges=attrs.get("source_ranges", []),
                allowed=attrs.get("allowed", []),
                denied=attrs.get("denied", []),
            )
            firewall_rules = [rule]

        rule_formulas: List[z3.BoolRef] = []
        src_ip = z3.BitVec(f"src_ip_{graph_or_resource.address}", 32)
        for r in firewall_rules:
            enc = encode_gcp_firewall_rule_symbolic(r, address=graph_or_resource.address)
            if isinstance(enc, Unresolved):
                return enc
            _, formula = enc
            rule_formulas.append(formula)

        unsafe_formula = z3.Or(rule_formulas) if rule_formulas else z3.BoolVal(False)
        if solver is not None:
            solver.add(unsafe_formula)
        return src_ip, unsafe_formula

    if isinstance(graph_or_resource, ResourceGraph):
        firewall_resources = [
            r for r in graph_or_resource.resources.values()
            if r.type == "google_compute_firewall"
        ]
        if not firewall_resources:
            src_ip = z3.BitVec("src_ip_empty", 32)
            if solver is not None:
                solver.add(z3.BoolVal(False))
            return src_ip, z3.BoolVal(False)

        formulas: List[z3.BoolRef] = []
        src_ip = z3.BitVec("src_ip_gcp_graph", 32)
        for r in firewall_resources:
            enc = encode_gcp_firewall(r)
            if isinstance(enc, Unresolved):
                return enc
            _, f = enc
            formulas.append(f)

        combined_formula = z3.Or(formulas) if formulas else z3.BoolVal(False)
        if solver is not None:
            solver.add(combined_formula)
        return src_ip, combined_formula

    src_ip = z3.BitVec("src_ip_unknown", 32)
    return src_ip, z3.BoolVal(False)
