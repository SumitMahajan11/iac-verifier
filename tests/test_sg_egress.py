from parser.hcl_parser import parse_file, build_graph
from solver.engine import VerificationEngine

def test_sg_egress_sat_and_unsat():
    parsed = parse_file("fixtures/phase7/sg_egress.tf")
    graph = build_graph(parsed)
    eng = VerificationEngine()
    results = eng.verify_graph(graph)
    
    sat_res = next((r for r in results if r.resource_address == "aws_security_group.unsafe_egress"), None)
    assert sat_res is not None
    assert sat_res.status == "SAT"
    
    unsat_res = next((r for r in results if r.resource_address == "aws_security_group.safe_egress"), None)
    assert unsat_res is not None
    assert unsat_res.status == "UNSAT"

def test_aws_sg_witness_smt_model_value(tmp_path):
    """Verifies that AWS SG smt_counterexample_ip witness comes from the Z3 solver model,
    lies strictly inside the allowed non-zero CIDR, and is NOT the 0.0.0.0 silent fallback."""
    import ipaddress
    tf_file = tmp_path / "sg_scoped.tf"
    tf_file.write_text('''
resource "aws_security_group" "scoped_ssh" {
  name        = "scoped_ssh"
  description = "Scoped SSH ingress"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["203.0.113.0/24"]
  }
}
''', encoding="utf-8")

    parsed = parse_file(str(tf_file))
    graph = build_graph(parsed)
    engine = VerificationEngine(use_cache=False)
    results = engine.verify_graph(graph)

    assert len(results) == 1
    res = results[0]
    assert res.status == "SAT"
    assert res.pattern == "SG_OVER_EXPOSURE"
    witness_ip = res.witness.get("smt_counterexample_ip")
    assert witness_ip is not None
    assert witness_ip != "0.0.0.0", "AWS SG witness fell back silently to 0.0.0.0"
    ip_obj = ipaddress.IPv4Address(witness_ip)
    assert ip_obj in ipaddress.IPv4Network("203.0.113.0/24")

