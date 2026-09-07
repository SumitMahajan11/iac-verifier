# CATEGORY: GCP_FIREWALL_SAFE
# FORMAT: HCL
# EXPECTED: UNSAT
# DESCRIPTION: Ingress firewall with explicit deny action blocking all traffic from 0.0.0.0/0 (safe true negative)

resource "google_compute_firewall" "deny_all_ingress" {
  name      = "fw-deny-all-ingress"
  network   = "default"
  direction = "INGRESS"

  deny {
    protocol = "all"
  }

  source_ranges = ["0.0.0.0/0"]
}
