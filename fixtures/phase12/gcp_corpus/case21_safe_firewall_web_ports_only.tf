# CATEGORY: GCP_FIREWALL_SAFE
# FORMAT: HCL
# EXPECTED: UNSAT
# DESCRIPTION: Ingress firewall allowing 0.0.0.0/0 restricted strictly to non-sensitive web ports 80 and 443 (safe true negative)

resource "google_compute_firewall" "allow_public_web" {
  name      = "fw-allow-public-web"
  network   = "default"
  direction = "INGRESS"

  allow {
    protocol = "tcp"
    ports    = ["80", "443"]
  }

  source_ranges = ["0.0.0.0/0"]
}
