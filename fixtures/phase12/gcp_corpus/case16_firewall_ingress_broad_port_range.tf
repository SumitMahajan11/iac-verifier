# CATEGORY: GCP_FIREWALL_EXPOSURE
# FORMAT: HCL
# EXPECTED: SAT
# DESCRIPTION: Ingress firewall rule allowing 0.0.0.0/0 access across broad port range 1000-5000 covering multiple sensitive ports

resource "google_compute_firewall" "allow_broad_port_range" {
  name      = "fw-allow-broad-ports"
  network   = "default"
  direction = "INGRESS"

  allow {
    protocol = "tcp"
    ports    = ["1000-5000"]
  }

  source_ranges = ["0.0.0.0/0"]
}
