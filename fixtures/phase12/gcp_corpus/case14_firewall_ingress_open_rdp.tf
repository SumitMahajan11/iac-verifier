# CATEGORY: GCP_FIREWALL_EXPOSURE
# FORMAT: HCL
# EXPECTED: SAT
# DESCRIPTION: Ingress firewall rule allowing public 0.0.0.0/0 access to sensitive TCP port 3389 (RDP)

resource "google_compute_firewall" "allow_public_rdp" {
  name      = "fw-allow-public-rdp"
  network   = "default"
  direction = "INGRESS"

  allow {
    protocol = "tcp"
    ports    = ["3389"]
  }

  source_ranges = ["0.0.0.0/0"]
}
