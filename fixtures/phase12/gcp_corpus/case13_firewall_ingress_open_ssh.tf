# CATEGORY: GCP_FIREWALL_EXPOSURE
# FORMAT: HCL
# EXPECTED: SAT
# DESCRIPTION: Ingress firewall rule allowing public 203.0.113.0/24 access to sensitive TCP port 22 (SSH)

resource "google_compute_firewall" "allow_public_ssh" {
  name      = "fw-allow-public-ssh"
  network   = "default"
  direction = "INGRESS"

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  source_ranges = ["203.0.113.0/24"]
}
