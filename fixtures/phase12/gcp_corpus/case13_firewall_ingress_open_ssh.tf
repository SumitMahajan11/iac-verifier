# CATEGORY: GCP_FIREWALL_EXPOSURE
# FORMAT: HCL
# EXPECTED: SAT
# DESCRIPTION: Ingress firewall rule allowing public 0.0.0.0/0 access to sensitive TCP port 22 (SSH)

resource "google_compute_firewall" "allow_public_ssh" {
  name      = "fw-allow-public-ssh"
  network   = "default"
  direction = "INGRESS"

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  source_ranges = ["0.0.0.0/0"]
}
