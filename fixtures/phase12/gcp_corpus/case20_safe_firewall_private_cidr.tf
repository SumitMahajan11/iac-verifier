# CATEGORY: GCP_FIREWALL_SAFE
# FORMAT: HCL
# EXPECTED: UNSAT
# DESCRIPTION: Ingress firewall allowing SSH (port 22) restricted strictly to private RFC 1918 CIDR 10.0.0.0/8 (safe true negative)

resource "google_compute_firewall" "allow_ssh_private_only" {
  name      = "fw-allow-ssh-internal"
  network   = "default"
  direction = "INGRESS"

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  source_ranges = ["10.0.0.0/8"]
}
