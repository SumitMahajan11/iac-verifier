# CATEGORY: GCP_FIREWALL_EXPOSURE
# FORMAT: HCL
# EXPECTED: SAT
# DESCRIPTION: Ingress firewall rule with omitted source_ranges (defaulting to 0.0.0.0/0) allowing database access

resource "google_compute_firewall" "allow_database_default_ranges" {
  name      = "fw-allow-db-default-ranges"
  network   = "default"
  direction = "INGRESS"

  allow {
    protocol = "tcp"
    ports    = ["1433", "3306"]
  }

  # source_ranges intentionally omitted; defaults to 0.0.0.0/0 per GCP specification
}
