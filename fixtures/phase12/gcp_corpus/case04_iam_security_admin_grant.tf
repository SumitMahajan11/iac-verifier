# CATEGORY: GCP_IAM_HIGH_PRIV
# FORMAT: HCL
# EXPECTED: SAT
# DESCRIPTION: Project IAM binding granting roles/iam.securityAdmin to an external administrator

resource "google_project" "proj_delta" {
  project_id = "project-delta-004"
  org_id     = "111122223333"
}

resource "google_project_iam_binding" "security_admin_binding" {
  project = google_project.proj_delta.project_id
  role    = "roles/iam.securityAdmin"
  members = [
    "user:external-admin@example.com",
  ]
}
