# CATEGORY: GCP_IAM_HIGH_PRIV
# FORMAT: HCL
# EXPECTED: SAT
# DESCRIPTION: Project IAM member granting roles/editor to a developer identity

resource "google_project" "proj_gamma" {
  project_id = "project-gamma-003"
  org_id     = "111122223333"
}

resource "google_project_iam_member" "editor_member" {
  project = google_project.proj_gamma.project_id
  role    = "roles/editor"
  member  = "user:dev-lead@example.com"
}
