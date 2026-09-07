# CATEGORY: GCP_IAM_WILDCARD
# FORMAT: HCL
# EXPECTED: SAT
# DESCRIPTION: Project IAM binding granting full wildcard (*) role to external user

resource "google_project" "proj_alpha" {
  project_id = "project-alpha-001"
  org_id     = "111122223333"
}

resource "google_project_iam_binding" "wildcard_binding" {
  project = google_project.proj_alpha.project_id
  role    = "*"
  members = [
    "user:external-contractor@example.com",
  ]
}
