# CATEGORY: GCP_IAM_SAFE
# FORMAT: HCL
# EXPECTED: UNSAT
# DESCRIPTION: Project IAM binding granting least-privilege read-only roles/viewer (safe true negative for IAM)

resource "google_project" "proj_safe_iam" {
  project_id = "project-safe-iam-017"
  org_id     = "111122223333"
}

resource "google_project_iam_binding" "safe_viewer_binding" {
  project = google_project.proj_safe_iam.project_id
  role    = "roles/viewer"
  members = [
    "user:compliance-auditor@example.com",
  ]
}
