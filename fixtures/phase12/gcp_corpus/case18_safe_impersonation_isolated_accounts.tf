# CATEGORY: GCP_IMPERSONATION_SAFE
# FORMAT: HCL
# EXPECTED: UNSAT
# DESCRIPTION: Disconnected service accounts in project with no impersonation edges between them (safe true negative for impersonation)

resource "google_project" "proj_safe_imp" {
  project_id = "project-safe-imp-018"
  org_id     = "111122223333"
}

resource "google_service_account" "sa_isolated_a" {
  account_id   = "sa-isolated-a"
  display_name = "Isolated Worker A"
  email        = "sa-isolated-a@project-safe-imp-018.iam.gserviceaccount.com"
  project      = google_project.proj_safe_imp.project_id
}

resource "google_service_account" "sa_isolated_b" {
  account_id   = "sa-isolated-b"
  display_name = "Isolated Worker B"
  email        = "sa-isolated-b@project-safe-imp-018.iam.gserviceaccount.com"
  project      = google_project.proj_safe_imp.project_id
}

# Worker A is granted read-only viewer on the project; no impersonation tokens or roles granted to/from Worker B
resource "google_project_iam_binding" "worker_a_viewer" {
  project = google_project.proj_safe_imp.project_id
  role    = "roles/viewer"
  members = [
    "serviceAccount:sa-isolated-a@project-safe-imp-018.iam.gserviceaccount.com",
  ]
}
